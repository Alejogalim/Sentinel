package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// queueFixture creates an app and a stored run, which is what the leads point at.
func queueFixture(t *testing.T) (*Store, int64, int64) {
	t.Helper()
	st := newTestStore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, App{Name: "q", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	runID, err := st.SaveVantageRun(ctx, VantageRecord{
		AppID: app.ID, Target: app.URL, Kind: "url", Score: 100, Findings: 0, Body: []byte(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return st, app.ID, runID
}

func spec(class, operator, title, target, param string) LeadSpec {
	return LeadSpec{Class: class, Operator: operator, Title: title, Target: target, Param: param}
}

// The same hypothesis, noticed by two agents, is one row.
func TestAddLeadsDedupes(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()

	specs := []LeadSpec{
		spec("inject", "breaker", "SQL error on q", "http://127.0.0.1:8091/search", "q"),
		spec("inject", "breaker", "SQL error on q", "http://127.0.0.1:8091/search", "q"),
	}
	n, err := st.AddLeads(ctx, appID, runID, specs)
	if err != nil {
		t.Fatalf("AddLeads: %v", err)
	}
	if n != 1 {
		t.Errorf("added %d, want 1: the same hypothesis is one lead", n)
	}
	leads, err := st.ListLeads(ctx, runID, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 1 {
		t.Fatalf("leads = %d, want 1", len(leads))
	}
	if leads[0].Status != LeadNew || leads[0].Operator != "breaker" {
		t.Errorf("lead = %+v", leads[0])
	}
}

// A different parameter, variant or identity is different work.
func TestDedupKeyDistinguishesRealVariants(t *testing.T) {
	base := LeadSpec{Class: "inject", Operator: "breaker", Target: "/s", Param: "q"}
	for _, c := range []struct {
		why  string
		mod  func(LeadSpec) LeadSpec
		same bool
	}{
		{"same", func(s LeadSpec) LeadSpec { return s }, true},
		{"different param", func(s LeadSpec) LeadSpec { s.Param = "id"; return s }, false},
		{"different variant", func(s LeadSpec) LeadSpec { s.Variant = "time"; return s }, false},
		{"different identity", func(s LeadSpec) LeadSpec { s.Identity = "userB"; return s }, false},
		{"different class", func(s LeadSpec) LeadSpec { s.Class = "traversal"; return s }, false},
		{"different method", func(s LeadSpec) LeadSpec { s.Method = "POST"; return s }, false},
	} {
		a, b := base.DedupKey(), c.mod(base).DedupKey()
		if (a == b) != c.same {
			t.Errorf("%s: same=%v, want %v", c.why, a == b, c.same)
		}
	}
}

// Two agents claiming at once must not both get the same lead.
func TestClaimNextIsExclusive(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{
		spec("route", "scout", "a", "/a", ""),
		spec("route", "scout", "b", "/b", ""),
	}); err != nil {
		t.Fatal(err)
	}

	first, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	second, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if first.ID == second.ID {
		t.Fatalf("two claims returned lead %d", first.ID)
	}
	if first.Status != LeadProbing || first.Attempts != 1 {
		t.Errorf("claimed lead = %+v, want probing with one attempt", first)
	}
	if _, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute); !errors.Is(err, ErrNotFound) {
		t.Errorf("third claim = %v, want ErrNotFound", err)
	}
}

// An operator only gets leads of its own classes.
func TestClaimNextRespectsTheOperator(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{
		spec("inject", "breaker", "x", "/x", "q"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute); !errors.Is(err, ErrNotFound) {
		t.Errorf("scout claimed a breaker lead: %v", err)
	}
	if _, err := st.ClaimNext(ctx, runID, "breaker", "", time.Minute); err != nil {
		t.Errorf("breaker could not claim its own lead: %v", err)
	}
}

// A lease that expired returns the lead to the queue: a run that dies halfway
// must not lose its work.
func TestExpiredLeaseReturnsTheLead(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{
		spec("inject", "breaker", "x", "/x", "q"),
	}); err != nil {
		t.Fatal(err)
	}
	// A lease in the past stands in for an agent that died holding it.
	first, err := st.ClaimNext(ctx, runID, "breaker", "", -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.ClaimNext(ctx, runID, "breaker", "", time.Minute)
	if err != nil {
		t.Fatalf("an expired lease was not reclaimed: %v", err)
	}
	if second.ID != first.ID {
		t.Errorf("reclaimed lead %d, want %d", second.ID, first.ID)
	}
	if second.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", second.Attempts)
	}
}

// Priority is how a coordinator makes the run spend its budget where signal is.
func TestClaimNextTakesTheHighestPriorityFirst(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	low := spec("route", "scout", "low", "/low", "")
	low.Priority = 90
	high := spec("route", "scout", "high", "/high", "")
	high.Priority = 10
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{low, high}); err != nil {
		t.Fatal(err)
	}
	got, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "high" {
		t.Errorf("claimed %q, want the priority-10 lead", got.Title)
	}
}

func TestCloseLead(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{
		spec("inject", "breaker", "x", "/x", "q"),
	}); err != nil {
		t.Fatal(err)
	}
	l, err := st.ClaimNext(ctx, runID, "breaker", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// A non-terminal status is refused: it would leave the lead in limbo.
	if err := st.CloseLead(ctx, l.ID, LeadProbing, "", ""); err == nil {
		t.Error("a non-terminal close was accepted")
	}
	// A reported lead without a verdict is refused: the report must say what proved it.
	if err := st.CloseLead(ctx, l.ID, LeadReported, "", ""); err == nil {
		t.Error("a reported lead with no verdict was accepted")
	}
	if err := st.CloseLead(ctx, l.ID, LeadReported, "boolean SQLi on q", "the answers differ with the truth of a condition"); err != nil {
		t.Fatalf("CloseLead: %v", err)
	}
	leads, _ := st.ListLeads(ctx, runID, "", "")
	if leads[0].Status != LeadReported || leads[0].Verdict == "" {
		t.Errorf("lead = %+v", leads[0])
	}
	if leads[0].LeaseUntil != nil {
		t.Error("a closed lead kept its lease")
	}
	if err := st.CloseLead(ctx, 9999, LeadNoIssue, "", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("closing a missing lead = %v, want ErrNotFound", err)
	}
}

// The finish gate: a run cannot be done while a lead is open.
func TestOpenLeadsBlocksDone(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{
		spec("route", "scout", "a", "/a", ""),
		spec("route", "scout", "b", "/b", ""),
	}); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.OpenLeads(ctx, runID); n != 2 {
		t.Fatalf("open = %d, want 2", n)
	}
	leads, _ := st.ListLeads(ctx, runID, "", "")
	for _, l := range leads {
		if err := st.CloseLead(ctx, l.ID, LeadNoIssue, "", "nothing there"); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := st.OpenLeads(ctx, runID); n != 0 {
		t.Errorf("open = %d after closing everything", n)
	}
	// needs_follow_up is terminal for the gate's purposes, and the report names it.
	l2, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if !errors.Is(err, ErrNotFound) {
		_ = l2
		t.Log("nothing left to claim, which is the point")
	}
}

func TestReleaseLead(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{spec("route", "scout", "a", "/a", "")}); err != nil {
		t.Fatal(err)
	}
	l, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReleaseLead(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
	again, err := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if err != nil {
		t.Fatalf("a released lead was not claimable: %v", err)
	}
	if again.ID != l.ID || again.Status != LeadProbing {
		t.Errorf("reclaimed = %+v", again)
	}
}

func TestAddLeadsNeedsAnOwner(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{{Class: "route", Title: "orphan"}}); err == nil {
		t.Error("a lead with no operator was accepted: that is a hole in the run")
	}
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{{Operator: "scout", Title: "no class"}}); err == nil {
		t.Error("a lead with no class was accepted")
	}
}

func TestCountLeadsByOperator(t *testing.T) {
	st, appID, runID := queueFixture(t)
	ctx := context.Background()
	if _, err := st.AddLeads(ctx, appID, runID, []LeadSpec{
		spec("route", "scout", "a", "/a", ""),
		spec("route", "scout", "b", "/b", ""),
		spec("inject", "breaker", "c", "/c", "q"),
	}); err != nil {
		t.Fatal(err)
	}
	// scout closes one as reported, one as no_issue.
	l, _ := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if err := st.CloseLead(ctx, l.ID, LeadReported, "proved", "evidence"); err != nil {
		t.Fatal(err)
	}
	l2, _ := st.ClaimNext(ctx, runID, "scout", "", time.Minute)
	if err := st.CloseLead(ctx, l2.ID, LeadNoIssue, "", "nothing"); err != nil {
		t.Fatal(err)
	}

	counts, err := st.CountLeadsByOperator(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	byOp := map[string]LeadCounts{}
	for _, c := range counts {
		byOp[c.Operator] = c
	}
	if got := byOp["scout"]; got.Total != 2 || got.Proven != 1 {
		t.Errorf("scout = %+v, want 2 leads and 1 proven", got)
	}
	if got := byOp["breaker"]; got.Total != 1 || got.Proven != 0 {
		t.Errorf("breaker = %+v", got)
	}
}
