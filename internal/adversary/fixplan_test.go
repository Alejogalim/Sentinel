package adversary

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// planOf parses a report's plan.
func planOf(t *testing.T, rep Report) FixPlan {
	t.Helper()
	var p FixPlan
	if err := json.Unmarshal([]byte(rep.Plan), &p); err != nil {
		t.Fatalf("the report's plan is not valid JSON: %v (%s)", err, rep.Plan)
	}
	return p
}

// A run with findings produces a plan whose steps are ordered, ranked and name
// the findings they close. This is what a coding agent executes.
func TestFixPlanFromARealRun(t *testing.T) {
	srv := httptest.NewServer(queueApp())
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Skip("the fixture produced no findings")
	}
	p := planOf(t, rep)
	if len(p.Steps) == 0 {
		t.Fatalf("a run with %d findings produced no plan steps", len(rep.Findings))
	}

	allIDs := map[string]bool{}
	for _, f := range rep.Findings {
		allIDs[f.ID] = true
	}
	seen := map[string]bool{}
	for i, st := range p.Steps {
		if st.Rank != i+1 {
			t.Errorf("step %d has rank %d", i, st.Rank)
		}
		if st.Title == "" || st.Action == "" || st.Verify == "" {
			t.Errorf("step %d is incomplete: %+v", i, st)
		}
		if len(st.Closes) == 0 {
			t.Errorf("step %d closes nothing: a step with no finding is work nobody asked for", i)
		}
		for _, id := range st.Closes {
			if !allIDs[id] {
				t.Errorf("step %d closes %s, which is not a finding in this run", i, id)
			}
			if seen[id] {
				t.Errorf("%s is closed by two steps", id)
			}
			seen[id] = true
		}
	}
	// The order must be non-increasing in severity.
	for i := 1; i < len(p.Steps); i++ {
		if severityRank(Severity(p.Steps[i-1].Severity)) < severityRank(Severity(p.Steps[i].Severity)) {
			t.Errorf("step %d (%s) outranks step %d (%s)", i-1, p.Steps[i-1].Severity, i, p.Steps[i].Severity)
		}
	}
}

// One edit closes many findings: three missing headers are one middleware, not
// three steps.
func TestFixPlanGroupsByEdit(t *testing.T) {
	fs := []Finding{
		{ID: "V-001", Category: CatHeaders, Severity: Medium, Confidence: TierProven, Title: "Missing CSP", Fix: "add CSP"},
		{ID: "V-002", Category: CatHeaders, Severity: Medium, Confidence: TierProven, Title: "Missing HSTS", Fix: "add HSTS"},
		{ID: "V-003", Category: CatHeaders, Severity: Medium, Confidence: TierProven, Title: "Missing nosniff", Fix: "add nosniff"},
	}
	p := buildFixPlan(fs)
	if len(p.Steps) != 1 {
		t.Fatalf("three header findings produced %d steps, want 1: %+v", len(p.Steps), p.Steps)
	}
	if len(p.Steps[0].Closes) != 3 {
		t.Errorf("the step closes %v, want all three", p.Steps[0].Closes)
	}
	if !p.Steps[0].Mechanical {
		t.Error("a header middleware is a mechanical edit")
	}
}

// A tentative finding is listed but never planned: acting on a guess is worse
// than leaving it for a person.
func TestFixPlanLeavesTentativeFindingsOut(t *testing.T) {
	fs := []Finding{
		{ID: "V-001", Category: CatInjection, Severity: High, Confidence: TierTentative,
			Title: "Possible SQL injection", Fix: "parameterize"},
		{ID: "V-002", Category: CatHeaders, Severity: Medium, Confidence: TierProven,
			Title: "Missing CSP", Fix: "add CSP"},
	}
	p := buildFixPlan(fs)
	if p.Tentative != 1 || p.NotPlanned != 1 {
		t.Errorf("tentative count = %d, not planned = %d, want 1 and 1", p.Tentative, p.NotPlanned)
	}
	if p.Why == "" {
		t.Error("the plan does not say why a finding was left out")
	}
	for _, st := range p.Steps {
		for _, id := range st.Closes {
			if id == "V-001" {
				t.Error("a tentative finding entered the plan as an action")
			}
		}
	}
}

// A step is only as certain as its weakest finding: one confirmed header and one
// likely header is a likely step.
func TestFixPlanTakesTheWeakestTier(t *testing.T) {
	fs := []Finding{
		{ID: "V-001", Category: CatHeaders, Severity: Medium, Confidence: TierProven, Title: "a", Fix: "x"},
		{ID: "V-002", Category: CatHeaders, Severity: Medium, Confidence: TierFirm, Title: "b", Fix: "x"},
	}
	p := buildFixPlan(fs)
	if len(p.Steps) != 1 {
		t.Fatalf("steps = %d", len(p.Steps))
	}
	if p.Steps[0].Tier != TierFirm {
		t.Errorf("tier = %q, want %q", p.Steps[0].Tier, TierFirm)
	}
}

// A clean run still produces a plan, and it is an empty one: the shape never
// changes, so a caller does not have to guard for a missing field.
func TestFixPlanForACleanRun(t *testing.T) {
	p := buildFixPlan(nil)
	if p.Steps == nil {
		t.Error("steps is nil: the screen maps over it without a guard")
	}
	if len(p.Steps) != 0 {
		t.Errorf("a clean run produced %d steps", len(p.Steps))
	}
	if !strings.Contains(fixPlanJSON(p), `"steps":[]`) {
		t.Errorf("the empty plan is not an empty array: %s", fixPlanJSON(p))
	}
}

// A hard-to-mechanize finding is not marked mechanical, and its step carries the
// finding's own fix rather than a generic sentence.
func TestFixPlanKeepsManualStepsManual(t *testing.T) {
	fs := []Finding{{
		ID: "V-001", Category: CatAuthz, Severity: High, Confidence: TierProven,
		Title:    "One user can read another user's record (/api/notes/1)",
		Fix:      "Check ownership on the record after loading it.",
		Location: Location{URL: "http://x/api/notes/1"},
	}}
	p := buildFixPlan(fs)
	if len(p.Steps) != 1 {
		t.Fatalf("steps = %d", len(p.Steps))
	}
	st := p.Steps[0]
	if st.Mechanical {
		t.Error("an ownership check was marked mechanical: a script cannot decide who owns a record")
	}
	if !strings.Contains(st.Action, "ownership") {
		t.Errorf("the step does not carry the finding's fix: %s", st.Action)
	}
}
