package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
)

// labRow is one finding shaped like the ones the lab produces.
func labRow(cat adversary.Category, title string, loc adversary.Location) adversary.Finding {
	return adversary.Finding{
		Severity:   adversary.High,
		Category:   cat,
		Title:      title,
		Evidence:   title + " evidence",
		Impact:     "impact",
		Fix:        "fix",
		Location:   loc,
		Confidence: "confirmed",
	}
}

// fingerprintSample applies the engine's own fingerprinting, so the test is
// about reconciliation and not about a second implementation of identity.
func fingerprintSample(fs []adversary.Finding) []adversary.Finding {
	adversary.AssignFingerprints(fs)
	return fs
}

func urlRow(path string) adversary.Finding {
	return labRow(adversary.CatHeaders, "Missing response hardening headers", adversary.Location{URL: "http://127.0.0.1:8091" + path})
}

func TestReconcileFirstRunIsAllNew(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, App{Name: "lab", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	fs := fingerprintSample([]adversary.Finding{
		urlRow(""),
		urlRow("/api/notes"),
		labRow(adversary.CatDebug, "Debug logging left in shipped code", adversary.Location{File: "web/src/lib/api.ts", Line: 88}),
	})

	diff, err := st.ReconcileFindings(ctx, app.ID, 1, fs, true, true, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if got := diff.Count(); got != (DiffCount{New: 3, Open: 0, Fixed: 0, Reopened: 0}) {
		t.Fatalf("first run diff = %+v, want 3 new", got)
	}
	for _, f := range diff.New {
		if f.Status != StatusOpen {
			t.Errorf("new row %q has status %q, want open", f.Title, f.Status)
		}
		if f.FirstRun != 1 || f.LastRun != 1 {
			t.Errorf("new row %q runs = %d/%d, want 1/1", f.Title, f.FirstRun, f.LastRun)
		}
	}
}

// The whole point: a second identical run finds nothing new.
func TestReconcileSecondRunIsNotNew(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	fs := fingerprintSample([]adversary.Finding{urlRow(""), urlRow("/api/notes")})

	if _, err := st.ReconcileFindings(ctx, app.ID, 1, fs, true, true, 2); err != nil {
		t.Fatal(err)
	}
	diff, err := st.ReconcileFindings(ctx, app.ID, 2, fs, true, true, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if got := diff.Count(); got != (DiffCount{New: 0, Open: 2, Fixed: 0, Reopened: 0}) {
		t.Fatalf("second run diff = %+v, want 2 open, nothing new", got)
	}
	for _, f := range diff.Open {
		if f.LastRun != 2 {
			t.Errorf("row %q last_run = %d, want 2", f.Title, f.LastRun)
		}
		if f.FirstRun != 1 {
			t.Errorf("row %q first_run = %d, want 1 (the run that introduced it)", f.Title, f.FirstRun)
		}
	}
}

func TestReconcileMarksVanishedFindingFixed(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	two := fingerprintSample([]adversary.Finding{urlRow(""), urlRow("/api/notes")})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, two, true, true, 2); err != nil {
		t.Fatal(err)
	}

	// The operator fixed one: the next run proves only one weakness remains.
	diff, err := st.ReconcileFindings(ctx, app.ID, 2, fingerprintSample([]adversary.Finding{urlRow("")}), true, true, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if got := diff.Count(); got != (DiffCount{New: 0, Open: 1, Fixed: 1, Reopened: 0}) {
		t.Fatalf("diff = %+v, want 1 open 1 fixed", got)
	}
	if diff.Fixed[0].Status != StatusFixed {
		t.Errorf("fixed row status = %q, want fixed", diff.Fixed[0].Status)
	}
	if diff.Fixed[0].Resolved == nil {
		t.Error("fixed row has no resolved time")
	}
}

func TestReconcileReopensWhatCameBack(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	one := fingerprintSample([]adversary.Finding{urlRow("")})

	if _, err := st.ReconcileFindings(ctx, app.ID, 1, one, true, true, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReconcileFindings(ctx, app.ID, 2, nil, true, true, 2); err != nil {
		t.Fatal(err)
	}
	diff, err := st.ReconcileFindings(ctx, app.ID, 3, one, true, true, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if got := diff.Count(); got != (DiffCount{New: 0, Open: 0, Fixed: 0, Reopened: 1}) {
		t.Fatalf("third run diff = %+v, want 1 reopened", got)
	}
	if !diff.Reopened[0].Reopened {
		t.Error("reopened row is not flagged")
	}
	if diff.Reopened[0].Status != StatusOpen {
		t.Errorf("reopened row status = %q, want open", diff.Reopened[0].Status)
	}
}

// An acknowledged row stays acknowledged while the weakness is still there: a
// rescan is not the operator changing their mind.
func TestReconcileKeepsAcknowledgedWhileSeen(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	one := fingerprintSample([]adversary.Finding{urlRow("")})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, one, true, true, 2); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListVantageFindings(ctx, app.ID, StatusOpen)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListVantageFindings = %d rows, err %v", len(rows), err)
	}
	if _, err := st.SetFindingStatus(ctx, app.ID, rows[0].ID, StatusAcknowledged); err != nil {
		t.Fatalf("SetFindingStatus: %v", err)
	}

	diff, err := st.ReconcileFindings(ctx, app.ID, 2, one, true, true, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if len(diff.Open) != 0 || len(diff.New) != 0 {
		t.Errorf("acknowledged row was listed as open (%d) or new (%d)", len(diff.Open), len(diff.New))
	}
	kept, err := st.LoadFinding(ctx, app.ID, rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if kept.Status != StatusAcknowledged {
		t.Errorf("status = %q, want acknowledged", kept.Status)
	}
	if kept.LastRun != 2 {
		t.Errorf("last_run = %d, want 2: the row still tracks the latest sighting", kept.LastRun)
	}
}

// Once the weakness is gone, "acknowledged" has nothing left to defer: the run
// proves it, and the row becomes fixed. But a false positive is the operator's
// verdict, not a fact the scanner can overturn by not seeing it again.
func TestReconcileRetiresAcknowledgedButNotFalsePositive(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	fs := fingerprintSample([]adversary.Finding{urlRow(""), urlRow("/api/notes")})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, fs, true, true, 2); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListVantageFindings(ctx, app.ID, "")
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows = %d, err %v", len(rows), err)
	}
	if _, err := st.SetFindingStatus(ctx, app.ID, rows[0].ID, StatusAcknowledged); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetFindingStatus(ctx, app.ID, rows[1].ID, StatusFalsePositive); err != nil {
		t.Fatal(err)
	}

	diff, err := st.ReconcileFindings(ctx, app.ID, 2, nil, true, true, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if len(diff.Fixed) != 1 {
		t.Fatalf("fixed = %d rows, want just the acknowledged one", len(diff.Fixed))
	}
	if diff.Fixed[0].ID != rows[0].ID {
		t.Errorf("retired row %d, want the acknowledged row %d", diff.Fixed[0].ID, rows[0].ID)
	}
	kept, err := st.LoadFinding(ctx, app.ID, rows[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if kept.Status != StatusFalsePositive {
		t.Errorf("false positive status = %q, want it untouched", kept.Status)
	}
}

// A run that only probed the live URL cannot prove a source-folder finding is
// gone. That is the difference between "not seen" and "not there".
func TestReconcileDoesNotRetireWhatItCouldNotSee(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	both := fingerprintSample([]adversary.Finding{
		urlRow(""),
		labRow(adversary.CatDebug, "Debug logging left in shipped code", adversary.Location{File: "api.ts", Line: 3}),
	})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, both, true, true, 2); err != nil {
		t.Fatal(err)
	}

	// Run 2: URL only. The file finding must survive, untouched.
	diff, err := st.ReconcileFindings(ctx, app.ID, 2, fingerprintSample([]adversary.Finding{urlRow("")}), true, false, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if len(diff.Fixed) != 0 {
		t.Fatalf("a URL-only run retired a source finding: %+v", diff.Fixed)
	}
	if len(diff.Unobserved) != 1 {
		t.Fatalf("unobserved = %d rows, want 1", len(diff.Unobserved))
	}
	if got := diff.Unobserved[0].Status; got != StatusOpen {
		t.Errorf("unobserved row status = %q, want open", got)
	}
	if diff.Unobserved[0].LastRun != 1 {
		t.Errorf("unobserved row last_run = %d, want 1 (this run did not see it)", diff.Unobserved[0].LastRun)
	}

	// Run 3 looks at the folder and does not find it: now it is fixed.
	diff, err = st.ReconcileFindings(ctx, app.ID, 3, fingerprintSample([]adversary.Finding{urlRow("")}), true, true, 2)
	if err != nil {
		t.Fatalf("ReconcileFindings: %v", err)
	}
	if len(diff.Fixed) != 1 {
		t.Fatalf("a run that read the folder found %d fixed, want 1", len(diff.Fixed))
	}
}

func TestSetFindingStatusValidatesAndScopes(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, fingerprintSample([]adversary.Finding{urlRow("")}), true, true, 2); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListVantageFindings(ctx, app.ID, "")
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListVantageFindings = %d, err %v", len(rows), err)
	}
	id := rows[0].ID

	for _, bad := range []string{"new", "reopened", "bogus", ""} {
		if _, err := st.SetFindingStatus(ctx, app.ID, id, bad); err == nil {
			t.Errorf("SetFindingStatus(%q) succeeded, want a validation error", bad)
		}
	}

	other, err := st.CreateApp(ctx, App{Name: "other", Kind: "web", URL: "http://127.0.0.1:9000"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetFindingStatus(ctx, other.ID, id, StatusFixed); err != ErrNotFound {
		t.Errorf("cross-app update = %v, want ErrNotFound", err)
	}
	if _, err := st.LoadFinding(ctx, other.ID, id); err != ErrNotFound {
		t.Errorf("cross-app load = %v, want ErrNotFound", err)
	}

	up, err := st.SetFindingStatus(ctx, app.ID, id, StatusFalsePositive)
	if err != nil {
		t.Fatalf("SetFindingStatus: %v", err)
	}
	if up.Status != StatusFalsePositive || up.Resolved == nil {
		t.Errorf("status = %q resolved %v, want false_positive with a time", up.Status, up.Resolved)
	}
}

// Two apps can prove the same weakness; they are two rows, not one.
func TestFindingsAreScopedPerApp(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	a, err := st.CreateApp(ctx, App{Name: "a", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateApp(ctx, App{Name: "b", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	fs := fingerprintSample([]adversary.Finding{urlRow("")})
	if _, err := st.ReconcileFindings(ctx, a.ID, 1, fs, true, true, 2); err != nil {
		t.Fatal(err)
	}
	diff, err := st.ReconcileFindings(ctx, b.ID, 2, fs, true, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.New) != 1 {
		t.Fatalf("the second app saw %d new rows, want 1 (its own)", len(diff.New))
	}
	if diff.New[0].AppID != b.ID {
		t.Errorf("row belongs to app %d, want %d", diff.New[0].AppID, b.ID)
	}
}

func TestListVantageFindingsFilters(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	fs := fingerprintSample([]adversary.Finding{urlRow(""), urlRow("/api/notes")})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, fs, true, true, 2); err != nil {
		t.Fatal(err)
	}
	open, err := st.ListVantageFindings(ctx, app.ID, StatusOpen)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 2 {
		t.Fatalf("open = %d, want 2", len(open))
	}
	if _, err := st.SetFindingStatus(ctx, app.ID, open[0].ID, StatusFixed); err != nil {
		t.Fatal(err)
	}
	open, _ = st.ListVantageFindings(ctx, app.ID, StatusOpen)
	fixed, _ := st.ListVantageFindings(ctx, app.ID, StatusFixed)
	if len(open) != 1 || len(fixed) != 1 {
		t.Fatalf("after one fix: open %d fixed %d, want 1 and 1", len(open), len(fixed))
	}
	if _, err := st.ListVantageFindings(ctx, app.ID, "nonsense"); err == nil {
		t.Error("an unknown status filter was accepted")
	}
}

// labApp is the fixture both halves of this file share.
func labApp(t *testing.T) (*Store, App) {
	t.Helper()
	st := newTestStore(t)
	app, err := st.CreateApp(context.Background(), App{Name: "lab", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	return st, app
}

// A standard run cannot prove an IDOR is gone: it never tested for one. The
// depth rule is what stops a shallow rescan from closing a deep finding.
func TestReconcileDepthGuardsFixes(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	deep := fingerprintSample([]adversary.Finding{
		labRow(adversary.CatAuthz, "Object read without an ownership check", adversary.Location{URL: "http://127.0.0.1:8091/api/notes/2"}),
	})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, deep, true, true, 1); err != nil {
		t.Fatal(err)
	}

	// A standard run (depth 0) sees nothing and is not allowed to close it.
	diff, err := st.ReconcileFindings(ctx, app.ID, 2, nil, true, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Fixed) != 0 {
		t.Fatalf("a standard run closed a deep finding: %+v", diff.Fixed)
	}
	if len(diff.Unobserved) != 1 || diff.Unobserved[0].Depth != 1 {
		t.Fatalf("unobserved = %+v, want the depth-1 row", diff.Unobserved)
	}

	// A deep run that does not find it can: that is a proof of absence.
	diff, err = st.ReconcileFindings(ctx, app.ID, 3, nil, true, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Fixed) != 1 {
		t.Fatalf("a deep run found %d fixed, want 1", len(diff.Fixed))
	}
}

// An intrusive finding needs an intrusive run to be retired: stored XSS is only
// tested by the mode that writes.
func TestReconcileIntrusiveDepth(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	rows := fingerprintSample([]adversary.Finding{
		labRow(adversary.CatStoredXSS, "Stored script executes in another visitor's session", adversary.Location{URL: "http://127.0.0.1:8091/api/notes"}),
	})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, rows, true, true, 2); err != nil {
		t.Fatal(err)
	}
	for _, depth := range []int{0, 1} {
		diff, err := st.ReconcileFindings(ctx, app.ID, 2, nil, true, true, depth)
		if err != nil {
			t.Fatal(err)
		}
		if len(diff.Fixed) != 0 {
			t.Errorf("depth %d closed an intrusive finding", depth)
		}
	}
	diff, err := st.ReconcileFindings(ctx, app.ID, 3, nil, true, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Fixed) != 1 {
		t.Fatalf("an intrusive run found %d fixed, want 1", len(diff.Fixed))
	}
}

// Every category the engine can emit has a depth, and the two mappings agree.
func TestCategoryDepthCoversEveryCategory(t *testing.T) {
	all := []adversary.Category{
		adversary.CatHeaders, adversary.CatCookies, adversary.CatTLS, adversary.CatCORS,
		adversary.CatInjection, adversary.CatRedirect, adversary.CatTraversal, adversary.CatExposure,
		adversary.CatDisclosure, adversary.CatMethods, adversary.CatRateLimit,
		adversary.CatAuthz, adversary.CatCSRF, adversary.CatSSRF, adversary.CatJWT,
		adversary.CatHost, adversary.CatGraphQL,
		adversary.CatMassAssign, adversary.CatStoredXSS, adversary.CatLogin,
		adversary.CatSecret, adversary.CatLogic, adversary.CatSourcemap, adversary.CatEndpoints,
		adversary.CatPrompt, adversary.CatDebug,
	}
	for _, c := range all {
		if d := adversary.CategoryDepth(c); d < 0 || d > 2 {
			t.Errorf("category %q has depth %d, want 0..2", c, d)
		}
	}
	if adversary.ModeDepth("standard") != 0 || adversary.ModeDepth("deep") != 1 || adversary.ModeDepth("intrusive") != 2 {
		t.Error("ModeDepth does not map the three modes to 0/1/2")
	}
	for _, c := range []adversary.Category{adversary.CatAuthz, adversary.CatStoredXSS} {
		if adversary.CategoryDepth(c) > adversary.ModeDepth("deep") && adversary.CategoryDepth(c) != 2 {
			t.Errorf("%q needs more than deep but is not intrusive", c)
		}
	}
}

// The stage that produced a finding knows its depth better than the category
// does: a deep boolean-SQL probe reports itself as CatInjection, which a
// standard run can also produce. The stored depth must come from the finding.
func TestStoreStoresTheFindingDepthNotTheCategoryFloor(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	fs := []adversary.Finding{
		labRow(adversary.CatInjection, "Boolean-based SQL injection (q)", adversary.Location{URL: "http://127.0.0.1:8091/search", Param: "q"}),
	}
	fs[0].Depth = 1 // what the deep stage stamps, not what CatInjection implies
	adversary.AssignFingerprints(fs)

	if _, err := st.ReconcileFindings(ctx, app.ID, 1, fs, true, true, 1); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListVantageFindings(ctx, app.ID, "")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d, err %v", len(rows), err)
	}
	if rows[0].Depth != 1 {
		t.Fatalf("depth = %d, want 1 from the stage that proved it", rows[0].Depth)
	}

	// And the guard now holds: a standard run cannot retire it.
	diff, err := st.ReconcileFindings(ctx, app.ID, 2, nil, true, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Fixed) != 0 {
		t.Errorf("a standard run closed the deep injection finding: %+v", diff.Fixed)
	}
}

// A reopened row must stay readable as one: it keeps the time it was fixed, so
// the screen can say "fixed on Tuesday, back on Thursday" instead of showing a
// row with no history at all.
func TestReopenedRowKeepsItsResolvedTime(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	one := fingerprintSample([]adversary.Finding{urlRow("")})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, one, true, true, 0); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListVantageFindings(ctx, app.ID, "")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d, err %v", len(rows), err)
	}
	if _, err := st.SetFindingStatus(ctx, app.ID, rows[0].ID, StatusFixed); err != nil {
		t.Fatal(err)
	}
	fixed, err := st.LoadFinding(ctx, app.ID, rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Resolved == nil {
		t.Fatal("a fixed row has no resolved time")
	}

	// The weakness is still there: this run proves it is back.
	diff, err := st.ReconcileFindings(ctx, app.ID, 2, one, true, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Reopened) != 1 {
		t.Fatalf("reopened = %d, want 1", len(diff.Reopened))
	}
	row, err := st.LoadFinding(ctx, app.ID, rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != StatusOpen {
		t.Errorf("status = %q, want open", row.Status)
	}
	if !row.Reopened {
		t.Error("the row is not flagged as reopened")
	}
	if row.Resolved == nil {
		t.Error("the resolved time was dropped: the row lost the fact that it had been fixed")
	}
}

// A verdict is what a verification answers, and it is not the status: a person
// can say "fixed" and a check can still prove the weakness.
func TestSetFindingVerdict(t *testing.T) {
	st, app := labApp(t)
	ctx := context.Background()
	fs := fingerprintSample([]adversary.Finding{urlRow("")})
	if _, err := st.ReconcileFindings(ctx, app.ID, 1, fs, true, true, 0); err != nil {
		t.Fatal(err)
	}
	fp := fs[0].Fingerprint

	if _, err := st.SetFindingVerdict(ctx, app.ID, fp, "closed", time.Now().UTC()); err != nil {
		t.Fatalf("SetFindingVerdict: %v", err)
	}
	row, err := st.LoadFinding(ctx, app.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if row.Verdict != "closed" {
		t.Errorf("verdict = %q, want closed", row.Verdict)
	}
	if row.VerifiedAt == nil {
		t.Error("no verified_at")
	}
	if row.Status != StatusOpen {
		t.Errorf("a verdict changed the status to %q", row.Status)
	}

	for _, bad := range []string{"", "fixed", "no", "CLOSED"} {
		if _, err := st.SetFindingVerdict(ctx, app.ID, fp, bad, time.Now()); err == nil {
			t.Errorf("SetFindingVerdict(%q) succeeded", bad)
		}
	}
	if _, err := st.SetFindingVerdict(ctx, app.ID, "", "closed", time.Now()); err == nil {
		t.Error("an empty fingerprint was accepted")
	}
	if _, err := st.SetFindingVerdict(ctx, app.ID, "no-such", "closed", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown fingerprint = %v, want ErrNotFound", err)
	}
}

// The ownership token is a normal app field: it survives an update that does not
// touch it, and it is written when it is the thing being set.
func TestAppOwnershipToken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, App{Name: "own", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	if app.OwnershipToken != "" {
		t.Errorf("a new app has a token: %q", app.OwnershipToken)
	}

	token := "sv-0123456789abcdef0123456789abcdef"
	updated, err := st.UpdateApp(ctx, app.ID, AppPatch{OwnershipToken: &token})
	if err != nil {
		t.Fatal(err)
	}
	if updated.OwnershipToken != token {
		t.Errorf("token = %q", updated.OwnershipToken)
	}

	// A rename must not drop it.
	name := "renamed"
	renamed, err := st.UpdateApp(ctx, app.ID, AppPatch{Name: &name})
	if err != nil {
		t.Fatal(err)
	}
	if renamed.OwnershipToken != token {
		t.Errorf("a rename dropped the token: %q", renamed.OwnershipToken)
	}

	// And it comes back through the list the same way.
	apps, err := st.ListApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range apps {
		if a.ID == app.ID {
			found = true
			if a.OwnershipToken != token {
				t.Errorf("ListApps token = %q", a.OwnershipToken)
			}
		}
	}
	if !found {
		t.Fatal("the app is missing from ListApps")
	}
}
