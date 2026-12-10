package lineup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// openStore is the smallest store a report test needs.
func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// TestWeakHitAloneIsSupport is the false-positive case: a template config value
// ("192") that an unmarked app happens to contain must not prove copying.
func TestWeakHitAloneIsSupport(t *testing.T) {
	rep := Report{
		Steps: []Step{{Name: "Home", OriginalShot: "a.png", SuspectShot: "b.png", PHashDistance: 40, Status: stepOK}},
		Tripwire: TripwireEvidence{Hits: []tripwire.Hit{
			{Canary: "192", Kind: tripwire.KindConfig, Where: "app.js:12", Strong: false},
		}},
		Searched: Searched{Marks: 4, Strong: 1},
	}
	v := verdictOf(rep)
	if v.Strength != StrengthSupport || v.Copied {
		t.Errorf("a weak hit alone = %q copied=%v, want support and not copied", v.Strength, v.Copied)
	}
	if !strings.Contains(strings.Join(v.Why, " "), "weak") {
		t.Errorf("why does not say the hit is weak: %v", v.Why)
	}
}

// TestStrongMarkIsProof pins the headline rule: a strong mark is proof, with
// its kind and excerpt, even when no screen was compared.
func TestStrongMarkIsProof(t *testing.T) {
	rep := Report{
		Steps: []Step{},
		Tripwire: TripwireEvidence{Hits: []tripwire.Hit{{
			Canary: "AD-10222-L", Kind: tripwire.KindRecord, Where: "data/items.json:4",
			Strong: true, Excerpt: `{"sku":"AD-10222-L","name":"Contract Sealant Tube"}`,
			SHA256: strings.Repeat("ab", 32),
		}}},
		Searched: Searched{Marks: 6, Strong: 2},
		V:        ReportVersion,
	}
	v := verdictOf(rep)
	if v.Strength != StrengthProof || !v.Copied {
		t.Fatalf("a strong record mark = %q copied=%v, want proof", v.Strength, v.Copied)
	}
	if len(v.Why) == 0 || !strings.Contains(v.Why[0], "AD-10222-L") {
		t.Errorf("why does not name the mark: %v", v.Why)
	}
	if len(v.Next) != 0 {
		t.Errorf("a proof report still asks for more: %v", v.Next)
	}
}

// TestKeyOrderSessionWithoutHitsIsProof: the ledger asserted a session by key
// order; no mark hit is needed for that to prove the data was taken.
func TestKeyOrderSessionWithoutHitsIsProof(t *testing.T) {
	rep := Report{
		Steps: []Step{},
		Tripwire: TripwireEvidence{Sessions: []tripwire.SessionMatch{{
			Session: "s_bf54", FirstSeen: "2026-12-06T14:02:00Z",
			Evidence: []string{"key order matches s_bf54"},
			Client:   &tripwire.Client{ID: "s_bf54", UALabel: "Chrome", Records: 11, IPHash: "9f2c1a77bb00"},
		}}},
		Searched: Searched{Marks: 12, Strong: 4},
		V:        ReportVersion,
	}
	v := verdictOf(rep)
	if v.Strength != StrengthProof || !v.Copied {
		t.Fatalf("a key-order session = %q copied=%v, want proof", v.Strength, v.Copied)
	}
	if !strings.Contains(v.Summary, "s_bf54") || !strings.Contains(v.Summary, "11 records") {
		t.Errorf("summary does not carry the Perimeter client: %q", v.Summary)
	}
}

// TestCaptureFailedWithNoMarksIsNotLookedFor: a run with no marks searched and
// no comparable screen did not look, so it must not say "not enough".
func TestCaptureFailedWithNoMarksIsNotLookedFor(t *testing.T) {
	rep := Report{
		Steps: []Step{
			{Name: "Home", OriginalShot: "a.png", Status: stepCaptureError, Error: "renderer timeout"},
			{Name: "Quotes", OriginalShot: "b.png", Status: stepCaptureError, Error: "renderer timeout"},
		},
		Searched: Searched{Marks: 0},
	}
	if v := verdictOf(rep); v.Strength != StrengthNotLookedFor {
		t.Fatalf("capture failure with no marks = %q, want not_looked_for", v.Strength)
	}
	// Configured marks do not make the run a look: no body and no file was
	// decoded, so the copy was still not read.
	rep.Searched.Marks = 3
	if v := verdictOf(rep); v.Strength != StrengthNotLookedFor {
		t.Fatalf("capture failure after searching 3 marks = %q, want not_looked_for (nothing was scanned)", v.Strength)
	}
}

// TestDecodeOnlyFolderPlantedRecordIsProof walks the real decode-only path: a
// folder with a planted record mark and no address. The report is proof, carries
// the excerpt and the body hash, and says no screen was compared.
func TestDecodeOnlyFolderPlantedRecordIsProof(t *testing.T) {
	st := openStore(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	app, err := st.CreateApp(context.Background(), store.App{Name: "shop", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	record := `{"items":[{"sku":"AD-10288-R","name":"Contract Sealant Tube","brand":"Meridian Surfaces"}]}`
	if err := os.WriteFile(filepath.Join(folder, "items.json"), []byte(record+"\nignored tail\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(context.Background(), Options{
		App:     app,
		Suspect: Suspect{Root: folder},
		Store:   st,
		Marks:   []Mark{{Value: "AD-10288-R", Kind: tripwire.KindRecord, AppID: app.ID}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Steps) != 0 {
		t.Errorf("decode-only run captured %d steps, want none", len(rep.Steps))
	}
	if rep.Verdict.Strength != StrengthProof {
		t.Fatalf("strength = %q, want proof (hits %+v)", rep.Verdict.Strength, rep.Tripwire.Hits)
	}
	if len(rep.Tripwire.Hits) == 0 {
		t.Fatal("the planted record was not found")
	}
	h := rep.Tripwire.Hits[0]
	if h.Excerpt == "" || !strings.Contains(h.Excerpt, "AD-10288-R") {
		t.Errorf("hit has no excerpt around the mark: %+v", h)
	}
	if len(h.SHA256) != 64 {
		t.Errorf("hit sha256 = %q, want a hex digest of the body", h.SHA256)
	}
	if len(rep.Coverage.Notes) == 0 || !strings.Contains(strings.Join(rep.Coverage.Notes, " "), "no address") {
		t.Errorf("coverage does not say screens were skipped: %+v", rep.Coverage)
	}
	// The stored body reads back as the same v2 report.
	body, err := st.LoadLineupReport(context.Background(), rep.ID)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(body)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Legacy || loaded.V != ReportVersion || loaded.Verdict.Strength != StrengthProof {
		t.Errorf("stored report = v%d legacy=%v strength=%q", loaded.V, loaded.Legacy, loaded.Verdict.Strength)
	}
	if loaded.Strength != StrengthProof || len(loaded.Why) == 0 {
		t.Errorf("report mirrors = strength %q why %v, want the verdict's headline", loaded.Strength, loaded.Why)
	}
}

// TestLegacyReportLoadsAsLegacy: a body with no v is labelled and scored from
// its stored hits/sessions only, never rescored from its old similarity.
func TestLegacyReportLoadsAsLegacy(t *testing.T) {
	old := map[string]any{
		"appId": 1, "app": "shop", "created": "2026-12-06T10:00:00Z",
		"steps":       []map[string]any{{"name": "Home", "originalShot": "a.png", "suspectShot": "b.png", "phashDistance": 2, "status": "ok"}},
		"a11yJaccard": 0.95,
		"verdict":     map[string]any{"similarity": 0.95, "copied": true, "summary": "screenshots match"},
		"tripwire":    map[string]any{"hits": []any{}, "sessions": []any{}},
	}
	body, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Load(body)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Legacy {
		t.Fatal("a report without v was not labelled legacy")
	}
	if rep.Verdict.Strength != StrengthNotEnough {
		t.Errorf("legacy strength = %q, want not_enough (comparable screens, no evidence)", rep.Verdict.Strength)
	}
	if rep.Verdict.Copied {
		t.Error("a legacy report's old copied flag survived as proof")
	}

	// With no comparable screen and no hits, the old report did not look.
	old["steps"] = []map[string]any{{"name": "Home", "status": "capture_error"}}
	old["verdict"] = map[string]any{"similarity": 0, "copied": false}
	body, _ = json.Marshal(old)
	rep, err = Load(body)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict.Strength != StrengthNotLookedFor {
		t.Errorf("legacy strength without evidence = %q, want not_looked_for", rep.Verdict.Strength)
	}

	// A stored strong hit is still proof, without re-running anything.
	old["tripwire"] = map[string]any{"hits": []any{map[string]any{
		"canary": "AD-10222-L", "kind": "record", "where": "items.json:4", "strong": true,
	}}, "sessions": []any{}}
	body, _ = json.Marshal(old)
	rep, err = Load(body)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict.Strength != StrengthProof {
		t.Errorf("legacy strength with a strong hit = %q, want proof", rep.Verdict.Strength)
	}
}

// TestServedIDHitBindsToSessionAndClient: a served row id names its session in
// the hit itself, and the session carries the Perimeter client meta.
func TestServedIDHitBindsToSessionAndClient(t *testing.T) {
	ledger := filepath.Join(t.TempDir(), "ledger.jsonl")
	lines := `{"ts":"2026-12-06T14:02:00Z","session":"s_bf54","type":"mark","served":"AD-10222-L","ip_hash":"9f2c1a77bb00","ua":"Mozilla/5.0 Chrome/141.0 Safari/537.36","records":11}
{"ts":"2026-12-06T14:03:00Z","session":"s_bf54","type":"mark","served":"AD-10223-M"}`
	if err := os.WriteFile(ledger, []byte(lines+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shots := []stepShot{{responses: [][]byte{[]byte(`{"items":[{"sku":"AD-10222-L"},{"sku":"AD-10223-M"}]}`)}}}
	ev, err := decodeSuspect("", shots, []string{"AD-10222-L"}, []string{ledger})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Sessions) != 1 {
		t.Fatalf("sessions = %+v, want the served session", ev.Sessions)
	}
	s := ev.Sessions[0]
	if s.Session != "s_bf54" || s.Client == nil {
		t.Fatalf("session = %+v, want its client", s)
	}
	if s.Client.IPHash != "9f2c1a77bb00" || s.Client.UALabel != "Chrome" || s.Client.Records != 11 {
		t.Errorf("client = %+v", s.Client)
	}
	if len(ev.Hits) != 2 {
		t.Fatalf("hits = %+v, want both served ids", ev.Hits)
	}
	for _, h := range ev.Hits {
		if h.Session != "s_bf54" || !h.Strong || h.Excerpt == "" || len(h.SHA256) != 64 {
			t.Errorf("served hit = %+v, want bound to s_bf54, strong, with excerpt+sha", h)
		}
	}
}

// TestSameCaseRerunDedupes: the second run with the same evidence updates the
// newest report's time instead of adding a row that says the same thing.
func TestSameCaseRerunDedupes(t *testing.T) {
	st := openStore(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "shop", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateLineupCase(ctx, store.LineupCase{AppID: app.ID, SuspectRoot: "/tmp/copy"})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"v":2,"created":"2026-12-06T10:00:00Z","inputs":{"startedAt":"x","finishedAt":"y"},"verdict":{"strength":"proof"}}`)
	first, err := st.SaveLineupReport(ctx, store.LineupRecord{AppID: app.ID, CaseID: c.ID, Strength: "proof", Body: body, Created: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.SaveLineupReport(ctx, store.LineupRecord{AppID: app.ID, CaseID: c.ID, Strength: "proof", Body: body, Created: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Errorf("identical re-run stored a new row: %d vs %d", first, second)
	}
	rows, err := st.ListLineupReports(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Errorf("reports = %d, want 1 after a deduped re-run", len(rows))
	}
	if rows[0].CaseID != c.ID || rows[0].Strength != "proof" {
		t.Errorf("summary = %+v, want case and strength", rows[0])
	}
}

// TestTemplateNumberDoesNotProve is the reported false positive end to end: a
// template config value the unmarked copy happens to contain is decoded, but it
// is weak, so the report is support and a notice is not enabled.
func TestTemplateNumberDoesNotProve(t *testing.T) {
	st := openStore(t)
	t.Setenv("SENTINEL_DATA_DIR", t.TempDir())
	app, err := st.CreateApp(context.Background(), store.App{Name: "shop", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "config.json"), []byte(`{"radius":192,"unit":"px"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Options{
		App:     app,
		Suspect: Suspect{Root: folder},
		Store:   st,
		Marks:   []Mark{{Value: "192", Kind: tripwire.KindConfig, AppID: app.ID}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Tripwire.Hits) != 1 {
		t.Fatalf("hits = %+v, want the template number found", rep.Tripwire.Hits)
	}
	if rep.Verdict.Strength != StrengthSupport || rep.Verdict.Copied {
		t.Errorf("a template number = %q copied=%v, want support and not copied", rep.Verdict.Strength, rep.Verdict.Copied)
	}
}

// TestNothingScannedIsNotLookedFor pins finding 4: when every capture failed
// and no body or file was decoded, the run did not look, so the strength must
// not read as "looked, found nothing" just because marks were configured.
func TestNothingScannedIsNotLookedFor(t *testing.T) {
	rep := Report{
		Steps:    []Step{{Name: "Home", Status: stepCaptureError, Error: "capture failed"}},
		Searched: Searched{Marks: 4, Strong: 1},
	}
	v := verdictOf(rep)
	if v.Strength != StrengthNotLookedFor {
		t.Errorf("strength = %q with zero scanned bytes and no comparable step, want %q", v.Strength, StrengthNotLookedFor)
	}
	if v.Strength == StrengthNotEnough {
		t.Error("a run that read nothing was reported as having looked")
	}
}

// TestResolveSuspectFollowsSymlinkRoot: WalkDir does not descend into a symlink
// root, so the root is resolved first and the bytes behind it are read.
func TestResolveSuspectFollowsSymlinkRoot(t *testing.T) {
	real := t.TempDir()
	if err := os.WriteFile(filepath.Join(real, "app.js"), []byte("window.CATALOG=\""+"BM-7741-Q"+"\";"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root, cleanup, _, err := resolveSuspect(context.Background(), Suspect{Root: link})
	if err != nil {
		t.Fatalf("resolveSuspect: %v", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	want, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	if root != want {
		t.Errorf("root = %q, want the resolved folder %q", root, want)
	}
	ev, err := decodeSuspect(root, nil, []string{"BM-7741-Q"}, nil)
	if err != nil {
		t.Fatalf("decodeSuspect: %v", err)
	}
	if ev.ScannedFiles == 0 || len(ev.Hits) == 0 {
		t.Errorf("scanned=%d hits=%d, want the bytes behind the symlink read", ev.ScannedFiles, len(ev.Hits))
	}
}

// TestCloneRepoRefusesNonGitHubSources: only owner/name or a GitHub URL clones;
// a local path, file:// URL, ssh remote or option-shaped commit is refused
// before git runs.
func TestCloneRepoRefusesNonGitHubSources(t *testing.T) {
	for _, repo := range []string{
		"/tmp/copy", "file:///etc/passwd", "git@github.com:acme/quote.git",
		"ssh://git@example.com/acme/quote", "https://example.com/acme/quote",
		"acme/quote/tree/main", "acme/..", "../quote",
	} {
		if _, _, err := normaliseRepo(repo); err == nil {
			t.Errorf("normaliseRepo(%q) accepted a non-GitHub source", repo)
		}
	}
	for _, repo := range []string{"acme/quote", "https://github.com/acme/quote", "https://github.com/acme/quote.git"} {
		owner, name, err := normaliseRepo(repo)
		if err != nil || owner != "acme" || name != "quote" {
			t.Errorf("normaliseRepo(%q) = %q/%q, %v", repo, owner, name, err)
		}
	}
	if _, err := cloneRepo(context.Background(), "acme/quote", "--upload-pack=touch /tmp/pwned"); err == nil {
		t.Error("cloneRepo accepted an option-shaped commit")
	}
}

// TestRootIsCloneOfSkipsTheBothNote: a Nightscope root that is the clone of the
// same repository is not "both a folder and a repo"; a different folder still is.
func TestRootIsCloneOfSkipsTheBothNote(t *testing.T) {
	clone := t.TempDir()
	if err := os.MkdirAll(filepath.Join(clone, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := "[remote \"origin\"]\n\turl = https://github.com/acme/quote.git\n"
	if err := os.WriteFile(filepath.Join(clone, ".git", "config"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	if !rootIsCloneOf(clone, "acme/quote") || !rootIsCloneOf(clone, "https://github.com/acme/quote") {
		t.Error("a clone of the same repository was not recognised")
	}
	if rootIsCloneOf(clone, "acme/other") {
		t.Error("a different repository was recognised as the same")
	}

	_, _, notes, err := resolveSuspect(context.Background(), Suspect{Root: clone, Repo: "acme/quote"})
	if err != nil {
		t.Fatalf("resolveSuspect: %v", err)
	}
	for _, n := range notes {
		if strings.Contains(n, "both a folder and a repo") {
			t.Errorf("same-repo clone still notes both inputs: %q", n)
		}
	}
	plain := t.TempDir()
	_, _, notes, err = resolveSuspect(context.Background(), Suspect{Root: plain, Repo: "acme/quote"})
	if err != nil {
		t.Fatalf("resolveSuspect: %v", err)
	}
	found := false
	for _, n := range notes {
		found = found || strings.Contains(n, "both a folder and a repo")
	}
	if !found {
		t.Error("a folder that is not that clone lost the both-inputs note")
	}
}

// TestFilterCitedChecksTheSuspectTree: a claim's citation must exist in the
// copy's tree in both judge runs, never in whichever side was shown second.
func TestFilterCitedChecksTheSuspectTree(t *testing.T) {
	flow := []FlowStep{{Name: "Home"}}
	suspect := []stepShot{{nodes: []a11yNode{{Role: "table", Name: "our data table"}}}}
	claims := []Claim{
		{Step: "Home", Area: "navigation", EvidenceNodes: []string{"their buttons"}},
		{Step: "Home", Area: "header", EvidenceNodes: []string{"our data table"}},
	}
	kept := filterCited(claims, flow, suspect)
	if len(kept) != 1 || kept[0].Area != "header" {
		t.Errorf("filterCited kept %+v, want only the claim the copy's tree supports", kept)
	}
}
