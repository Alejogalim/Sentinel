package benchmark

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
)

func finding(cat adversary.Category, title string) adversary.Finding {
	fs := []adversary.Finding{{Category: cat, Title: title, Evidence: title, Location: adversary.Location{URL: "http://t/"}}}
	adversary.AssignFingerprints(fs)
	return fs[0]
}

func testManifest(t *testing.T) Manifest {
	t.Helper()
	return Manifest{
		Name:   "t",
		Target: "http://127.0.0.1:1",
		Entries: []Entry{
			{ID: "a", Category: "headers", TitleMatch: "Missing response", Mode: "standard"},
			{ID: "b", Category: "authz", TitleMatch: "Object records", Mode: "deep"},
			{ID: "c", Category: "stored_xss", TitleMatch: "served back", Mode: "intrusive"},
		},
	}
}

// A run only counts the entries it could have found: a standard scan missing a
// deep weakness is not a miss.
func TestGradeCountsOnlyWhatTheModeCouldFind(t *testing.T) {
	m := testManifest(t)
	rep := adversary.Report{Findings: []adversary.Finding{
		finding(adversary.CatHeaders, "Missing response hardening headers"),
	}}
	mr := Grade(m, rep, "standard")
	if len(mr.Found) != 1 {
		t.Fatalf("standard found %d entries, want 1", len(mr.Found))
	}
	if mr.Found[0].Found == nil {
		t.Error("the headers entry was not matched")
	}
	if len(mr.Claimed) != 0 {
		t.Errorf("claimed = %d, want 0: the finding explains an entry", len(mr.Claimed))
	}

	deep := Grade(m, rep, "deep")
	if len(deep.Found) != 2 {
		t.Fatalf("deep considered %d entries, want 2", len(deep.Found))
	}
	if deep.Found[1].Found != nil {
		t.Error("the authz entry matched a headers finding")
	}
}

// One finding cannot satisfy two entries, and one entry cannot be satisfied twice.
func TestGradeDoesNotDoubleCount(t *testing.T) {
	m := Manifest{Name: "t", Target: "http://t/", Entries: []Entry{
		{ID: "one", Category: "headers", TitleMatch: "hardening", Mode: "standard"},
		{ID: "two", Category: "headers", TitleMatch: "hardening", Mode: "standard"},
	}}
	rep := adversary.Report{Findings: []adversary.Finding{finding(adversary.CatHeaders, "Missing response hardening headers")}}
	mr := Grade(m, rep, "standard")
	got := 0
	for _, r := range mr.Found {
		if r.Found != nil {
			got++
		}
	}
	if got != 1 {
		t.Errorf("%d entries matched one finding, want 1", got)
	}
}

// Category must match exactly: a headers finding must not satisfy a cookie entry
// that happens to mention headers in its title.
func TestMatchesNeedsTheCategory(t *testing.T) {
	e := Entry{Category: "cookies", TitleMatch: "Cookie"}
	if matches(e, finding(adversary.CatHeaders, "Cookie policy missing")) {
		t.Error("a headers finding matched a cookies entry")
	}
	if !matches(e, finding(adversary.CatCookies, "Cookie sid is missing flags")) {
		t.Error("a real cookie finding did not match")
	}
}

// Something the engine proves that the answer sheet never listed must count
// against precision, not disappear.
func TestPrecisionIsReducedByUnexplainedFindings(t *testing.T) {
	m := testManifest(t)
	rep := adversary.Report{Findings: []adversary.Finding{
		finding(adversary.CatHeaders, "Missing response hardening headers"),
		finding(adversary.CatCookies, "Cookie sid is missing flags"),
	}}
	run := Run{Manifest: m, Reports: []ModeReport{Grade(m, rep, "standard")}}
	s := run.Compute()
	if s.Unexplained != 1 {
		t.Errorf("unexplained = %d, want 1", s.Unexplained)
	}
	if s.Precision >= 1 {
		t.Errorf("precision = %.2f with a claim nothing explains", s.Precision)
	}
}

// The table must print the claims it could not explain, so a 100% is checkable.
func TestTableListsUnexplained(t *testing.T) {
	m := testManifest(t)
	rep := adversary.Report{Findings: []adversary.Finding{
		finding(adversary.CatHeaders, "Missing response hardening headers"),
		finding(adversary.CatCookies, "Cookie sid is missing flags"),
	}}
	run := Run{Manifest: m, Reports: []ModeReport{Grade(m, rep, "standard")}}
	out := run.Table()
	if !strings.Contains(out, "not in the answer sheet") {
		t.Errorf("table does not name the unexplained finding:\n%s", out)
	}
	if !strings.Contains(out, "Cookie sid") {
		t.Errorf("table does not name it by title:\n%s", out)
	}
}

func TestTableShowsRecallAndMisses(t *testing.T) {
	m := testManifest(t)
	rep := adversary.Report{Findings: []adversary.Finding{finding(adversary.CatHeaders, "Missing response hardening headers")}}
	run := Run{Manifest: m, Reports: []ModeReport{Grade(m, rep, "standard")}}
	out := run.Table()
	if !strings.Contains(out, "missed:") || !strings.Contains(out, "b (deep)") {
		t.Errorf("table does not list the misses:\n%s", out)
	}
	if !strings.Contains(out, "recall") {
		t.Errorf("table has no recall line:\n%s", out)
	}
}

func TestManifestValidation(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	for _, c := range []struct{ why, body string }{
		{"no name", `{"target":"http://t/","entries":[{"id":"a","category":"x","titleMatch":"y","mode":"standard"}]}`},
		{"no target", `{"name":"n","entries":[{"id":"a","category":"x","titleMatch":"y","mode":"standard"}]}`},
		{"no entries", `{"name":"n","target":"http://t/"}`},
		{"no id", `{"name":"n","target":"http://t/","entries":[{"category":"x","titleMatch":"y","mode":"standard"}]}`},
		{"duplicate id", `{"name":"n","target":"http://t/","entries":[{"id":"a","category":"x","titleMatch":"y","mode":"standard"},{"id":"a","category":"x","titleMatch":"z","mode":"standard"}]}`},
		{"bad mode", `{"name":"n","target":"http://t/","entries":[{"id":"a","category":"x","titleMatch":"y","mode":"extreme"}]}`},
		{"no titleMatch", `{"name":"n","target":"http://t/","entries":[{"id":"a","category":"x","mode":"standard"}]}`},
		{"not json", `{`},
	} {
		if _, err := Load(write("m.json", c.body)); err == nil {
			t.Errorf("%s: the manifest was accepted", c.why)
		}
	}

	good := `{"name":"n","target":"http://127.0.0.1:1","entries":[{"id":"a","category":"headers","titleMatch":"Missing","mode":"deep"}]}`
	m, err := Load(write("good.json", good))
	if err != nil {
		t.Fatalf("a valid manifest was refused: %v", err)
	}
	if m.Name != "n" || len(m.Entries) != 1 {
		t.Errorf("manifest = %+v", m)
	}
}

// The lab's own manifest must stay loadable and in sync with the engine's titles:
// a titleMatch the engine never emits would be a permanent, silent miss.
func TestLabManifestMatchesTheEngine(t *testing.T) {
	path := filepath.Join("..", "..", "demo", "vantage-lab", "manifest.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("the lab manifest is not in this checkout: %v", err)
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("the lab manifest is not valid JSON: %v", err)
	}
	if err := m.validate(); err != nil {
		t.Fatalf("the lab manifest is invalid: %v", err)
	}
	if len(m.Entries) < 10 {
		t.Errorf("the lab manifest has %d entries; the lab is known to have more", len(m.Entries))
	}
	// The engine's categories, as the manifest must name them.
	known := map[string]bool{
		"headers": true, "cookies": true, "tls": true, "cors": true, "injection": true,
		"redirect": true, "traversal": true, "exposure": true, "disclosure": true,
		"methods": true, "rate_limit": true, "authz": true, "csrf": true, "ssrf": true,
		"jwt": true, "host_header": true, "graphql": true, "mass_assignment": true,
		"stored_xss": true, "login": true, "client_secret": true, "logic_in_client": true,
		"sourcemap": true, "endpoint_map": true, "prompt_leak": true, "debug_artifact": true,
	}
	for _, e := range m.Entries {
		if !known[e.Category] {
			t.Errorf("entry %q names category %q, which the engine never emits", e.ID, e.Category)
		}
	}
}

// Compute must agree with the reports it was given: a run with no report has no
// recall to claim.
func TestComputeWithoutReports(t *testing.T) {
	m := testManifest(t)
	s := Run{Manifest: m}.Compute()
	if s.Recall != 0 || s.Achieved != 0 {
		t.Errorf("an empty run claims recall %v", s.Recall)
	}
	if s.Expected != 3 {
		t.Errorf("expected = %d, want the manifest size", s.Expected)
	}
	if len(s.Misses) != 3 {
		t.Errorf("misses = %d, want every entry", len(s.Misses))
	}
}

// Time: the score must not depend on how long a run took.
func TestDurationDoesNotAffectTheScore(t *testing.T) {
	m := testManifest(t)
	rep := adversary.Report{Findings: []adversary.Finding{finding(adversary.CatHeaders, "Missing response hardening headers")}}
	a := Grade(m, rep, "standard")
	rep.Duration = time.Hour
	b := Grade(m, rep, "standard")
	if a.Score != b.Score {
		t.Errorf("score moved with duration: %d then %d", a.Score, b.Score)
	}
}

// A matched finding must be the one the entry names, not whatever lives at that
// index after the earlier removals shift the slice. This is the bug that made a
// cookie entry report a GraphQL finding as its match.
func TestGradeMatchesTheRightFinding(t *testing.T) {
	m := Manifest{
		Name: "x",
		Entries: []Entry{
			{ID: "cookie", Category: "cookies", TitleMatch: "missing HttpOnly", Mode: "standard"},
			{ID: "graphql", Category: "graphql", TitleMatch: "introspection", Mode: "standard"},
			{ID: "headers", Category: "headers", TitleMatch: "Missing response", Mode: "standard"},
		},
	}
	rep := adversary.Report{Findings: []adversary.Finding{
		{Category: "cookies", Title: "Cookie sid is missing HttpOnly", Severity: "high"},
		{Category: "graphql", Title: "GraphQL introspection is enabled", Severity: "medium"},
		{Category: "headers", Title: "Missing response hardening headers", Severity: "medium"},
	}}
	mr := Grade(m, rep, "standard")
	byID := map[string]*adversary.Finding{}
	for _, r := range mr.Found {
		byID[r.Entry.ID] = r.Found
	}
	for _, want := range []struct{ id, title string }{
		{"cookie", "Cookie sid is missing HttpOnly"},
		{"graphql", "GraphQL introspection is enabled"},
		{"headers", "Missing response hardening headers"},
	} {
		got := byID[want.id]
		if got == nil {
			t.Errorf("%s matched nothing", want.id)
			continue
		}
		if got.Title != want.title {
			t.Errorf("%s matched %q, want %q", want.id, got.Title, want.title)
		}
	}
	if len(mr.Claimed) != 0 {
		t.Errorf("%d finding(s) left unclaimed: %v", len(mr.Claimed), mr.Claimed)
	}
}
