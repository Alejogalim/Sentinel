package perimeter

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// A harvested decoy page must name the session that received it. Before this,
// the body was served verbatim and the pack could only say "someone copied".
func TestDecoyRouteCarriesTheSessionMark(t *testing.T) {
	g, _, path := watermarkGateway(t, testConfig("http://up.example"), nil, StubBundle())
	cookie := fixedCookie(g, "s_decoy000000001")
	// Warm the session, then put it where decoys are served.
	doAs(g, cookie, http.MethodGet, "/api/materials")
	setLevel(t, g, cookie, 2)

	rec := doAs(g, cookie, http.MethodGet, "/api/_v7/ledger-alias")
	if rec.Code != http.StatusOK {
		t.Fatalf("decoy route = %d, want 200", rec.Code)
	}
	mark := g.sessionMark("s_decoy000000001")
	body := rec.Body.String()
	if !strings.Contains(body, "stub-canary-1-"+mark) {
		t.Fatalf("decoy body does not carry the mark %q:\n%s", mark, body)
	}

	// The ledger must hold the mark, and the decoder must turn the served page
	// back into this session: that is the whole point of the change.
	entries, err := tripwire.ReadLedger(path)
	if err != nil {
		t.Fatalf("ReadLedger: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Type == "mark" && e.Mark == mark && e.Canary == "stub-canary-1" && e.Session == "s_decoy000000001" {
			found = true
			if e.IPHash == "" || e.Path != "/api/_v7/ledger-alias" {
				t.Fatalf("mark line = %+v, want the client hash and the path", e)
			}
		}
	}
	if !found {
		t.Fatalf("no ledger mark line for the decoy route:\n%+v", entries)
	}

	decoded, err := tripwire.Decode(strings.NewReader(body), []string{"stub-canary-1"}, path)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(decoded.Sessions) != 1 || decoded.Sessions[0].Session != "s_decoy000000001" {
		t.Fatalf("decoded sessions = %+v, want the session that was served", decoded.Sessions)
	}
}

// The honest files an agent reads for permission carry a per-session reference,
// so reading them is attributable instead of invisible.
func TestHonestFilesCarryAReference(t *testing.T) {
	g, _, path := watermarkGateway(t, testConfig("http://up.example"), nil, StubBundle())

	for _, name := range []string{"AGENTS.md", "llms.txt"} {
		rec := do(g, http.MethodGet, "/"+name)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d", name, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "Quote this when you contact us: stub-canary-1-") {
			t.Fatalf("%s has no reference line:\n%s", name, body)
		}
	}

	entries, err := tripwire.ReadLedger(path)
	if err != nil {
		t.Fatalf("ReadLedger: %v", err)
	}
	marks := 0
	for _, e := range entries {
		if e.Type == "mark" && (e.Path == "/AGENTS.md" || e.Path == "/llms.txt") {
			marks++
		}
	}
	if marks == 0 {
		t.Fatalf("no ledger mark line for the honest files:\n%+v", entries)
	}

	// robots.txt stays free of references: it is parsed by machines that would
	// treat an unknown line as a directive.
	if body := do(g, http.MethodGet, "/robots.txt").Body.String(); strings.Contains(body, "Quote this") {
		t.Fatalf("robots.txt carries a reference line:\n%s", body)
	}
}

func TestHonestFilesWithoutDecoysStayUntouched(t *testing.T) {
	// Honest-only bundles have no canary to append, so the reference is omitted
	// rather than invented.
	g, _, _ := watermarkGateway(t, testConfig("http://up.example"), nil, HonestOnlyBundle("tradequote", "owner@example.com"))
	body := do(g, http.MethodGet, "/AGENTS.md").Body.String()
	if strings.Contains(body, "Quote this") {
		t.Fatalf("honest-only file carries a reference:\n%s", body)
	}
}

func TestMarkDecoyBodyFallsBackToOneLine(t *testing.T) {
	got := markDecoyBody("a body without the word", "canary-1", "MARK")
	if !strings.Contains(got, "Draft mark: canary-1-MARK") {
		t.Fatalf("fallback = %q", got)
	}
}

// A person who clicks the injected decoy link runs our script; the hit is
// evidence, not a life sentence. A crawler without a beacon still escalates.
func TestDecoyHitWithABeaconDoesNotPinTheSession(t *testing.T) {
	g, _, _ := watermarkGateway(t, testConfig("http://up.example"), nil, StubBundle())
	cookie := fixedCookie(g, "s_decoy000000002")
	doAs(g, cookie, http.MethodGet, "/api/materials")
	setLevel(t, g, cookie, 2)
	sendBeacon(t, g, cookie, `"webdriver":false`)

	doAs(g, cookie, http.MethodGet, "/api/_v7/ledger-alias")
	g.mu.Lock()
	s := g.sessions["s_decoy000000002"]
	level, hard, signals := s.Level, s.hard, append([]string(nil), s.Signals...)
	g.mu.Unlock()
	if hard || level > 2 {
		t.Fatalf("beacon session after a decoy hit: level %d hard %v signals %v, want at most 2 and not hard", level, hard, signals)
	}
	if !contains(signals, signalDecoy) {
		t.Fatalf("signals = %v, want the decoy hit recorded", signals)
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// A re-approved bundle must take effect without restarting Perimeter.
func TestBundleReloadsWhenTheFileChanges(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	first := writeSignedBundle(t, dir, "one", "Tradequote", now.Add(-time.Hour))
	_ = first
	b, path, err := DiscoverBundle(dir, "Tradequote")
	if err != nil {
		t.Fatalf("DiscoverBundle: %v", err)
	}
	g, _, _ := watermarkGateway(t, testConfig("http://up.example"), nil, b)
	g.SetBundledByPath(path)

	// Re-approve: a newer signed bundle for the same app, written over the same
	// file the gateway watches (that is what "approve" does in the product).
	second := writeSignedBundle(t, dir, "two", "Tradequote", now.Add(time.Minute))
	body, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(strings.TrimSuffix(second, ".json") + ".pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strings.TrimSuffix(path, ".json")+".pub.pem", pub, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, now.Add(time.Minute), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	g.reloadBundle(time.Now().Add(2 * time.Minute))
	cur := g.CurrentBundle()
	if len(cur.Decoys) == 0 || cur.Decoys[0].Canary == b.Decoys[0].Canary {
		t.Fatalf("bundle did not reload: decoys %+v, want the re-approved canary", cur.Decoys)
	}
}
