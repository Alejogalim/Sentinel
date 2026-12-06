package adversary

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sampleFinding is one row shaped exactly like a real lab finding, so the
// normalization is asserted against the rows the product actually produces.
type sampleFinding struct {
	f   Finding
	why string
}

// labFindings are real findings this engine produced against demo/vantage-lab,
// one per class, with the evidence text trimmed to its first clause.
func labFindings() []sampleFinding {
	return []sampleFinding{
		{why: "cookie flags", f: Finding{
			Category: CatCookies,
			Title:    "Session cookie is readable by scripts and sent over plain HTTP",
			Location: Location{URL: "http://127.0.0.1:8091"},
			Evidence: "lab_session is missing HttpOnly, Secure and SameSite",
		}},
		{why: "hardening headers", f: Finding{
			Category: CatHeaders,
			Title:    "Missing response hardening headers",
			Location: Location{URL: "http://127.0.0.1:8091"},
			Evidence: "no Content-Security-Policy, X-Content-Type-Options or Referrer-Policy",
		}},
		{why: "endpoint map in a source file", f: Finding{
			Category: CatEndpoints,
			Title:    "API map exposed",
			Location: Location{File: "main.go", Line: 42},
			Evidence: "/api/notes, /api/users, /admin",
		}},
		{why: "endpoint map in a second file", f: Finding{
			Category: CatEndpoints,
			Title:    "API map exposed",
			Location: Location{File: "lab_test.go", Line: 7},
			Evidence: "/api/notes",
		}},
		{why: "banner disclosure", f: Finding{
			Category: CatDisclosure,
			Title:    "Server banner discloses software versions",
			Location: Location{URL: "http://127.0.0.1:8091"},
			Evidence: "Server: vantage-lab/0.1 Go/1.27",
		}},
		{why: "no rate limit", f: Finding{
			Category: CatRateLimit,
			Title:    "No rate limit observed on a public route",
			Location: Location{URL: "http://127.0.0.1:8091/api/notes"},
			Evidence: "12 requests in 400ms, all 200",
		}},
		{why: "a secret in the bundle", f: Finding{
			Category: CatSecret,
			Title:    "Secret in shipped code",
			Location: Location{File: "web/src/lib/client.ts", Line: 12},
			Evidence: "STRIPE_KEY sk_live_…",
		}},
		{why: "source map published", f: Finding{
			Category: CatSourcemap,
			Title:    "Source map published with the bundle",
			Location: Location{URL: "http://127.0.0.1:8091/app.js.map"},
			Evidence: "200, 48 KB, sourcesContent present",
		}},
		{why: "debug leftover", f: Finding{
			Category: CatDebug,
			Title:    "Debug logging left in shipped code",
			Location: Location{File: "web/src/lib/api.ts", Line: 88},
			Evidence: "console.log(token)",
		}},
		{why: "IDOR", f: Finding{
			Category: CatAuthz,
			Title:    "Object read without an ownership check",
			Location: Location{URL: "http://127.0.0.1:8091/api/notes/2", Param: "id"},
			Evidence: "GET /api/notes/2 returned another user's note",
		}},
		{why: "open redirect", f: Finding{
			Category: CatRedirect,
			Title:    "Open redirect follows an attacker-supplied address",
			Location: Location{URL: "http://127.0.0.1:8091/login?next=/home", Param: "next"},
			Evidence: "next=https://example.test landed on example.test",
		}},
		{why: "guessable JWT", f: Finding{
			Category: CatJWT,
			Title:    "Session token is signed with a guessable secret",
			Location: Location{URL: "http://127.0.0.1:8091/api/me"},
			Evidence: "HS256 accepted the secret 'secret'",
		}},
		{why: "stored XSS", f: Finding{
			Category: CatStoredXSS,
			Title:    "Stored script executes in another visitor's session",
			Location: Location{URL: "http://127.0.0.1:8091/api/notes", Param: "content"},
			Evidence: "marker came back unescaped in the notes list",
		}},
	}
}

func TestFingerprintIsStableAcrossRuns(t *testing.T) {
	for _, s := range labFindings() {
		if got := Fingerprint(s.f); got != Fingerprint(s.f) {
			t.Errorf("%s: fingerprint changed between two calls", s.why)
		}
		if len(Fingerprint(s.f)) != 64 {
			t.Errorf("%s: fingerprint is %d hex chars, want 64", s.why, len(Fingerprint(s.f)))
		}
	}
}

// The noise a real rerun adds: a different port, a line that moved, a probe
// value in the query string, a trailing slash, a different case in the host.
func TestFingerprintIgnoresRerunNoise(t *testing.T) {
	cases := []struct {
		why     string
		a, b    Finding
		differs bool
	}{
		{
			why: "a loopback port is not part of the weakness",
			a:   Finding{Category: CatHeaders, Title: "Missing response hardening headers", Location: Location{URL: "http://127.0.0.1:8091"}},
			b:   Finding{Category: CatHeaders, Title: "Missing response hardening headers", Location: Location{URL: "http://127.0.0.1:8092"}},
		},
		{
			why: "a line number moves when code above it is edited",
			a:   Finding{Category: CatDebug, Title: "Debug logging left in shipped code", Location: Location{File: "web/src/lib/api.ts", Line: 88}},
			b:   Finding{Category: CatDebug, Title: "Debug logging left in shipped code", Location: Location{File: "web/src/lib/api.ts", Line: 91}},
		},
		{
			why: "the same probe with a different value is the same weakness",
			a:   Finding{Category: CatInjection, Title: "Boolean injection changes the response", Location: Location{URL: "http://127.0.0.1:8091/search?q=abc", Param: "q"}},
			b:   Finding{Category: CatInjection, Title: "Boolean injection changes the response", Location: Location{URL: "http://127.0.0.1:8091/search?q=zzz", Param: "q"}},
		},
		{
			why: "a trailing slash and a fragment address the same resource",
			a:   Finding{Category: CatCORS, Title: "Wildcard CORS origin", Location: Location{URL: "http://127.0.0.1:8091/api/"}},
			b:   Finding{Category: CatCORS, Title: "Wildcard CORS origin", Location: Location{URL: "http://127.0.0.1:8091/api#top"}},
		},
		{
			why: "host case is not meaningful",
			a:   Finding{Category: CatHeaders, Title: "Missing response hardening headers", Location: Location{URL: "http://LOCALHOST:8091/"}},
			b:   Finding{Category: CatHeaders, Title: "Missing response hardening headers", Location: Location{URL: "http://localhost/"}},
		},
		{
			why: "a Windows path separator is the same file",
			a:   Finding{Category: CatSecret, Title: "Secret in shipped code", Location: Location{File: `web\src\lib\client.ts`}},
			b:   Finding{Category: CatSecret, Title: "Secret in shipped code", Location: Location{File: "web/src/lib/client.ts"}},
		},
		{
			why: "a severity change is the same finding",
			a:   Finding{Severity: High, Category: CatHeaders, Title: "Missing response hardening headers", Location: Location{URL: "http://a.test/"}},
			b:   Finding{Severity: Critical, Category: CatHeaders, Title: "Missing response hardening headers", Location: Location{URL: "http://a.test/"}},
		},
		{
			why:     "a different file is a different finding",
			a:       Finding{Category: CatDebug, Title: "Debug logging left in shipped code", Location: Location{File: "a.ts"}},
			b:       Finding{Category: CatDebug, Title: "Debug logging left in shipped code", Location: Location{File: "b.ts"}},
			differs: true,
		},
		{
			why:     "a different path on the same host is a different finding",
			a:       Finding{Category: CatRateLimit, Title: "No rate limit observed on a public route", Location: Location{URL: "http://127.0.0.1:8091/api/notes"}},
			b:       Finding{Category: CatRateLimit, Title: "No rate limit observed on a public route", Location: Location{URL: "http://127.0.0.1:8091/api/users"}},
			differs: true,
		},
		{
			why:     "a different category is a different finding even with one title",
			a:       Finding{Category: CatInjection, Title: "Input reaches a sink unescaped", Location: Location{URL: "http://a.test/s"}},
			b:       Finding{Category: CatTraversal, Title: "Input reaches a sink unescaped", Location: Location{URL: "http://a.test/s"}},
			differs: true,
		},
	}
	for _, c := range cases {
		got, want := Fingerprint(c.a), Fingerprint(c.b)
		if c.differs {
			if got == want {
				t.Errorf("%s: fingerprints matched, they must differ", c.why)
			}
			continue
		}
		if got != want {
			t.Errorf("%s:\n a=%s\n b=%s\n key a=%s\n key b=%s", c.why, got, want, fingerprintKey(c.a), fingerprintKey(c.b))
		}
	}
}

// The rows the screen shows must not collide, or one fix would close another.
func TestLabFindingsHaveDistinctFingerprints(t *testing.T) {
	seen := map[string]string{}
	for _, s := range labFindings() {
		fp := Fingerprint(s.f)
		if other, ok := seen[fp]; ok {
			t.Errorf("%q and %q collide on %s", other, s.why, fp[:16])
		}
		seen[fp] = s.why
	}
}

// Two secrets in one file share category, title and location. The evidence has
// to keep them apart, and it has to do so in both directions of the run.
func TestAssignFingerprintsDisambiguatesWithEvidence(t *testing.T) {
	base := Finding{
		Category: CatSecret,
		Title:    "Secret in shipped code",
		Location: Location{File: "web/src/lib/client.ts"},
	}
	a := base
	a.Evidence = "AWS key AKIA…"
	b := base
	b.Evidence = "Stripe key sk_live_…"
	single := base
	single.Location = Location{File: "web/src/lib/config.ts"}
	single.Evidence = "only one secret here"

	fs := []Finding{a, b, single}
	AssignFingerprints(fs)

	if fs[0].Fingerprint == fs[1].Fingerprint {
		t.Fatalf("two secrets in one file share a fingerprint: %s", fs[0].Fingerprint)
	}
	if fs[0].Fingerprint == "" || fs[1].Fingerprint == "" {
		t.Fatalf("fingerprints were not assigned: %+v", fs[:2])
	}
	// A lone finding must keep the plain fingerprint, or adding a second secret
	// to one file would silently re-open the first one.
	if again := Fingerprint(single); fs[2].Fingerprint != again {
		t.Errorf("unique finding got %q, want the plain fingerprint %q", fs[2].Fingerprint, again)
	}
}

// AssignFingerprints must be idempotent: a report reconciled twice (a rerun of
// the store step) may not drift.
func TestAssignFingerprintsIsStable(t *testing.T) {
	fs := []Finding{{Category: CatSecret, Title: "Secret in shipped code", Location: Location{File: "a.ts"}, Evidence: "x"}}
	AssignFingerprints(fs)
	first := fs[0].Fingerprint
	AssignFingerprints(fs)
	if fs[0].Fingerprint != first {
		t.Errorf("second assignment = %q, want %q", fs[0].Fingerprint, first)
	}
}

// A finding with neither a url nor a file still needs a stable identity: the
// static agent can report app-wide weaknesses.
func TestFingerprintWithoutLocation(t *testing.T) {
	f := Finding{Category: CatLogic, Title: "Business rule runs only in the client"}
	fp := Fingerprint(f)
	if len(fp) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex chars", fp)
	}
	f2 := f
	f2.Evidence = "the price is recomputed in the browser"
	if Fingerprint(f2) != fp {
		t.Error("one finding with no location of its own became a disambiguated pair")
	}
	fs := []Finding{f, f2}
	AssignFingerprints(fs)
	if fs[0].Fingerprint == "" || fs[1].Fingerprint == "" {
		t.Fatalf("fingerprints were not assigned: %+v", fs)
	}
	if fs[0].Fingerprint == fs[1].Fingerprint {
		t.Error("two locationless findings with different evidence must not collide")
	}
}

// Parsing must never be the reason a fingerprint changes: an address the parser
// rejects is still fingerprinted, and stably.
func TestNormURLKeepsUnparseableAddressesStable(t *testing.T) {
	bad := "http://[::1" // unterminated IPv6 literal
	if got, want := normURL(bad), strings.ToLower(bad); got != want {
		t.Errorf("normURL(%q) = %q, want %q", bad, got, want)
	}
	if normURL(bad) != normURL(bad) {
		t.Error("normURL is not deterministic for an unparseable address")
	}
}

// paramNames must not leak values into the identity, and must not depend on the
// order the target happened to send them in.
func TestParamNamesIgnoresValuesAndOrder(t *testing.T) {
	a, _ := url.Parse("http://a.test/p?b=2&a=1")
	b, _ := url.Parse("http://a.test/p?a=xyz&b=999")
	if got, want := paramNames(a), "a&b"; got != want {
		t.Errorf("paramNames = %q, want %q", got, want)
	}
	if paramNames(a) != paramNames(b) {
		t.Error("query values changed the parameter shape")
	}
	none, _ := url.Parse("http://a.test/p")
	if paramNames(none) != "" {
		t.Errorf("paramNames(no query) = %q, want empty", paramNames(none))
	}
}

// Depth is recorded by the stage that emits the finding, because a category can
// be reached at more than one depth: the boolean-SQL probe is deep, and reports
// itself as an injection finding a standard run could also produce.
func TestRunStampsDepthFromTheStage(t *testing.T) {
	s := newSim(Target{Kind: "url", URL: "http://127.0.0.1:1"}, Options{})

	s.depth = 0
	s.add(Finding{Category: CatHeaders, Title: "standard finding"})
	s.depth = 1
	s.add(Finding{Category: CatInjection, Title: "deep injection"})
	s.depth = 2
	s.add(Finding{Category: CatStoredXSS, Title: "intrusive write"})
	// A finding that names its own depth keeps it.
	s.depth = 1
	s.add(Finding{Category: CatAuthz, Title: "explicit", Depth: 2})

	want := []int{0, 1, 2, 2}
	for i, f := range s.findings {
		if f.Depth != want[i] {
			t.Errorf("%q depth = %d, want %d", f.Title, f.Depth, want[i])
		}
	}
}

// The static stage runs in every mode, so it must not inherit the depth of the
// stage before it. Otherwise a source finding would be stamped "deep" and a
// standard rescan could never close it.
func TestStaticFindingsAreStandardDepth(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.js"), []byte("console.log('token', 'abc')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Target{Kind: "folder", Root: root}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Skip("the folder produced no static finding to check")
	}
	for _, f := range rep.Findings {
		if f.Depth != 0 {
			t.Errorf("%q has depth %d, want 0: a folder read is a standard-mode check", f.Title, f.Depth)
		}
	}
}
