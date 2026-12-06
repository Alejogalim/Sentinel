package adversary

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// A bare host:port is a target the scope guard accepts, so a deep run must not
// panic on it: the normalized URL has to reach the simulation.
func TestBareHostPortDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html>ok</html>")
	}))
	defer srv.Close()
	bare := strings.TrimPrefix(srv.URL, "http://")
	rep, err := Run(context.Background(), Target{Kind: "url", URL: bare}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run(%q): %v", bare, err)
	}
	if rep.Target != "http://"+bare {
		t.Errorf("Target = %q, want the normalized URL", rep.Target)
	}
}

// deleting the wrong record is data loss under intrusive consent.
func TestCleanupNeverDeletesAPreexistingRecord(t *testing.T) {
	var mu sync.Mutex
	var deletes []string
	mux := http.NewServeMux()
	mux.HandleFunc("/notes/create", func(w http.ResponseWriter, r *http.Request) {
		// A create answer with no id of its own: the old code took userId.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"userId":1,"created":true}`)
	})
	mux.HandleFunc("/notes/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, DELETE, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodDelete {
			mu.Lock()
			deletes = append(deletes, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":1,"email":"ada@example.com","role":"admin"}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="/notes/create"><input name="content"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, Intrusive: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	mu.Lock()
	got := strings.Join(deletes, ",")
	mu.Unlock()
	if got != "" {
		t.Errorf("intrusive run deleted %q: cleanup must never guess an id", got)
	}
	if !containsNote(rep.Notes, "named no id for it") {
		t.Errorf("an unidentifiable record must be reported, notes = %v", rep.Notes)
	}
}

func containsNote(notes []string, want string) bool {
	for _, n := range notes {
		if strings.Contains(n, want) {
			return true
		}
	}
	return false
}

// A Location on another origin must never be followed, let alone deleted.
func TestCleanupRefusesCrossOriginLocation(t *testing.T) {
	var mu sync.Mutex
	var foreign []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		foreign = append(foreign, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/notes/create", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", other.URL+"/item/7")
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("/notes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":1,"email":"a@b.c","role":"admin"}]`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="/notes/create"><input name="content"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if _, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, Intrusive: true}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, f := range foreign {
		if strings.HasPrefix(f, "DELETE") {
			t.Fatalf("a DELETE left the target's origin: %v", foreign)
		}
	}
}

// The generated middleware must never be handed a nil handler.
func TestHeaderFixHandlesNilHandler(t *testing.T) {
	root := t.TempDir()
	src := `package main

import "net/http"

func main() {
	http.ListenAndServe(":8080", nil)
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	fixes, err := Suggest(root, Report{Kind: "folder", Findings: []Finding{{
		ID: "V-001", Category: CatHeaders, Severity: Medium, Autofix: true,
	}}})
	if err != nil {
		t.Fatalf("Suggest: %v", err)
	}
	if len(fixes) != 1 {
		t.Fatalf("fixes = %d, want 1", len(fixes))
	}
	if strings.Contains(fixes[0].Diff, "SecurityHeaders(nil)") {
		t.Fatalf("the patch wraps a nil handler:\n%s", fixes[0].Diff)
	}
	if !strings.Contains(fixes[0].Diff, "SecurityHeaders(http.DefaultServeMux)") {
		t.Errorf("nil must map to the default mux:\n%s", fixes[0].Diff)
	}
}

// A JSON echo of the payload is not reflected XSS.
func TestReflectedXSSNeedsHTML(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"query":%q,"results":[]}`, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/api/search?q=1">search</a></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.CWE == "CWE-79" {
			t.Errorf("JSON echo reported as XSS: %+v", f)
		}
	}
}

// An app that answers every path with its own shell must not produce a
// forced-browsing finding per path.
func TestForcedBrowsingIgnoresDynamicShell(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><meta name="csrf" content="%s"></head><body>shell</body></html>`,
			randHex(8))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatAuthz && strings.Contains(f.Title, "publicly reachable") {
			t.Errorf("SPA fallback reported as forced browsing: %s (%s)", f.Title, f.Evidence)
		}
	}
}

// A same-origin login redirect that carries the value is not an open redirect.
func TestOpenRedirectComparesHost(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login?next="+r.URL.Query().Get("next"), http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/go?next=/home">go</a></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatRedirect {
			t.Errorf("same-origin redirect reported as open: %s", f.Evidence)
		}
	}
}

// A proxy banner without a version is not a version leak.
func TestBannerNeedsAVersion(t *testing.T) {
	serve := func(banner string) Report {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", banner)
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			fmt.Fprint(w, "<html>ok</html>")
		})
		srv := httptest.NewServer(h)
		defer srv.Close()
		rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return rep
	}
	for _, f := range serve("nginx").Findings {
		if f.Category == CatDisclosure && strings.Contains(f.Title, "banner") {
			t.Errorf("a bare product name was reported as a version leak: %s", f.Evidence)
		}
	}
	found := false
	for _, f := range serve("nginx/1.24.0").Findings {
		if f.Category == CatDisclosure && strings.Contains(f.Title, "banner") {
			found = true
		}
	}
	if !found {
		t.Error("a banner with a version was not reported")
	}
}

// A login form protected by a CSRF token cannot be probed: 403 is the token,
// not a wrong password.
func TestLoginProbeSkipsTokenForms(t *testing.T) {
	attempts := 0
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mu.Lock()
			attempts++
			mu.Unlock()
			http.Error(w, "bad csrf token", http.StatusForbidden)
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="/api/login">
<input name="email"><input name="password"><input type="hidden" name="csrf" value="real"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, Intrusive: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatLogin {
			t.Errorf("a CSRF-protected login was reported as unthrottled: %s", f.Evidence)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 0 {
		t.Errorf("login submitted %d credential attempt(s) despite a token field", attempts)
	}
}

// A public catalogue of shops with an address is not IDOR.
func TestIDORIgnoresPublicCatalogue(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/products", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":1,"name":"Cafe","address":"1 Main St"},{"id":2,"name":"Bakery","address":"2 Main St"}]`)
	})
	mux.HandleFunc("/api/products/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch strings.TrimPrefix(r.URL.Path, "/api/products/") {
		case "1":
			fmt.Fprint(w, `{"id":1,"name":"Cafe","address":"1 Main St"}`)
		case "2":
			fmt.Fprint(w, `{"id":2,"name":"Bakery","address":"2 Main St"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/api/products">products</a></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.CWE == "CWE-639" || f.Category == CatAuthz && strings.Contains(f.Title, "readable by id") {
			t.Errorf("public catalogue reported as IDOR: %s / %s", f.Title, f.Evidence)
		}
	}
}

// A real user table without a session is still reported.
func TestIDORStillFindsPrivateCollection(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":11,"email":"ada@example.com","role":"admin"}]`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "12") {
			fmt.Fprint(w, `{"id":12,"email":"grace@example.com","role":"user"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/api/users">users</a></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.CWE == "CWE-639" {
			return
		}
	}
	t.Fatalf("a private user table was not reported: %v", titles(rep.Findings))
}

// A neighbour whose id merely appears as a digit in a timestamp is still IDOR.
func TestIDORIgnoresDigitSubstring(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":1,"email":"alice@example.com","createdAt":"2026-11-01T10:00:00Z"}]`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "2") {
			fmt.Fprint(w, `{"id":2,"email":"bob@example.com","role":"user"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/api/users">users</a></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.CWE == "CWE-639" {
			return
		}
	}
	t.Fatalf("a user table with a timestamp was not reported: %v", titles(rep.Findings))
}

// An empty run must serialise arrays, not null: the screen maps over them.
func TestEmptyRunSerialisesArrays(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("# hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Target{Kind: "folder", Root: root}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	// notes is optional on the wire; findings and steps are arrays the screen
	// maps over, so they must never be null.
	for _, want := range []string{`"findings":[]`, `"steps":[`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("payload is missing %s: %s", want, body)
		}
	}
}

// A WAF that answers 403 to every login attempt has not tested throttling.
func TestLoginProbeNeedsACredentialCheck(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><form method="post" action="/api/login">
<input name="username"><input name="password"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, Intrusive: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatLogin {
			t.Errorf("a blanket 403 was reported as a missing rate limit: %s", f.Evidence)
		}
	}
}

// A real page rendered inside the app's layout is not the 404 fallback.
func TestForcedBrowsingKeepsRealPageInSharedLayout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Admin</title></head><body><nav>menu</nav><main>role admin panel</main><footer>f</footer></body></html>`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Not found</title></head><body><nav>menu</nav><main>nothing here</main><footer>f</footer></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatAuthz && strings.Contains(f.Title, "Administrative page") {
			return
		}
	}
	t.Fatalf("a real admin page inside the shared layout was dropped: %v", titles(rep.Findings))
}

// The same weakness on two pages is one row with a count, not two rows.
func TestDedupeCollapsesRepeats(t *testing.T) {
	fs := []Finding{
		{Category: CatCSRF, Title: "State-changing form has no anti-CSRF token", Location: Location{URL: "http://a/x"}},
		{Category: CatCSRF, Title: "State-changing form has no anti-CSRF token", Location: Location{URL: "http://a/y"}},
		{Category: CatCSRF, Title: "State-changing form has no anti-CSRF token", Location: Location{URL: "http://a/x"}},
		{Category: CatHeaders, Title: "Missing response hardening headers", Location: Location{URL: "http://a/"}},
	}
	out := dedupe(fs)
	if len(out) != 2 {
		t.Fatalf("dedupe = %d rows, want 2: %+v", len(out), out)
	}
	if !strings.Contains(out[0].Evidence, "1 more like it") && !strings.Contains(out[0].Evidence, "2 more like it") {
		t.Errorf("the collapsed row does not say how many: %q", out[0].Evidence)
	}
}
