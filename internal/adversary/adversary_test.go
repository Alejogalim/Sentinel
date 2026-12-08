package adversary

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// fakeAI records the prompt and answers with a fixed plan.
type fakeAI struct{ prompt string }

func (f *fakeAI) Chat(_ context.Context, msgs []ai.Message, _ ai.ChatOpts) (ai.Reply, error) {
	if len(msgs) > 0 {
		f.prompt = msgs[len(msgs)-1].Content
	}
	return ai.Reply{Text: "Fix V-001 first.", Model: "fake-model"}, nil
}

// The judge receives ids, titles and locations only: evidence can contain a
// secret, and that must never leave the machine with the plan request.
func TestJudgeGetsNoEvidence(t *testing.T) {
	srv := httptest.NewServer(vulnerableApp())
	defer srv.Close()

	fake := &fakeAI{}
	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL},
		Options{AI: fake, Model: "fake-model"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(fake.prompt, "V-001") {
		t.Errorf("prompt cites no finding id:\n%s", fake.prompt)
	}
	for _, leak := range []string{"sqlite3.OperationalError", "not-a-real-key", "root:x:0:0"} {
		if strings.Contains(fake.prompt, leak) {
			t.Errorf("prompt carries evidence %q:\n%s", leak, fake.prompt)
		}
	}
	if rep.Summary != "Fix V-001 first." || rep.Model != "fake-model" {
		t.Errorf("summary/model = %q/%q", rep.Summary, rep.Model)
	}
}

func TestCheckURLScope(t *testing.T) {
	cases := []struct {
		raw     string
		wantErr bool
	}{
		{"http://127.0.0.1:8080", false},
		{"http://localhost:8080", false},
		{"127.0.0.1:8080", false},
		{"http://[::1]:8080", false},
		{"http://10.1.2.3", false},
		{"http://192.168.1.10/app", false},
		{"https://example.com", true},
		{"http://8.8.8.8", true},
		{"ftp://127.0.0.1", true},
		{"http://user:pass@127.0.0.1", true},
	}
	for _, c := range cases {
		_, err := CheckURL(context.Background(), c.raw, false)
		if (err != nil) != c.wantErr {
			t.Errorf("CheckURL(%q) error = %v, want error %v", c.raw, err, c.wantErr)
		}
		if c.wantErr && !errors.Is(err, ErrOutOfScope) && err != nil && strings.Contains(c.raw, "example.com") {
			t.Errorf("CheckURL(%q) = %v, want ErrOutOfScope", c.raw, err)
		}
	}
}

// vulnerableApp is the fixture the probe agent has to find. Each route is one
// class of weakness; the test asserts the run names all of them.
func vulnerableApp() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ref: refs/heads/main\n")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "DEMO_API_KEY=not-a-real-key\n")
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			fmt.Fprint(w, `sqlite3.OperationalError: near "'": syntax error`)
			return
		}
		file := r.URL.Query().Get("file")
		if strings.Contains(file, "etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		fmt.Fprintf(w, `<div>%s</div>`, q)
	})
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if strings.HasPrefix(next, "http") {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		fmt.Fprint(w, "<p>page</p>")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express/4.0.0")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
		fmt.Fprint(w, `<a href="/page?next=/home">page</a>
<form method="get" action="/search"><input name="q"><input name="file"></form>`)
	})
	return mux
}

func TestRunFindsTheFixture(t *testing.T) {
	srv := httptest.NewServer(vulnerableApp())
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	for _, f := range rep.Findings {
		t.Logf("%s %-8s %-12s %s", f.ID, f.Severity, f.Category, f.Title)
	}

	want := map[Category]bool{
		CatHeaders:   false,
		CatCookies:   false,
		CatExposure:  false,
		CatInjection: false, // reflected XSS and SQL error
		CatRedirect:  false,
		CatTraversal: false,
	}
	xss, sqli := false, false
	for _, f := range rep.Findings {
		if _, ok := want[f.Category]; ok {
			want[f.Category] = true
		}
		switch f.CWE {
		case "CWE-79":
			xss = true
		case "CWE-89":
			sqli = true
		}
	}
	for cat, found := range want {
		if !found {
			t.Errorf("no %s finding; got %d findings: %v", cat, len(rep.Findings), titles(rep.Findings))
		}
	}
	if !xss || !sqli {
		t.Errorf("xss=%v sqli=%v, want both proved", xss, sqli)
	}
	if rep.Score >= 100 || rep.Score < 0 {
		t.Errorf("Score = %d, want below 100", rep.Score)
	}
	if len(rep.Steps) < 4 {
		t.Errorf("steps = %d, want a transcript of at least 4", len(rep.Steps))
	}
	if rep.Summary == "" {
		t.Error("Summary is empty; a rules-only run must still explain itself")
	}
	for i, f := range rep.Findings {
		if want := fmt.Sprintf("V-%03d", i+1); f.ID != want {
			t.Fatalf("finding %d id = %q, want %q (ids must be sorted, worst first)", i, f.ID, want)
		}
	}
}

// deepApp is the target a deep run has to dismantle: forced-browsable admin,
// an object API with emails, a URL fetcher, GraphQL introspection, a weak JWT,
// a blind SQL comparison and a token-less form.
func deepApp() http.Handler {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","role":"admin"}`))
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(header + "." + claims))
	token := header + "." + claims + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	mux := http.NewServeMux()
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":1,"email":"ada@example.com","role":"admin"}]`)
	})
	mux.HandleFunc("/api/users/2", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":2,"email":"grace@example.com","role":"user"}`)
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<h1>Admin panel</h1><p>users, billing, keys</p>")
	})
	mux.HandleFunc("/api/fetch", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if u == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		res, err := http.Get(u) // the vulnerability: the server follows the caller's URL
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		fmt.Fprint(w, "fetched")
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// A real query parser: equal operands match, unequal ones do not.
		no := strings.Contains(q, "'1'='2") || strings.Contains(q, "'2'='1")
		yes := strings.Contains(q, "'1'='1") || strings.Contains(q, "'2'='2")
		if no && !yes {
			fmt.Fprint(w, "no materials match your search, try another category")
			return
		}
		fmt.Fprint(w, "results: 17 materials match your search in this category")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Path: "/"})
		fmt.Fprintf(w, `<html><body><link rel="canonical" href="http://%s/">
<a href="/api/users">users</a><a href="/api/fetch?url=/health">fetch</a>
<a href="/search?q=widgets">search</a>
<form method="post" action="/api/quotes"><input name="sku"></form></body></html>`, r.Host)
	})
	return mux
}

func TestDeepFindsActiveWeaknesses(t *testing.T) {
	srv := httptest.NewServer(deepApp())
	defer srv.Close()

	// A standard run must not touch the active checks.
	standard, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{})
	if err != nil {
		t.Fatalf("standard Run: %v", err)
	}
	for _, f := range standard.Findings {
		switch f.Category {
		case CatAuthz, CatSSRF, CatGraphQL, CatJWT, CatCSRF, CatHost:
			t.Errorf("standard run reported %s (%s) without deep mode", f.Category, f.Title)
		}
	}

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, AllowRemote: false})
	if err != nil {
		t.Fatalf("deep Run: %v", err)
	}
	if rep.Mode != "deep" {
		t.Errorf("Mode = %q, want deep", rep.Mode)
	}
	for _, f := range rep.Findings {
		t.Logf("%s %-8s %-12s %s", f.ID, f.Severity, f.Category, f.Title)
	}
	want := map[Category]bool{
		CatAuthz: false, CatSSRF: false, CatGraphQL: false, CatJWT: false, CatCSRF: false, CatHost: false,
	}
	blind := false
	for _, f := range rep.Findings {
		if _, ok := want[f.Category]; ok {
			want[f.Category] = true
		}
		// Confirmed is what the Verifier answers when it re-sent the probe and the
		// difference came back; likely is the honest answer when the reserve ran
		// out first. Either is a real boolean SQLi, and both are stronger than the
		// old "reported on a match" tier.
		if f.CWE == "CWE-89" && (f.Confidence == "confirmed" || f.Confidence == "likely") {
			blind = true
		}
	}
	for cat, found := range want {
		if !found {
			t.Errorf("deep run missed %s", cat)
		}
	}
	if !blind {
		t.Error("deep run did not report boolean-based SQL injection")
	}
	if rep.Requests > DeepMaxRequests {
		t.Errorf("deep run used %d requests, over the %d budget", rep.Requests, DeepMaxRequests)
	}
}

// noteStore is the write-side fixture: a create endpoint that stores every
// field it is handed, an HTML view that renders the content raw, and a delete
// route the intrusive checks can clean up with.
type noteStore struct {
	mu    sync.Mutex
	notes []map[string]any
	next  int
}

func (n *noteStore) add(fields map[string]any) (int, map[string]any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.next++
	rec := map[string]any{"id": n.next}
	for k, v := range fields {
		rec[k] = v
	}
	n.notes = append(n.notes, rec)
	return n.next, rec
}

func (n *noteStore) get(id int) (map[string]any, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, rec := range n.notes {
		if int(rec["id"].(int)) == id {
			return rec, true
		}
	}
	return nil, false
}

func (n *noteStore) del(id int) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, rec := range n.notes {
		if int(rec["id"].(int)) == id {
			n.notes = append(n.notes[:i], n.notes[i+1:]...)
			return true
		}
	}
	return false
}

func (n *noteStore) len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.notes)
}

func breachApp() (http.Handler, *noteStore) {
	store := &noteStore{}
	mux := http.NewServeMux()

	mux.HandleFunc("/notes/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		fields := map[string]any{}
		if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			_ = json.NewDecoder(r.Body).Decode(&fields)
		} else {
			_ = r.ParseForm()
			for k := range r.PostForm {
				fields[k] = r.PostForm.Get(k)
			}
		}
		id, rec := store.add(fields)
		w.Header().Set("Location", fmt.Sprintf("/notes/%d", id))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(rec)
	})
	mux.HandleFunc("/notes/", func(w http.ResponseWriter, r *http.Request) {
		var id int
		if _, err := fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/notes/"), "%d", &id); err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, DELETE, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		case http.MethodDelete:
			if !store.del(id) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		case http.MethodGet:
			rec, ok := store.get(id)
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<html><body><div>%v</div></body></html>", rec["content"])
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/notes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body><ul>")
		store.mu.Lock()
		for _, rec := range store.notes {
			fmt.Fprintf(w, "<li>%v</li>", rec["content"])
		}
		store.mu.Unlock()
		fmt.Fprint(w, "</ul></body></html>")
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid credentials"}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body>
<form method="post" action="/notes/create"><input name="content"></form>
<form method="post" action="/api/login"><input name="email"><input name="password"></form>
</body></html>`)
	})
	return mux, store
}

func TestIntrusiveWritesAndCleansUp(t *testing.T) {
	handler, notes := breachApp()
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Deep without intrusive must not write anything.
	deep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("deep Run: %v", err)
	}
	if notes.len() != 0 {
		t.Fatalf("a deep run wrote %d record(s)", notes.len())
	}
	for _, f := range deep.Findings {
		switch f.Category {
		case CatMassAssign, CatStoredXSS, CatLogin:
			t.Errorf("deep run reported %s without intrusive mode", f.Category)
		}
	}

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL},
		Options{Deep: true, Intrusive: true})
	if err != nil {
		t.Fatalf("intrusive Run: %v", err)
	}
	if rep.Mode != "intrusive" {
		t.Errorf("Mode = %q, want intrusive", rep.Mode)
	}
	for _, f := range rep.Findings {
		t.Logf("%s %-8s %-14s %s", f.ID, f.Severity, f.Category, f.Title)
	}
	want := map[Category]bool{CatMassAssign: false, CatStoredXSS: false, CatRateLimit: false}
	for _, f := range rep.Findings {
		if _, ok := want[f.Category]; ok {
			want[f.Category] = true
		}
	}
	for cat, found := range want {
		if !found {
			t.Errorf("intrusive run missed %s", cat)
		}
	}
	if n := notes.len(); n != 0 {
		t.Errorf("%d test record(s) were left behind", n)
	}
	if rep.Requests > IntrusiveMaxRequests {
		t.Errorf("intrusive run used %d requests, over %d", rep.Requests, IntrusiveMaxRequests)
	}
}

func TestRunRefusesPublicTargetWithoutOptIn(t *testing.T) {
	_, err := Run(context.Background(), Target{Kind: "url", URL: "https://example.com"}, Options{})
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("Run(public) = %v, want ErrOutOfScope", err)
	}
}

func TestRunFolderOnly(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "server"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server", "config.ts"),
		[]byte(`export const KEY = "sk-proj-go-demo-0123456789abcdef"`), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Target{Kind: "folder", Root: root}, Options{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	found := false
	for _, f := range rep.Findings {
		if f.Category == CatSecret {
			found = true
			if !f.Autofix {
				t.Error("a folder secret should be autofixable")
			}
		}
	}
	if !found {
		t.Fatalf("no secret finding in %v", titles(rep.Findings))
	}
	if rep.Kind != "folder" || rep.Target != root {
		t.Errorf("Kind/Target = %q/%q", rep.Kind, rep.Target)
	}
}

const serverFixture = `package main

import "net/http"

func main() {
	mux := http.NewServeMux()
	srv := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}
	_ = srv
}
`

func TestHeaderFixSuggestsAndApplies(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(serverFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := Report{Kind: "folder", Findings: []Finding{{
		ID: "V-001", Category: CatHeaders, Severity: Medium, Autofix: true,
	}}}

	fixes, err := Suggest(root, rep)
	if err != nil {
		t.Fatalf("Suggest: %v", err)
	}
	if len(fixes) != 1 {
		t.Fatalf("fixes = %d, want 1: %+v", len(fixes), fixes)
	}
	fx := fixes[0]
	if !strings.Contains(fx.Diff, "SecurityHeaders(mux)") {
		t.Errorf("diff does not wrap the handler:\n%s", fx.Diff)
	}
	if !strings.Contains(fx.Diff, "security_headers.go") {
		t.Errorf("diff does not create the middleware file:\n%s", fx.Diff)
	}
	if len(fx.FindingIDs) != 1 || fx.FindingIDs[0] != "V-001" {
		t.Errorf("FindingIDs = %v", fx.FindingIDs)
	}

	res, err := ApplyAll(root, fixes, false)
	if err != nil {
		t.Fatalf("ApplyAll: %v", err)
	}
	if !res.Applied {
		t.Fatal("ApplyAll reported applied=false")
	}

	main, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), "Handler: SecurityHeaders(mux),") {
		t.Errorf("main.go was not wired:\n%s", main)
	}
	mw, err := os.ReadFile(filepath.Join(root, "security_headers.go"))
	if err != nil {
		t.Fatalf("middleware file: %v", err)
	}
	for _, want := range []string{"func SecurityHeaders(next http.Handler)", `h.Set("Content-Security-Policy"`, `h.Set("X-Frame-Options"`} {
		if !strings.Contains(string(mw), want) {
			t.Errorf("middleware missing %q:\n%s", want, mw)
		}
	}
	// Both files have to parse, or the "fix" would break the build.
	for _, name := range []string{"main.go", "security_headers.go"} {
		src, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), name, src, 0); err != nil {
			t.Errorf("%s does not parse: %v", name, err)
		}
	}

	// The second run has nothing left to suggest.
	again, err := Suggest(root, rep)
	if err != nil {
		t.Fatalf("Suggest after apply: %v", err)
	}
	if len(again) != 0 {
		t.Errorf("Suggest after apply = %d fixes, want 0", len(again))
	}
}

func TestApplyAllIsAllOrNothing(t *testing.T) {
	root := t.TempDir()
	original := "package main\n\nfunc main() {}\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	good, files := dragnet.BuildPatch([]dragnet.Edit{{
		Path:   "main.go",
		Before: original,
		After:  "package main\n\n// touched\nfunc main() {}\n",
	}})
	bad := Fix{
		ID: "FX-002", Title: "stale", Kind: "test", Path: "main.go", Files: []string{"main.go"},
		Diff: "--- a/main.go\n+++ b/main.go\n@@ -1,1 +1,1 @@\n-does not match\n+whatever\n",
	}
	_, err := ApplyAll(root, []Fix{{ID: "FX-001", Title: "good", Kind: "test", Path: "main.go", Files: files, Diff: good}, bad}, false)
	if err == nil {
		t.Fatal("ApplyAll with a stale patch = nil error, want a refusal")
	}
	body, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != original {
		t.Errorf("a failed batch changed the file:\n%s", body)
	}
}

func titles(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.ID + " " + string(f.Category) + ": " + f.Title
	}
	return out
}
