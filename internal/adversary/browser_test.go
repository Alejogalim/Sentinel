package adversary

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// spa is a page whose routes exist only after JavaScript runs: the HTML is a
// shell, and the app calls its API from script. This is the shape browser
// discovery exists for, and an HTML crawl cannot see it.
func spa() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!DOCTYPE html><html><body>
<div id="app">loading</div>
<script>
fetch('/api/session').then(r => r.json()).then(s => {
  fetch('/api/notes').then(r => r.json()).then(notes => {
    document.getElementById('app').innerHTML = '<a href="/notes/' + (notes[0] ? notes[0].id : 1) + '">note</a>';
  })
})
</script></body></html>`))
	})
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"user":"me"}`))
	})
	mux.HandleFunc("/api/notes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"id":7,"body":"a note"}]`))
	})
	return httptest.NewServer(mux)
}

// browserPath is the browser to test with, or a skip. It probes the same names
// lineup does, without importing lineup: that package imports the store, which
// imports this one.
func browserPath(t *testing.T) string {
	t.Helper()
	if p := strings.TrimSpace(os.Getenv("SENTINEL_CHROMIUM")); p != "" {
		return p
	}
	for _, cand := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
		"/Applications/Chromium.app/Contents/MacOS/Chromium"} {
		if p, err := exec.LookPath(cand); err == nil {
			return p
		}
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	t.Skip("no browser on this machine")
	return ""
}

func TestBrowserDiscoveryFindsTheJSCalledAPI(t *testing.T) {
	srv := spa()
	defer srv.Close()
	path := browserPath(t)

	api, links, err := DiscoverInBrowser(context.Background(), path, srv.URL)
	if err != nil {
		t.Fatalf("DiscoverInBrowser: %v", err)
	}
	var hasNotes bool
	for _, e := range api {
		if strings.HasSuffix(e, "/api/notes") {
			hasNotes = true
		}
	}
	if !hasNotes {
		t.Errorf("the JS-called endpoint was not discovered: %v", api)
	}
	if len(links) == 0 {
		t.Errorf("the link rendered by script was not read: %v", links)
	}
	for _, l := range links {
		if !strings.Contains(l, "/notes/") {
			t.Errorf("an unexpected link: %s", l)
		}
	}
}

// A page that cannot be reached is an error the caller can turn into a note, not
// a panic or a hung run.
func TestBrowserDiscoveryReportsAFailure(t *testing.T) {
	path := browserPath(t)
	_, _, err := DiscoverInBrowser(context.Background(), path, "http://127.0.0.1:1")
	if err == nil {
		t.Error("an unreachable target was reported as a success")
	}
}

func TestBrowserDiscoveryRefusesEmptyTarget(t *testing.T) {
	if _, _, err := DiscoverInBrowser(context.Background(), "/bin/true", "  "); err == nil {
		t.Error("an empty target was accepted")
	}
}

func TestResolveAgainst(t *testing.T) {
	const origin = "http://127.0.0.1:8091"
	for _, c := range []struct{ href, want string }{
		{"/notes/1", "http://127.0.0.1:8091/notes/1"},
		{"notes", "http://127.0.0.1:8091/notes"},
		{"http://127.0.0.1:8091/x?y=1#z", "http://127.0.0.1:8091/x?y=1"},
		{"mailto:a@b", ""},
		{"javascript:alert(1)", ""},
		{"https://example.com/", ""},
		{"", ""},
	} {
		if got := resolveAgainst(origin, c.href); got != c.want {
			t.Errorf("resolveAgainst(%q) = %q, want %q", c.href, got, c.want)
		}
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSameOriginURL(t *testing.T) {
	base := mustURL(t, "http://127.0.0.1:8091")
	for _, c := range []struct {
		raw  string
		want bool
	}{
		{"http://127.0.0.1:8091/api", true},
		{"http://127.0.0.1:8091", true},
		{"http://127.0.0.1:8092/api", false},
		{"https://127.0.0.1:8091/api", false},
		{"http://example.com/api", false},
	} {
		if got := sameOriginURL(base, c.raw); got != c.want {
			t.Errorf("sameOriginURL(%q) = %v, want %v", c.raw, got, c.want)
		}
	}
}

// The stage is what the run actually does: a SPA yields endpoints the HTML crawl
// never saw, and the transcript says so.
func TestRunWithBrowserFindsTheSPASurface(t *testing.T) {
	srv := spa()
	defer srv.Close()
	path := browserPath(t)

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Browser: true, BrowserPath: path})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var said bool
	for _, st := range rep.Steps {
		if strings.Contains(st.Detail, "JavaScript") || strings.Contains(st.Title, "browser") {
			said = true
		}
	}
	if !said {
		t.Errorf("no step mentions the browser: %+v", rep.Steps)
	}
	var noted bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "browser:") {
			noted = true
		}
	}
	if !noted {
		t.Errorf("no note records what the browser found: %v", rep.Notes)
	}
}

// No browser must not fail the run: the HTML crawl already happened and the
// report is still true.
func TestRunWithoutABrowserStillWorks(t *testing.T) {
	srv := spa()
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL},
		Options{Browser: true, BrowserPath: "/nonexistent/browser"})
	if err != nil {
		t.Fatalf("a missing browser failed the run: %v", err)
	}
	// The crawl still ran, so the root was reached.
	if rep.Requests == 0 {
		t.Error("no request was made at all")
	}
	var skipped bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "browser: skipped") || strings.Contains(n, "browser: discovery failed") {
			skipped = true
		}
	}
	if !skipped {
		t.Errorf("a broken browser was not reported: %v", rep.Notes)
	}
}
