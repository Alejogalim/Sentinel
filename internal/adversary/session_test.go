package adversary

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// gatedApp answers the public page to anyone and the private one only with the
// right cookie, which is the shape of every app behind a login.
func gatedApp(t *testing.T, secret string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err == nil && c.Value == secret {
			w.Write([]byte(`<html><body>private <a href="/notes">notes</a></body></html>`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`<html><body>login</body></html>`))
	})
	mux.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err == nil && c.Value == secret {
			w.Write([]byte(`<html><body>note one</body></html>`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	return httptest.NewServer(mux)
}

func TestRunSendsTheSession(t *testing.T) {
	srv := gatedApp(t, "s3cret")
	defer srv.Close()

	anon, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{})
	if err != nil {
		t.Fatalf("anonymous run: %v", err)
	}
	if anon.Session != "" || anon.SessionRejected {
		t.Errorf("anonymous run reports a session: %+v", anon)
	}

	authed, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL},
		Options{Auth: Auth{Header: "Cookie", Value: "sid=s3cret"}})
	if err != nil {
		t.Fatalf("authenticated run: %v", err)
	}
	if authed.Session != "Cookie" {
		t.Errorf("session = %q, want Cookie", authed.Session)
	}
	if authed.SessionRejected {
		t.Errorf("the session was refused: %v", authed.Notes)
	}
	// The private page is reachable only with the cookie, so the transcript must
	// show it as reached rather than as a 401.
	for _, st := range authed.Steps {
		if st.Title == "Session sent" {
			return
		}
	}
	t.Errorf("no step says the session was sent: %+v", authed.Steps)
}

func TestRunSaysWhenTheSessionIsRefused(t *testing.T) {
	srv := gatedApp(t, "s3cret")
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL},
		Options{Auth: Auth{Header: "Cookie", Value: "sid=wrong"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !rep.SessionRejected {
		t.Fatalf("a refused session was not reported: %+v", rep)
	}
	var said bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "session: the app answered") {
			said = true
		}
	}
	if !said {
		t.Errorf("no note explains the refusal: %v", rep.Notes)
	}
	// And the value must not be anywhere in the report.
	body := rep.Target + rep.Summary + strings.Join(rep.Notes, " ")
	for _, st := range rep.Steps {
		body += st.Title + st.Detail
	}
	if strings.Contains(body, "sid=wrong") {
		t.Error("the credential value leaked into the report")
	}
}

// A bearer token goes in Authorization, and the same rule applies: named, never
// echoed.
func TestRunBearerSession(t *testing.T) {
	// The engine probes many paths, so record rather than keep one value: the
	// last request could be a probe with its own headers.
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL},
		Options{Auth: Auth{Header: "Authorization", Value: "Bearer tok-123"}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	mu.Lock()
	got := append([]string{}, seen...)
	mu.Unlock()
	if len(got) == 0 {
		t.Fatal("the target saw no request")
	}
	for i, v := range got {
		if !strings.HasSuffix(v, "auth=Bearer tok-123") {
			t.Errorf("request %d/%d: %s", i+1, len(got), v)
		}
	}
	t.Logf("%d requests recorded", len(got))
	if rep.Session != "Authorization" {
		t.Errorf("session = %q", rep.Session)
	}
}

// The zero Auth sends nothing, which is what every run before this did.
func TestBlankAuthSendsNothing(t *testing.T) {
	var hdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()
	if _, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Auth: Auth{Value: "  "}}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := hdr.Get("Cookie"); got != "" {
		t.Errorf("a blank auth sent Cookie %q", got)
	}
	if got := hdr.Get("Authorization"); got != "" {
		t.Errorf("a blank auth sent Authorization %q", got)
	}
}
