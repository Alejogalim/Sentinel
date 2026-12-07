package adversary

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// csrfFixture is an app with a session cookie, a state-changing form, and a
// verifier that decides whether a tokenless cross-origin post is accepted.
func csrfFixture(acceptTokenless bool) *httptest.Server {
	var created []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/"})
		fmt.Fprint(w, `<html>
<form method="POST" action="/api/notes"><input name="title"><input name="body"></form>
</html>`)
	})
	mux.HandleFunc("/api/notes", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			if !acceptTokenless {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"invalid csrf token"}`)
				return
			}
			_ = r.ParseForm()
			created = append(created, r.Form.Get("title"))
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"ok":true}`)
		case http.MethodDelete:
			created = nil
			w.WriteHeader(http.StatusNoContent)
		default:
			fmt.Fprintf(w, `{"created":%d}`, len(created))
		}
	})
	return httptest.NewServer(mux)
}

// An app that accepts a tokenless post from another origin is reported, with the
// record it created removed again.
func TestCSRFSubmissionIsProven(t *testing.T) {
	srv := csrfFixture(true)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, Intrusive: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var found *Finding
	for i := range rep.Findings {
		if rep.Findings[i].Category == CatCSRF {
			found = &rep.Findings[i]
		}
	}
	if found == nil {
		t.Fatalf("a tokenless cross-origin post was not reported: %v", titles(rep.Findings))
	}
	if found.Confidence != TierProven {
		t.Errorf("confidence = %q, want confirmed: the app answered the request", found.Confidence)
	}
	if !strings.Contains(found.Evidence, "Origin") {
		t.Errorf("evidence does not name the cross-origin shape: %s", found.Evidence)
	}
}

// An app that refuses for the token's sake is not a finding. This is the check
// that keeps the suite from reporting a protection as a hole.
func TestCSRFRefusalIsNotAFinding(t *testing.T) {
	srv := csrfFixture(false)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, Intrusive: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatCSRF {
			t.Errorf("an app that required a token was reported: %s (%s)", f.Title, f.Evidence)
		}
	}
}

// SameSite-scoped cookies cannot be ridden from another site, so the suite must
// not report a form on an app whose session cookie is scoped.
func TestCSRFScopedCookieIsNotAFinding(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/", SameSite: http.SameSiteStrictMode, Secure: true})
		fmt.Fprint(w, `<html><form method="POST" action="/api/notes"><input name="title"></form></html>`)
	})
	mux.HandleFunc("/api/notes", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated) // accepts everything: irrelevant, the cookie is scoped
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, Intrusive: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatCSRF {
			t.Errorf("a SameSite-scoped app was reported: %s", f.Evidence)
		}
	}
}
