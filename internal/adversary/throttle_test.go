package adversary

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A login that never slows down is reported, and it is reported as a credential
// problem rather than a generic rate limit.
func TestThrottleFindsUnmeteredLogin(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html>
<form method="POST" action="/api/login"><input name="email"><input name="password"></form>
</html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// Every wrong attempt is a plain 401: the route checks the credential and
		// never meters it.
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid credentials"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var found *Finding
	for i := range rep.Findings {
		if rep.Findings[i].Category == CatRateLimit && strings.Contains(rep.Findings[i].Title, "Login") {
			found = &rep.Findings[i]
		}
	}
	if found == nil {
		t.Fatalf("an unmetered login was not reported: %v", titles(rep.Findings))
	}
	if found.Severity != Medium {
		t.Errorf("severity = %q, want medium for a credential route", found.Severity)
	}
	if !strings.Contains(found.Evidence, "wrong passwords") {
		t.Errorf("evidence does not say it was passwords: %s", found.Evidence)
	}
}

// A login that answers 429 is the control working. It must produce no finding,
// and the probe must stop at the first refusal instead of finishing its burst.
func TestThrottleStopsAtTheLimit(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html>
<form method="POST" action="/api/login"><input name="email"><input name="password"></form>
</html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		attempts++
		n := attempts
		mu.Unlock()
		if n >= 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatRateLimit && strings.Contains(f.Title, "Login") {
			t.Errorf("a limited login was reported: %s", f.Evidence)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts > 6 {
		t.Errorf("%d attempts: the probe kept going after the limit answered", attempts)
	}
}

// A route that refuses everything before checking a credential has not been
// tested, and saying "no throttle" would be the lie that makes the check useless.
func TestThrottleDoesNotClaimAnUncheckedRefusal(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html>
<form method="POST" action="/api/login"><input name="email"><input name="password"></form>
</html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"forbidden: not allowed"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatRateLimit {
			t.Errorf("a blanket refusal was reported as a missing throttle: %s", f.Evidence)
		}
	}
}
