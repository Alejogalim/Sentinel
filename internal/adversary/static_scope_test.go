package adversary

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// The static agent runs Dragnet, whose client follows redirects and has no
// scope guard. It must refuse an off-origin destination itself, because the
// simulation's own clients are the only place a redirect is re-checked.
func TestStaticRefusesOffOriginRedirect(t *testing.T) {
	var foreignHits int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&foreignHits, 1)
		fmt.Fprint(w, "<html>elsewhere</html>")
	}))
	defer other.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/page", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Drive the static agent alone: recon would legitimately follow a
	// same-scope redirect, and this test is about Dragnet's client.
	s := newSim(Target{Kind: "url", URL: srv.URL}, Options{})
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s.base = base
	s.static(context.Background())

	if n := atomic.LoadInt32(&foreignHits); n != 0 {
		t.Errorf("the static scan followed a redirect off-origin (%d hit(s))", n)
	}
	for _, n := range s.notes {
		if strings.Contains(n, "redirect") {
			return
		}
	}
	t.Logf("notes: %v", s.notes)
}
