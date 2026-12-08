package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// allowOrigin is the only thing standing between a page on the web and the
// core. Every case here is a shape that a substring or prefix test would have
// let through.
func TestAllowOrigin(t *testing.T) {
	cases := []struct {
		origin string
		want   bool
	}{
		// The app's own origins.
		{"http://wails.localhost", true},
		{"http://wails.localhost:34115", true},
		{"wails://wails", true},
		{"http://localhost:34115", true},
		{"http://127.0.0.1:34115", true},        // WKWebView's dev window origin
		{"wails://wails.localhost:34115", true}, // WebKitGTK's dev window origin on Linux
		{"http://localhost:5173", true},
		{"http://127.0.0.1:5173", true},
		{"http://127.0.0.1:7710", true},
		{"http://localhost:7710", true},

		// Another local process on another loopback port is not the app: it must
		// not be able to call the core just because it listens on this machine.
		{"http://localhost:9999", false},
		{"https://127.0.0.1:8443", false},
		{"http://[::1]:5173", false},
		{"http://localhost:5174", false},
		{"http://127.0.0.1:5174", false},
		{"http://localhost:5173/", false},
		{"wails://wails.localhost", false},

		// Hosts that merely contain a loopback name.
		{"http://localhost.evil.com", false},
		{"http://127.0.0.1.evil.com", false},
		{"http://evil.com/localhost", false},
		{"http://evil.com?localhost", false},
		{"http://notlocalhost", false},
		{"http://localhostevil", false},

		// Credentials, paths and fragments are not origins.
		{"http://localhost@evil.com", false},
		{"http://127.0.0.1:7710/api/apps", false},
		{"http://localhost:7710?x=1", false},
		{"http://localhost:7710#frag", false},

		// A page loaded from disk or a sandboxed frame says "null".
		{"null", false},
		{"file://", false},
		{"file:///etc/passwd", false},
		{"", false},

		// Other schemes.
		{"chrome-extension://abcdef", false},
		{"ftp://localhost", false},
		{"//localhost", false},
		{"javascript:alert(1)", false},
	}
	for _, c := range cases {
		if got := allowOrigin(c.origin); got != c.want {
			t.Errorf("allowOrigin(%q) = %v, want %v", c.origin, got, c.want)
		}
	}
}

// guard must refuse DNS rebinding and answer preflights with the methods the
// routes actually allow, including the DELETE and PATCH the app list uses.
func TestGuard(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := guard("7710", next)

	do := func(method, host, origin, contentType string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:7710/api/apps", nil)
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	t.Run("rebinding host is forbidden", func(t *testing.T) {
		if rec := do(http.MethodGet, "evil.com:7710", "", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("preflight lists DELETE and PATCH", func(t *testing.T) {
		rec := do(http.MethodOptions, "127.0.0.1:7710", "http://localhost:5173", "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
		got := rec.Header().Get("Access-Control-Allow-Methods")
		for _, m := range []string{"GET", "POST", "PATCH", "DELETE"} {
			if !containsMethod(got, m) {
				t.Fatalf("Allow-Methods = %q, missing %s", got, m)
			}
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
			t.Fatalf("Allow-Origin = %q", rec.Header().Get("Access-Control-Allow-Origin"))
		}
	})

	t.Run("form post is refused", func(t *testing.T) {
		rec := do(http.MethodPost, "127.0.0.1:7710", "", "text/plain")
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("status = %d, want 415", rec.Code)
		}
	})

	t.Run("json patch is allowed", func(t *testing.T) {
		rec := do(http.MethodPatch, "127.0.0.1:7710", "", "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("delete needs no content type", func(t *testing.T) {
		rec := do(http.MethodDelete, "127.0.0.1:7710", "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("disallowed origin gets no CORS header", func(t *testing.T) {
		rec := do(http.MethodGet, "127.0.0.1:7710", "http://localhost.evil.com", "")
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("Allow-Origin = %q, want none", got)
		}
	})
}

// containsMethod reports whether method is in a comma-separated Allow-Methods
// header value.
func containsMethod(header, method string) bool {
	for _, f := range strings.Split(header, ",") {
		if strings.TrimSpace(f) == method {
			return true
		}
	}
	return false
}

// newCore wires the real routes against a fresh in-memory store, so a test
// exercises the same mux the app serves.
func newCore(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := httptest.NewServer(guard("7710", coreHandler(st, events.NewBus(), nil)))
	t.Cleanup(srv.Close)
	return srv, st
}

// call issues a request the way the UI does: absolute core origin, JSON body.
func call(t *testing.T, srv *httptest.Server, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:7710"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, payload
}

func TestAppsRoutes(t *testing.T) {
	srv, _ := newCore(t)

	res, payload := call(t, srv, http.MethodPost, "/api/apps", map[string]string{
		"name": "studyforge", "kind": "web", "url": "http://127.0.0.1:5174",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, want 201 (%s)", res.StatusCode, payload)
	}
	var created store.App
	if err := json.Unmarshal(payload, &created); err != nil {
		t.Fatal(err)
	}

	// A rename plus a kind change in one PATCH keeps everything else.
	res, payload = call(t, srv, http.MethodPatch, "/api/apps/"+strconv.FormatInt(created.ID, 10),
		map[string]string{"name": "StudyForge", "kind": "desktop", "root": t.TempDir()})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("patch status = %d, want 200 (%s)", res.StatusCode, payload)
	}
	var patched store.App
	if err := json.Unmarshal(payload, &patched); err != nil {
		t.Fatal(err)
	}
	if patched.Name != "StudyForge" || patched.Kind != "desktop" || patched.URL != created.URL {
		t.Fatalf("patched = %+v, want name/kind changed and url kept", patched)
	}

	if res, _ = call(t, srv, http.MethodPatch, "/api/apps/"+strconv.FormatInt(created.ID, 10),
		map[string]string{"kind": "mobile"}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad kind status = %d, want 400", res.StatusCode)
	}
	if res, _ = call(t, srv, http.MethodPatch, "/api/apps/9999",
		map[string]string{"name": "ghost"}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown app patch status = %d, want 404", res.StatusCode)
	}

	if res, _ = call(t, srv, http.MethodDelete, "/api/apps/"+strconv.FormatInt(created.ID, 10), nil); res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 204", res.StatusCode)
	}
	if res, _ = call(t, srv, http.MethodDelete, "/api/apps/"+strconv.FormatInt(created.ID, 10), nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("second delete status = %d, want 404", res.StatusCode)
	}
	if res, _ = call(t, srv, http.MethodDelete, "/api/apps/not-a-number", nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("malformed id delete status = %d, want 404", res.StatusCode)
	}
}

func TestDeleteCascadesAndReport(t *testing.T) {
	srv, st := newCore(t)
	ctx := context.Background()

	a, err := st.CreateApp(ctx, store.App{Name: "sf", Kind: "web", URL: "http://127.0.0.1:5174"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateApp(ctx, store.App{Name: "tq", Kind: "desktop", Root: "/srv/tq"})
	if err != nil {
		t.Fatal(err)
	}
	rep := dragnet.Report{
		Target: a.URL, Kind: "url", ScannedAt: time.Unix(5, 0).UTC(), Files: 1,
		Findings: []dragnet.Finding{{ID: "F-001", Severity: dragnet.High, Category: dragnet.CatSecret, Evidence: "e", Why: "w", Fix: "f"}},
	}
	for _, id := range []int64{a.ID, b.ID} {
		if err := st.SaveReport(ctx, id, rep); err != nil {
			t.Fatal(err)
		}
	}

	res, payload := call(t, srv, http.MethodGet, "/api/dragnet/report?appId="+strconv.FormatInt(a.ID, 10), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("report status = %d, want 200 (%s)", res.StatusCode, payload)
	}
	var got dragnet.Report
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].ID != "F-001" || got.Score != dragnet.Score(rep.Findings) {
		t.Fatalf("report = %+v, want the saved one", got)
	}

	// Deleting the first app leaves the second's identically-numbered finding.
	if res, _ = call(t, srv, http.MethodDelete, "/api/apps/"+strconv.FormatInt(a.ID, 10), nil); res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 204", res.StatusCode)
	}
	res, payload = call(t, srv, http.MethodGet, "/api/dragnet/report?appId="+strconv.FormatInt(b.ID, 10), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("other app report status = %d, want 200 (%s)", res.StatusCode, payload)
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].ID != "F-001" {
		t.Fatalf("other app findings = %+v, want its own F-001", got.Findings)
	}

	if res, _ = call(t, srv, http.MethodGet, "/api/dragnet/report?appId="+strconv.FormatInt(a.ID, 10), nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted app report status = %d, want 404", res.StatusCode)
	}
}

// Without a provider a scan is rules-only, so the consent route must say so
// instead of asking the screen to show a dialog that means nothing.
func TestConsentWithoutProvider(t *testing.T) {
	t.Setenv("SENTINEL_AI_PROVIDER", "")
	t.Setenv("SENTINEL_AI_KEY", "")

	srv, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "sf", Kind: "web", URL: "http://127.0.0.1:5174"})
	if err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, srv, http.MethodPost, "/api/dragnet/consent", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("consent status = %d, want 409 (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "no AI provider configured") {
		t.Fatalf("consent body = %s, want the provider message", payload)
	}
}

// A store failure is ours, not the caller's: it must not masquerade as a 400.
func TestFixErrorStatus(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{badRequest{errors.New("no patch")}, http.StatusBadRequest},
		{store.InvalidError("store: bad"), http.StatusBadRequest},
		{store.ErrNotFound, http.StatusNotFound},
		{fmt.Errorf("store: %w", store.ErrNotFound), http.StatusNotFound},
		{errors.New("store: database is locked"), http.StatusInternalServerError},
		{fmt.Errorf("store: load report: %w", errors.New("disk I/O error")), http.StatusInternalServerError},
	}
	for _, c := range cases {
		if got := fixErrorStatus(c.err); got != c.want {
			t.Errorf("fixErrorStatus(%v) = %d, want %d", c.err, got, c.want)
		}
	}
}
