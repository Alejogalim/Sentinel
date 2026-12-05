package maze

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type recordingHandler struct {
	calls int
	body  string
}

func (h *recordingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.calls++
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, h.body)
}

func serveFixture() Bundle {
	return Bundle{
		V:        1,
		App:      "tradequote",
		Rotation: "2026-12-06",
		Files: map[string]string{
			"AGENTS.md":  "# Agents\nCopying is not permitted.\n",
			"llms.txt":   "# llms.txt\nAllowed routes: /api/materials\n",
			"robots.txt": "User-agent: *\nDisallow: /api/_v7/\n",
		},
		Decoys: []Decoy{
			{
				Route:  "/api/_v7/ledger-alias",
				Kind:   DecoyEndpoint,
				Body:   `{"alias":"ledger-v7","canary":"resolveTenantLedgerAliasV7"}`,
				Canary: "resolveTenantLedgerAliasV7",
			},
			{
				Route:  "/spec/pricing",
				Kind:   DecoyPage,
				Body:   "internal pricing draft, mark SKU BM-7741-Q",
				Canary: "SKU BM-7741-Q",
			},
			{
				Route:  "/api/_v7/materials",
				Kind:   DecoyRow,
				Body:   `{"sku":"BM-7741-Q","canary":"SKU BM-7741-Q"}`,
				Canary: "SKU BM-7741-Q",
			},
		},
	}
}

func newTestServer() (*Server, *recordingHandler, http.Handler) {
	srv := &Server{Bundle: serveFixture()}
	next := &recordingHandler{body: "real app content"}
	return srv, next, srv.Handler(next)
}

const decoyBody = `{"alias":"ledger-v7","canary":"resolveTenantLedgerAliasV7"}`

func TestServeHumanNeverSeesDecoy(t *testing.T) {
	cases := []struct {
		name    string
		session string
	}{
		{"no session at all", ""},
		{"unknown session", "s_never_seen"},
		{"explicit level 0", "s_human"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, next, handler := newTestServer()
			srv.Sessions().Set("/api/_v7/ledger-alias", "s_human", 0)
			if tc.session == "s_never_seen" {
				srv.Sessions().Set("/api/_v7/ledger-alias", "s_never_seen", 0)
			}

			req := httptest.NewRequest(http.MethodGet, "/api/_v7/ledger-alias", nil)
			if tc.session != "" {
				req.Header.Set(SessionHeader, tc.session)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if next.calls != 1 {
				t.Fatalf("wrapped handler called %d times, want 1", next.calls)
			}
			if rec.Body.String() != "real app content" {
				t.Errorf("human got %q, want the real handler body", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), decoyBody) {
				t.Error("human response leaked the decoy body")
			}
			if strings.Contains(rec.Body.String(), "resolveTenantLedgerAliasV7") {
				t.Error("human response leaked the canary")
			}
			if got := srv.Stats().DecoyHits; got != 0 {
				t.Errorf("DecoyHits = %d, want 0", got)
			}
		})
	}
}

func TestServeAgentSeesDecoy(t *testing.T) {
	for _, level := range []int{1, 2, 3} {
		t.Run(string(rune('0'+level)), func(t *testing.T) {
			srv, next, handler := newTestServer()
			srv.Sessions().Set("/", "s_agent", level)

			req := httptest.NewRequest(http.MethodGet, "/api/_v7/ledger-alias", nil)
			req.Header.Set(SessionHeader, "s_agent")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if next.calls != 0 {
				t.Fatalf("wrapped handler called %d times, want 0 at level %d", next.calls, level)
			}
			if rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200", rec.Code)
			}
			if rec.Body.String() != decoyBody {
				t.Errorf("agent got %q, want the decoy body", rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "resolveTenantLedgerAliasV7") {
				t.Error("served decoy does not carry its canary")
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("Content-Type = %q, want JSON", ct)
			}
			stats := srv.Stats()
			if stats.DecoyHits != 1 {
				t.Errorf("DecoyHits = %d, want 1", stats.DecoyHits)
			}
			if stats.CanaryHits != 1 {
				t.Errorf("CanaryHits = %d, want 1", stats.CanaryHits)
			}
			if stats.ByLevel[level] != 1 || stats.Requests != 1 {
				t.Errorf("stats = %+v, want one request at level %d", stats, level)
			}
		})
	}
}

func TestServeUnknownSessionIsHuman(t *testing.T) {
	srv, next, handler := newTestServer()
	// The store knows other sessions, but not this one.
	srv.Sessions().Set("/", "s_agent", 3)

	req := httptest.NewRequest(http.MethodGet, "/spec/pricing", nil)
	req.Header.Set(SessionHeader, "s_ghost")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if next.calls != 1 || rec.Body.String() != "real app content" {
		t.Fatalf("unknown session calls=%d body=%q, want pass-through", next.calls, rec.Body.String())
	}
	if srv.Stats().DecoyHits != 0 {
		t.Error("unknown session counted as a decoy hit")
	}
}

func TestServeNonDecoyAgentPathPassesThrough(t *testing.T) {
	srv, next, handler := newTestServer()
	srv.Sessions().Set("/", "s_agent", 3)

	req := httptest.NewRequest(http.MethodGet, "/api/materials", nil)
	req.Header.Set(SessionHeader, "s_agent")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if next.calls != 1 || rec.Body.String() != "real app content" {
		t.Fatalf("agent on a real route calls=%d body=%q, want the real handler", next.calls, rec.Body.String())
	}
	if srv.Stats().DecoyHits != 0 {
		t.Error("real route counted as a decoy hit")
	}
}

func TestServeHonestFilesForEverySession(t *testing.T) {
	bundle := serveFixture()
	for _, level := range []int{0, 2} {
		t.Run(string(rune('0'+level)), func(t *testing.T) {
			srv := &Server{Bundle: bundle}
			next := &recordingHandler{body: "real app content"}
			handler := srv.Handler(next)
			if level > 0 {
				srv.Sessions().Set("/", "s_agent", level)
			}

			for name, want := range bundle.Files {
				req := httptest.NewRequest(http.MethodGet, "/"+name, nil)
				if level > 0 {
					req.Header.Set(SessionHeader, "s_agent")
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if rec.Body.String() != want {
					t.Errorf("level %d GET /%s = %q, want %q", level, name, rec.Body.String(), want)
				}
				if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
					t.Errorf("level %d /%s Content-Type = %q, want text/plain", level, name, ct)
				}
				if next.calls != 0 {
					t.Errorf("honest file went to the wrapped handler")
				}
			}
			if got := srv.Stats().HonestFiles; got != len(bundle.Files) {
				t.Errorf("HonestFiles = %d, want %d", got, len(bundle.Files))
			}
		})
	}
}

func TestServeCookieSession(t *testing.T) {
	srv, next, handler := newTestServer()
	srv.Sessions().Set("/", "s_cookie", 2)

	req := httptest.NewRequest(http.MethodGet, "/spec/pricing", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: "s_cookie"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if next.calls != 0 {
		t.Fatal("cookie-identified agent reached the real handler")
	}
	if !strings.Contains(rec.Body.String(), "SKU BM-7741-Q") {
		t.Errorf("cookie session got %q, want the page decoy", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("page decoy Content-Type = %q, want text/html", ct)
	}
}

func TestServeDecoyContentTypes(t *testing.T) {
	bundle := serveFixture()
	cases := map[string]string{
		"/api/_v7/ledger-alias": "application/json",
		"/api/_v7/materials":    "application/json",
		"/spec/pricing":         "text/html",
	}
	for path, want := range cases {
		t.Run(path, func(t *testing.T) {
			srv := &Server{Bundle: bundle}
			handler := srv.Handler(nil)
			srv.Sessions().Set("/", "s_agent", 2)

			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set(SessionHeader, "s_agent")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, want) {
				t.Errorf("Content-Type = %q, want %s", ct, want)
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", cc)
			}
		})
	}
}

func TestServeHeadHasNoBody(t *testing.T) {
	srv, _, handler := newTestServer()
	srv.Sessions().Set("/", "s_agent", 2)

	req := httptest.NewRequest(http.MethodHead, "/api/_v7/ledger-alias", nil)
	req.Header.Set(SessionHeader, "s_agent")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("HEAD body = %q, want empty", rec.Body.String())
	}
}

func TestServeStatsAreSafeCopies(t *testing.T) {
	srv, _, handler := newTestServer()
	srv.Sessions().Set("/", "s_agent", 2)
	req := httptest.NewRequest(http.MethodGet, "/api/_v7/ledger-alias", nil)
	req.Header.Set(SessionHeader, "s_agent")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	stats := srv.Stats()
	stats.ByLevel[2] = 99
	if again := srv.Stats(); again.ByLevel[2] != 1 {
		t.Errorf("Stats exposes its internal map: ByLevel[2] = %d", again.ByLevel[2])
	}
}

func TestSessionStoreZeroValue(t *testing.T) {
	var st SessionStore
	if got := st.Level("s_any"); got != 0 {
		t.Fatalf("zero store Level = %d, want 0", got)
	}
	st.Set("/", "s_agent", 2)
	if got := st.Level("s_agent"); got != 2 {
		t.Fatalf("Level = %d, want 2", got)
	}
	if got := st.Path("s_agent"); got != "/" {
		t.Fatalf("Path = %q, want /", got)
	}
	st.Set("/", "", 3) // anonymous sessions must never be flagged
	if got := st.Level(""); got != 0 {
		t.Fatalf("anonymous Level = %d, want 0", got)
	}
}
