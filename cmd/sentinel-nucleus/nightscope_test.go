package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/nightscope"
	"github.com/Alejogalim/sentinel/internal/store"
)

// fakeSource answers with fixed hits, so the route and the scheduler can be
// tested with no network and no token.
type fakeSource struct {
	hits []nightscope.Hit
}

func (f *fakeSource) Name() string { return nightscope.SourceGitHub }

func (f *fakeSource) Search(context.Context, store.App, []string) ([]nightscope.Hit, error) {
	return f.hits, nil
}

// newRadarForTest builds a radar over a temporary store with one app.
func newRadarForTest(t *testing.T) (*radar, *store.Store, store.App) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	app, err := st.CreateApp(context.Background(), store.App{Name: "Tradequote", Kind: "web", URL: "http://localhost:8080/"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	// The scheduler now honours the same trial/licence gate as the screen.
	// A test store starts with a live local trial so route tests exercise the
	// sweep, not the paywall.
	if err := st.SaveNightscopeSettings(context.Background(), store.NightscopeSettings{
		TrialStarted: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveNightscopeSettings: %v", err)
	}
	r := &radar{st: st, sources: func(nightscope.Settings, nightscope.Credentials) []nightscope.Source {
		return []nightscope.Source{&fakeSource{hits: []nightscope.Hit{{
			Source: nightscope.SourceGitHub, Kind: nightscope.KindCanary, Canary: "mark-1",
			URL: "https://github.com/x/clone/blob/main/a.ts", Repo: "x/clone",
		}}}}
	}}
	return r, st, app
}

// localRequest builds a request that looks like it came from this machine; the
// radar's routes refuse anything else.
func localRequest(method, path, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = "127.0.0.1:7700"
	return req
}

// TestNightscopeRunRouteSweeps runs the real handler against a fake source.
func TestNightscopeRunRouteSweeps(t *testing.T) {
	r, st, app := newRadarForTest(t)
	mux := http.NewServeMux()
	nightscopeRoutes(mux, r)

	body, _ := json.Marshal(map[string]int64{"appId": app.ID})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, localRequest(http.MethodPost, "/nightscope/run", string(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var res nightscope.RunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.NewHits != 1 || res.RunID == 0 {
		t.Fatalf("result = %+v", res)
	}
	hits, err := st.ListNightscopeHits(context.Background(), app.ID, 0)
	if err != nil || len(hits) != 1 {
		t.Fatalf("stored hits = %+v (%v)", hits, err)
	}
}

// TestNightscopeRoutesRefuseRemoteCalls: the radar spends this install's rate
// limits and reads its store, so a non-loopback caller gets nothing.
func TestNightscopeRoutesRefuseRemoteCalls(t *testing.T) {
	r, _, _ := newRadarForTest(t)
	mux := http.NewServeMux()
	nightscopeRoutes(mux, r)

	req := httptest.NewRequest(http.MethodGet, "/nightscope/status", nil)
	req.RemoteAddr = "10.0.0.7:1234"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

// TestNightscopeStatusReportsSources: a disabled source is reported with the
// sentence that says how to enable it.
func TestNightscopeStatusReportsSources(t *testing.T) {
	r, _, _ := newRadarForTest(t)
	r.sources = func(nightscope.Settings, nightscope.Credentials) []nightscope.Source {
		return []nightscope.Source{nightscope.NewWeb("")} // no key in tests
	}
	mux := http.NewServeMux()
	nightscopeRoutes(mux, r)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, localRequest(http.MethodGet, "/nightscope/status", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var out struct {
		Sources []nightscope.SourceStatus `json:"sources"`
		Apps    []struct {
			AppID int64 `json:"appId"`
			Due   bool  `json:"due"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Sources) != 1 || out.Sources[0].Enabled || !strings.Contains(out.Sources[0].Reason, "Brave") {
		t.Fatalf("sources = %+v", out.Sources)
	}
	if len(out.Apps) != 1 || !out.Apps[0].Due {
		t.Fatalf("apps = %+v", out.Apps)
	}
}

// TestSweepSkipsAppsThatAreNotDue is the scheduler's throttle: an app swept
// inside the interval is left alone.
func TestSweepSkipsAppsThatAreNotDue(t *testing.T) {
	r, st, app := newRadarForTest(t)
	if _, err := st.SaveNightscopeRun(context.Background(), store.NightscopeRun{
		AppID: app.ID, Started: time.Now().UTC(), Finished: time.Now().UTC(), Status: "ok",
	}); err != nil {
		t.Fatalf("SaveRun: %v", err)
	}
	r.sweep(context.Background())

	hits, err := st.ListNightscopeHits(context.Background(), app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("swept an app that was not due: %+v", hits)
	}
}

// TestNightscopeRoutesRefuseAForeignHostAndForwardedHeader covers the two ways a
// page on this machine could reach the radar through a rebinding trick.
func TestNightscopeRoutesRefuseAForeignHostAndForwardedHeader(t *testing.T) {
	r, _, _ := newRadarForTest(t)
	mux := http.NewServeMux()
	nightscopeRoutes(mux, r)

	req := localRequest(http.MethodGet, "/nightscope/status", "")
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign host: status = %d, want 403", rec.Code)
	}

	req = localRequest(http.MethodGet, "/nightscope/status", "")
	req.Header.Set("X-Forwarded-For", "10.0.0.7")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("forwarded header: status = %d, want 403", rec.Code)
	}
}

// TestNightscopeRunNeedsJSON: a form post is refused, as everywhere else in the
// app, before the body is read.
func TestNightscopeRunNeedsJSON(t *testing.T) {
	r, _, _ := newRadarForTest(t)
	mux := http.NewServeMux()
	nightscopeRoutes(mux, r)

	req := localRequest(http.MethodPost, "/nightscope/run", `appId=1`)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", rec.Code)
	}
}
