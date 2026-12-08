package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

func historyRouteFixture(t *testing.T) (*store.Store, *http.ServeMux, store.App) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	app, err := st.CreateApp(context.Background(), store.App{Name: "tradequote", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerHistoryRoutes(mux, st)
	return st, mux, app
}

func getHistory(t *testing.T, mux *http.ServeMux, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// The trend answers oldest first with the stored numbers, and the limit is honored.
func TestDragnetHistoryReturnsNewestPointsOldestFirst(t *testing.T) {
	st, mux, app := historyRouteFixture(t)
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	for i := range 3 {
		rep := dragnet.Report{Kind: "folder", ScannedAt: t0.Add(time.Duration(i) * time.Hour)}
		if i > 0 {
			rep.Findings = []dragnet.Finding{{ID: "F-1", Severity: dragnet.High, Category: dragnet.CatLogic}}
		}
		if err := st.SaveReport(context.Background(), app.ID, rep); err != nil {
			t.Fatal(err)
		}
	}

	rec := getHistory(t, mux, "/api/dragnet/history?appId=1&limit=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var got []store.ScanPoint
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].ScannedAt.Equal(t0.Add(time.Hour)) || !got[1].ScannedAt.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("points = %+v, want the last two scans oldest first", got)
	}
	high := []dragnet.Finding{{ID: "F-1", Severity: dragnet.High, Category: dragnet.CatLogic}}
	if got[1].High != 1 || got[1].Findings != 1 || got[1].Score != dragnet.Assess(dragnet.Report{Findings: high}).Score {
		t.Fatalf("newest point = %+v", got[1])
	}
}

// An app that was never scanned answers an empty list, not null.
func TestDragnetHistoryEmptyIsAnEmptyArray(t *testing.T) {
	_, mux, _ := historyRouteFixture(t)
	rec := getHistory(t, mux, "/api/dragnet/history?appId=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body != "[]\n" {
		t.Fatalf("body = %q, want []", body)
	}
}

func TestDragnetHistoryRejectsBadInput(t *testing.T) {
	_, mux, _ := historyRouteFixture(t)
	for _, target := range []string{
		"/api/dragnet/history",
		"/api/dragnet/history?appId=abc",
		"/api/dragnet/history?appId=1&limit=many",
	} {
		if rec := getHistory(t, mux, target); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", target, rec.Code)
		}
	}
}

func TestDragnetHistoryUnknownAppIs404(t *testing.T) {
	_, mux, _ := historyRouteFixture(t)
	if rec := getHistory(t, mux, "/api/dragnet/history?appId=999"); rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}
