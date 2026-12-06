package main

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
)

// TestCarbonResultsRoute is the pass test's first half: the route builds its
// table from the stored logs on disk, and an error log is reported, not counted.
func TestCarbonResultsRoute(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SENTINEL_CARBON_RESULTS", dir)

	start := time.Date(2026, 12, 6, 15, 4, 5, 0, time.UTC)
	logs := []carbon.RunLog{
		{
			V: 2, Kind: "go", Target: "sentinel-perimeter", Variant: "plain", N: 1,
			Started: start, Finished: start.Add(time.Second),
			Tool: carbon.Tool{Name: "go build", Version: "go1.27.4"},
			Go: &carbon.GoMetrics{
				SizeBytes: 6_000_000, Symbols: 800, SourceNames: 100, NamesRecovered: 90,
				SourceStrings: 100, StringsRecovered: 60, BuildSeconds: 1.5,
			},
		},
		{
			V: 2, Kind: "go", Target: "sentinel-perimeter", Variant: "hardened", N: 1,
			Started: start, Finished: start.Add(2 * time.Second),
			Tool: carbon.Tool{Name: "garble", Version: "v0.18.0"},
			Go: &carbon.GoMetrics{
				SizeBytes: 5_000_000, Symbols: 20, SourceNames: 100, NamesRecovered: 4,
				SourceStrings: 100, StringsRecovered: 2, BuildSeconds: 2.5,
			},
		},
		{
			V: 2, Kind: "js", Target: "tradequote-pricing", Variant: "plain", N: 1,
			Started: start, Finished: start.Add(5 * time.Second),
			Error: "model returned no code",
			JS:    &carbon.JSMetrics{Passed: 1, Vectors: 50},
		},
		// A v1 log predates the review fixes: stored, never counted.
		{
			V: 1, Kind: "go", Target: "sentinel-perimeter", Variant: "hardened", N: 9,
			Started: start,
			Go:      &carbon.GoMetrics{SizeBytes: 99_000_000, SourceNames: 100, NamesRecovered: 100},
		},
	}
	if err := carbon.WriteLogs(dir, logs); err != nil {
		t.Fatalf("WriteLogs: %v", err)
	}

	srv, _ := newCore(t)
	res, payload := call(t, srv, http.MethodGet, "/api/carbon/results", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/carbon/results = %d: %s", res.StatusCode, payload)
	}
	var got struct {
		Dir    string            `json:"dir"`
		Rows   []carbon.Row      `json:"rows"`
		Runs   []carbon.RunBrief `json:"runs"`
		Errors int               `json:"errors"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("decode: %v (%s)", err, payload)
	}
	if got.Dir != dir {
		t.Errorf("dir = %q, want %q", got.Dir, dir)
	}
	if len(got.Rows) != 4 {
		t.Fatalf("got %d rows, want 4 Go metrics (nm symbols is gone): %+v", len(got.Rows), got.Rows)
	}
	if len(got.Runs) != 3 {
		t.Errorf("got %d runs, want the 3 stored V=2 logs (errors included, v1 skipped)", len(got.Runs))
	}
	if got.Errors != 1 {
		t.Errorf("errors = %d, want 1", got.Errors)
	}
	if r := got.Rows[0]; r.Plain != 6 || r.Hardened != 5 || r.Unit != "MB" {
		t.Errorf("first row = %+v, want binary size 6 -> 5 MB", r)
	}

	// The run route refuses an unknown kind before touching any toolchain.
	post, body := call(t, srv, http.MethodPost, "/api/carbon/run", map[string]string{"kind": "rust"})
	if post.StatusCode != http.StatusBadRequest {
		t.Errorf("POST /api/carbon/run kind=rust = %d (%s), want 400", post.StatusCode, body)
	}

	// A package path may not leave the checkout.
	post, body = call(t, srv, http.MethodPost, "/api/carbon/run", map[string]string{"kind": "go", "pkg": "../outside"})
	if post.StatusCode != http.StatusBadRequest {
		t.Errorf("POST /api/carbon/run pkg=../outside = %d (%s), want 400", post.StatusCode, body)
	}

	// One measurement at a time: a held lock is a 409, not a second build.
	carbonRunMu.Lock()
	post, body = call(t, srv, http.MethodPost, "/api/carbon/run", map[string]string{"kind": "go"})
	carbonRunMu.Unlock()
	if post.StatusCode != http.StatusConflict {
		t.Errorf("POST /api/carbon/run while locked = %d (%s), want 409", post.StatusCode, body)
	}
}
