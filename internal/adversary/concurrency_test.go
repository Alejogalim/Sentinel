package adversary

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A slow target is where parallelism shows: thirty force-browsing probes at
// ~20ms each took over half a second serially.
func TestForcedBrowsingIsParallelButPolitelyBounded(t *testing.T) {
	var inflight, peak int64
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt64(&inflight, 1)
		defer atomic.AddInt64(&inflight, -1)
		mu.Lock()
		if n > peak {
			peak = n
		}
		mu.Unlock()
		time.Sleep(12 * time.Millisecond)
		if r.URL.Path == "/admin" {
			w.Write([]byte(`<html>admin console</html>`))
			return
		}
		w.Write([]byte(`<html>home</html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	start := time.Now()
	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, AllowRemote: true, MaxRequests: 400})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	took := time.Since(start)

	mu.Lock()
	gotPeak := peak
	mu.Unlock()
	if gotPeak < 2 {
		t.Errorf("peak concurrency = %d, want the forced-browsing probes to overlap", gotPeak)
	}
	if gotPeak > int64(forceBrowseWorkers)+2 {
		t.Errorf("peak concurrency = %d, want at most %d (politeness, not a load test)", gotPeak, forceBrowseWorkers+2)
	}
	// The finding still lands, which is the part that must not change.
	var found bool
	for _, f := range rep.Findings {
		if f.Category == CatAuthz && f.Location.URL != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("the admin page was not reported: %+v", rep.Findings)
	}
	// 30 paths at 12ms each is 360ms serially; allow generous slack for CI.
	if took > 8*time.Second {
		t.Errorf("the deep run took %s, which suggests it is still serial", took)
	}
}

// The budget must stay exact under concurrency: parallel workers racing to the
// same counter is how a "budgeted" scanner quietly overspends.
func TestBudgetIsExactUnderConcurrency(t *testing.T) {
	var served int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&served, 1)
		w.Write([]byte(`<html>ok</html>`))
	}))
	defer srv.Close()

	const max = 25
	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true, MaxRequests: max})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Requests > max {
		t.Errorf("the run reports %d requests over a budget of %d", rep.Requests, max)
	}
	if got := atomic.LoadInt64(&served); got > int64(max)+2 {
		// +2 covers a request already in flight when the budget ran out.
		t.Errorf("the target saw %d requests for a budget of %d", got, max)
	}
}

// A context that is cancelled stops the workers: a parallel scan must not keep
// hammering a target after the operator closed the window.
func TestCancelledRunStopsTheWorkers(t *testing.T) {
	var served int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&served, 1)
		time.Sleep(5 * time.Millisecond)
		w.Write([]byte(`<html>ok</html>`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err := Run(ctx, Target{Kind: "url", URL: srv.URL}, Options{Deep: true, AllowRemote: true, MaxRequests: 400})
	if err == nil {
		// A run that finished is fine if the target was fast; what must not
		// happen is the workers continuing past the deadline.
		t.Log("the run finished before the deadline")
	}
	before := atomic.LoadInt64(&served)
	time.Sleep(150 * time.Millisecond)
	if after := atomic.LoadInt64(&served); after != before {
		t.Errorf("the target was still being probed after the deadline: %d -> %d", before, after)
	}
}
