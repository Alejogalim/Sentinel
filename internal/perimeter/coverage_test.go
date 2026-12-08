package perimeter

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// coverageCatalogue is the catalogue the coverage tests copy: 2000 records, 24 to a page.
const (
	coverageCatalogue = 2000
	coveragePageSize  = 24
	coveragePages     = (coverageCatalogue + coveragePageSize - 1) / coveragePageSize
)

// coverageUpstream serves /api/materials?page=N with 24 distinct records a page (the last page
// holds the remainder, and pages past it are 404), and the verified export with the whole
// catalogue.
func coverageUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/materials", func(w http.ResponseWriter, r *http.Request) {
		page := 0
		fmt.Sscanf(r.URL.Query().Get("page"), "%d", &page)
		if page < 1 || page > coveragePages {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"no such page"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items":[`+catalogueRecords((page-1)*coveragePageSize, min(page*coveragePageSize, coverageCatalogue))+`],"page":`+fmt.Sprint(page)+`}`)
	})
	mux.HandleFunc(VouchPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"materials":[`+catalogueRecords(0, coverageCatalogue)+`]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// catalogueRecords renders records [from, to) as JSON objects with distinct SKUs.
func catalogueRecords(from, to int) string {
	items := make([]string, 0, to-from)
	for i := from; i < to; i++ {
		items = append(items, fmt.Sprintf(`{"sku":"CV-%05d","name":"material %d"}`, i, i))
	}
	return strings.Join(items, ",")
}

// coverageConfig is testConfig with the budgets the rotation test names: 300 per session and
// 800 per address, heavy readers at 50 records, and perHour as the coverage budget. The
// cookie-less counters stay open: every address in these tests starts with one cookie-less
// request, which is what a browser does.
func coverageConfig(upstream string, perHour int) Config {
	cfg := testConfig(upstream)
	cfg.Budget = Budget{
		CookielessPer10m:     1000,
		CookielessDataPer10m: 1000,
		RecordsPerSession:    300,
		RecordsPerIPDay:      800,
		HeavyReaderRecords:   50,
		CoveragePerHour:      perHour,
	}
	return cfg
}

// pageUntilRefused has one address's browser page forward from *page, carrying the session
// cookie its first response set, until the gateway answers anything but 200. The refused page
// is left in *page, so the next address asks for it. Every SKU served is added to got.
func pageUntilRefused(t *testing.T, g *Gateway, addr string, page *int, got map[string]struct{}) {
	t.Helper()
	var cookie *http.Cookie
	for {
		req := browserHeaders(httptest.NewRequest("GET", fmt.Sprintf("http://gw/api/materials?page=%d", *page), nil))
		req.RemoteAddr = addr
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if cookie == nil {
			cookie = firstCookie(t, rec)
		}
		if rec.Code != http.StatusOK {
			return
		}
		var body struct {
			Items []struct {
				SKU string `json:"sku"`
			} `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("page %d body: %v", *page, err)
		}
		for _, it := range body.Items {
			got[it.SKU] = struct{}{}
		}
		*page++
	}
}

// rotationRecords runs the rotation copier: ten addresses, one session each, every address
// paging on from where the previous one was refused. It returns the distinct records received.
func rotationRecords(t *testing.T, perHour int) int {
	t.Helper()
	g := testGateway(t, coverageConfig(coverageUpstream(t).URL, perHour), nil)
	got := make(map[string]struct{})
	page := 1
	for i := 0; i < 10; i++ {
		pageUntilRefused(t, g, fmt.Sprintf("198.51.100.%d:1234", 10+i), &page, got)
	}
	return len(got)
}

// TestCoverageStopsRotation is the audit's case: a copier that rotates addresses stays under
// every per-address and per-session budget, yet the coverage budget over heavy readers holds
// what it takes to a fixed total.
func TestCoverageStopsRotation(t *testing.T) {
	a := rotationRecords(t, 600)
	b := rotationRecords(t, 0)
	t.Logf("MEASURE: rotation over 10 addresses: %d records with coverage budget, %d without", a, b)

	// A fresh session gets at most 2 pages (48 records) before it is heavy, judged on what it
	// holds after the response.
	if limit := 600 + 48*10; a > limit {
		t.Fatalf("rotation took %d distinct records with the coverage budget, want at most %d", a, limit)
	}
	if a >= b {
		t.Fatalf("coverage budget took %d records, no fewer than the %d without it", a, b)
	}
}

// TestCoverageIgnoresLightReaders: 30 addresses each take one page, 24 records apiece, under
// the heavy-reader threshold. Normal browsing is never withheld, however much is taken overall.
func TestCoverageIgnoresLightReaders(t *testing.T) {
	g := testGateway(t, coverageConfig(coverageUpstream(t).URL, 600), nil)
	for i := 0; i < 30; i++ {
		req := browserHeaders(httptest.NewRequest("GET", fmt.Sprintf("http://gw/api/materials?page=%d", i+1), nil))
		req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", 100+i)
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("light reader %d answered %d, want 200", i, rec.Code)
		}
		if s := sessionByID(t, g, sessionIDOf(t, firstCookie(t, rec))); s.hasSignal(signalCoverage) || recordsOf(s) != coveragePageSize {
			t.Fatalf("light reader %d: %d records, signals %v", i, recordsOf(s), s.Signals)
		}
	}
}

// TestCoverageIsOnByDefault: a catalogue copy is bounded across sessions and
// addresses, not just within one polite session; the heavy-reader threshold
// stays at 50.
func TestCoverageIsOnByDefault(t *testing.T) {
	b := DefaultConfig().Budget
	if b.CoveragePerHour != 600 {
		t.Fatalf("default coverage_per_hour = %d, want 600 (on by default)", b.CoveragePerHour)
	}
	if got := heavyThreshold(b); got != 50 {
		t.Fatalf("default heavy-reader threshold = %d, want 50", got)
	}
}

// TestCoverageExemptsVerified: a verified export is delivered whole while the coverage budget
// is spent, and the same browser's ordinary page after it is still withheld, so the budget was
// in force the whole time.
func TestCoverageExemptsVerified(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	cfg := coverageConfig(coverageUpstream(t).URL, 50)
	cfg.VouchPub = path
	g := testGateway(t, cfg, nil)
	token := vouchToken(t, priv, liveClaims())

	// Pages 1 and 2 leave the session light (48 records), so the coverage budget does not see
	// them. Page 3 makes it heavy, and pages 3 and 4 take the window to 48 of 50; page 5 would
	// take it to 72.
	var cookie *http.Cookie
	for page := 1; page <= 4; page++ {
		req := browserHeaders(httptest.NewRequest("GET", fmt.Sprintf("http://gw/api/materials?page=%d", page), nil))
		req.RemoteAddr = "198.51.100.200:1234"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if cookie == nil {
			cookie = firstCookie(t, rec)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("page %d answered %d, want 200 inside the window", page, rec.Code)
		}
	}
	rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=5")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("page 5 answered %d, want the coverage budget to withhold it", rec.Code)
	}
	if !sessionByID(t, g, sessionIDOf(t, cookie)).hasSignal(signalCoverage) {
		t.Fatal("withheld page did not record the coverage signal")
	}

	// The verified export, from the same browser, while the window is spent.
	req := browserHeaders(httptest.NewRequest("GET", "http://gw"+VouchPath, nil))
	req.RemoteAddr = "198.51.100.200:1234"
	req.AddCookie(cookie)
	req.AddCookie(&http.Cookie{Name: VouchCookie, Value: token})
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("verified export -> %d %q, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), fmt.Sprintf("CV-%05d", coverageCatalogue-1)) {
		t.Fatalf("verified export truncated: %d bytes", rec.Body.Len())
	}
}
