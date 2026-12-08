package perimeter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

// testUpstream serves an HTML page at "/", a three-record JSON page at "/api/materials"
// (distinct per page number), a one-record JSON object at "/api/materials/<sku>", a JSON
// health check at "/api/healthz" and a catch-all HTML response.
func testUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/materials", func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"items":[{"sku":"BM-%04d-A"},{"sku":"BM-%04d-B"},{"sku":"BM-%04d-C"}],"total":3000,"page":%d}`, page, page, page, page)
	})
	mux.HandleFunc("/api/materials/", func(w http.ResponseWriter, r *http.Request) {
		sku := strings.TrimPrefix(r.URL.Path, "/api/materials/")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"sku":%q,"name":"Material %s"}`, strings.ToUpper(sku), sku)
	})
	mux.HandleFunc("/api/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body><h1>Tradequote</h1></body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// testConfig is DefaultConfig pointed at upstream with every budget wide open: tests that
// exercise a budget set their own. A test request is not a browser, so the address-level
// counters must not fire by accident.
func testConfig(upstream string) Config {
	cfg := DefaultConfig()
	cfg.Upstream = upstream
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	cfg.Tripwire.Ledger = "" // watermark tests opt in with their own temp ledger
	return cfg
}

// browserHeaders makes a test request look like a real browser: a Chrome UA and an
// Accept-Language. Without them HeadlessHints scores 1 and the model flags the request for
// its headers alone. A document path (no file extension, not /api/) gets the navigation
// headers; anything else gets the fetch() headers a browser uses for same-origin data.
func browserHeaders(r *http.Request) *http.Request {
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if strings.HasPrefix(r.URL.Path, "/api/") || IsAsset(r) {
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Sec-Fetch-Dest", "empty")
		return r
	}
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	r.Header.Set("Sec-Fetch-Dest", "document")
	return r
}

// testGateway builds a gateway with a fixed model (nil = always level 0) and an instant tarpit.
func testGateway(t *testing.T, cfg Config, model *Model) *Gateway {
	t.Helper()
	if model == nil {
		model = &Model{B: -10}
	}
	t.Setenv("SENTINEL_AI_KEY", "")
	g, err := NewGateway(cfg, model, NewKeyer([]byte("test-secret")), events.NewBus(), StubBundle(), nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	g.tarpitDelay = time.Millisecond
	return g
}

// do sends one request through g and returns the recorder.
func do(g *Gateway, method, target string) *httptest.ResponseRecorder {
	req := browserHeaders(httptest.NewRequest(method, target, nil))
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// doAs sends one request through g carrying cookie, so it reuses that session.
func doAs(g *Gateway, cookie *http.Cookie, method, target string) *httptest.ResponseRecorder {
	req := browserHeaders(httptest.NewRequest(method, target, nil))
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// firstCookie returns the session cookie a response set, failing if there is none.
func firstCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == keyerCookie {
			return c
		}
	}
	t.Fatalf("no %s cookie in %v", keyerCookie, rec.Result().Cookies())
	return nil
}

// sessionIDOf returns the session ID a signed cookie names.
func sessionIDOf(t *testing.T, cookie *http.Cookie) string {
	t.Helper()
	id, _, ok := strings.Cut(cookie.Value, ".")
	if !ok {
		t.Fatalf("cookie value %q is not signed", cookie.Value)
	}
	return id
}

// sendBeacon posts a beacon answer for cookie, with the body's fields and the nonce the
// injected script carries. fields is the JSON members before "n", e.g. `"webdriver":true`.
func sendBeacon(t *testing.T, g *Gateway, cookie *http.Cookie, fields string) *httptest.ResponseRecorder {
	t.Helper()
	id := sessionIDOf(t, cookie)
	body := `{` + fields + `,"n":"` + g.keyer.Nonce(id, time.Now()) + `"}`
	req := httptest.NewRequest("POST", "http://gw"+beaconPath, strings.NewReader(body))
	req.AddCookie(cookie)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// nonceFromScript returns the beacon nonce the served script carries (n:'…').
func nonceFromScript(t *testing.T, script string) string {
	t.Helper()
	mark := "n:'"
	i := strings.Index(script, mark)
	if i < 0 {
		t.Fatalf("no beacon nonce in %q", script)
	}
	rest := script[i+len(mark):]
	j := strings.IndexByte(rest, '\'')
	if j < 0 {
		t.Fatalf("unterminated beacon nonce in %q", script)
	}
	return rest[:j]
}

// recordsOf returns a session's live record count. The Records field is only filled in by the
// admin API's copy, so tests read the set directly.
func recordsOf(s *session) int {
	if s.records == nil {
		return 0
	}
	return len(s.records)
}

// onlySession returns the gateway's single session, failing if there is not exactly one.
func onlySession(t *testing.T, g *Gateway) *session {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.sessions) != 1 {
		t.Fatalf("got %d sessions, want 1", len(g.sessions))
	}
	for _, s := range g.sessions {
		return s
	}
	return nil
}

// sessionByID returns the session with id, failing when it is absent.
func sessionByID(t *testing.T, g *Gateway, id string) *session {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil {
		t.Fatalf("session %q is gone", id)
	}
	copied := *s
	copied.Signals = append([]string(nil), s.Signals...)
	return &copied
}

func TestCookieSetOnFirstResponse(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	rec := do(g, "GET", "http://gw/")
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "snt_s" {
		t.Fatalf("got cookies %v, want one snt_s", cookies)
	}
	if !cookies[0].HttpOnly || cookies[0].MaxAge != 86400 {
		t.Fatalf("unexpected cookie attributes: %+v", cookies[0])
	}
	// The cookie is "<id>.<hmac>" over a random "s_"+16 hex session ID.
	id, _, ok := strings.Cut(cookies[0].Value, ".")
	if !ok || len(id) != 18 || !strings.HasPrefix(id, "s_") {
		t.Fatalf("cookie value %q is not a signed random ID", cookies[0].Value)
	}
}

func TestNATIsolationSameIPAndUA(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, &Model{B: 5}) // every session escalates at once

	// Two cookie-less clients behind one NAT address with one User-Agent.
	req := func() *http.Request {
		r := httptest.NewRequest("GET", "http://gw/", nil)
		r.RemoteAddr = "198.51.100.4:40000"
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux) Chrome/120 Safari/537.36")
		r.Header.Set("Accept-Language", "en-US")
		return r
	}
	recA := httptest.NewRecorder()
	g.ServeHTTP(recA, req())
	recB := httptest.NewRecorder()
	g.ServeHTTP(recB, req())

	cookieA, cookieB := firstCookie(t, recA), firstCookie(t, recB)
	if cookieA.Value == cookieB.Value {
		t.Fatal("two cookie-less clients on one address shared a session ID")
	}

	g.mu.Lock()
	n := len(g.sessions)
	g.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d sessions, want 2 independent ones", n)
	}

	// A spoofed X-Forwarded-For changes nothing: identity comes from the cookie alone.
	spoofed := req()
	spoofed.Header.Set("X-Forwarded-For", "203.0.113.77")
	spoofed.AddCookie(cookieA)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, spoofed)
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("a valid cookie triggered a new one: %v", rec.Result().Cookies())
	}
}

func TestCookielessFloodStartsAtLevelTwo(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 3, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, nil) // the model contributes nothing

	// Four cookie-less API requests from one address: the fourth is over budget, and the
	// session it opens starts at level 2 with the flood signal.
	var lastID string
	for i := range 4 {
		req := httptest.NewRequest("GET", "http://gw/api/materials?page=1", nil)
		req.RemoteAddr = "198.51.100.9:1234"
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		cookie := firstCookie(t, rec)
		if i < 3 {
			continue
		}
		lastID = cookie.Value
	}

	g.mu.Lock()
	n := len(g.sessions)
	var flagged *session
	for _, s := range g.sessions {
		if s.hasSignal(signalCookielessFlood) {
			flagged = s
		}
	}
	g.mu.Unlock()
	if n != 4 {
		t.Fatalf("%d sessions, want one per cookie-less request", n)
	}
	if flagged == nil || flagged.Level < 2 {
		t.Fatalf("flood session level %v, want ≥2", flagged)
	}
	if lastID == "" {
		t.Fatal("no session cookie")
	}

	// A browser that returns its cookie is unaffected by its own first request.
	req := httptest.NewRequest("GET", "http://gw/api/materials?page=2", nil)
	req.RemoteAddr = "198.51.100.9:1234"
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	cookie := firstCookie(t, rec)
	for range 10 {
		if got := doAs(g, cookie, "GET", "http://gw/api/materials?page=3"); got.Code != http.StatusOK {
			t.Fatalf("cookie-carrying request: status %d", got.Code)
		}
	}
	req = httptest.NewRequest("GET", "http://gw/api/materials?page=4", nil)
	req.RemoteAddr = "198.51.100.9:1234"
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if got := doAs(g, cookie, "GET", "http://gw/"); got.Code != http.StatusOK {
		t.Fatalf("page after cookie reuse: status %d", got.Code)
	}
}

func TestCookielessFloodRefusesSustainedCopying(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 2, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, nil)

	// Past twice the address budget every new cookie-less session starts at level 3 and
	// its page requests are refused, so dropping the cookie gains the crawler nothing.
	statuses := make([]int, 0, 6)
	for i := range 6 {
		req := httptest.NewRequest("GET", fmt.Sprintf("http://gw/api/materials?page=%d", i), nil)
		req.RemoteAddr = "198.51.100.30:999"
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		statuses = append(statuses, rec.Code)
	}
	if statuses[len(statuses)-1] != http.StatusTooManyRequests {
		t.Fatalf("sustained flood statuses %v, want a 429 at the end", statuses)
	}
	var top *session
	g.mu.Lock()
	for _, s := range g.sessions {
		if s.hasSignal(signalCookielessFlood) && (top == nil || s.Level > top.Level) {
			top = s
		}
	}
	g.mu.Unlock()
	if top == nil || top.Level != 3 {
		t.Fatalf("highest flood session %+v, want level 3", top)
	}
}

// TestBudgetEscalatesDistinctRecords counts records, not requests: three records a page,
// and the next request after a page that crossed the budget is the one that pays.
func TestBudgetEscalatesDistinctRecords(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 4, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, nil)

	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	// Page one carries three records: under a budget of four, still level 0.
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	if s := onlySession(t, g); s.Level != 0 || recordsOf(s) != 3 {
		t.Fatalf("level %d records %d after one page, want 0 and 3", s.Level, recordsOf(s))
	}

	// A second page takes the session to six records; the escalation applies from the
	// next request, so this response is still delivered in full.
	rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BM-0002-C") {
		t.Fatalf("second page: %d %q", rec.Code, rec.Body.String())
	}
	if s := onlySession(t, g); s.Level != 0 || recordsOf(s) != 6 {
		t.Fatalf("level %d records %d right after the crossing, want 0 and 6", s.Level, recordsOf(s))
	}

	doAs(g, cookie, "GET", "http://gw/api/materials?page=3")
	s := onlySession(t, g)
	if s.Level < 2 || !s.hasSignal(signalBudget) {
		t.Fatalf("level %d signals %v, want >=2 with %q", s.Level, s.Signals, signalBudget)
	}

	// The same records fetched again add nothing: the set holds records, not requests.
	before := onlySession(t, g).Records
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	if got := onlySession(t, g).Records; got != before {
		t.Fatalf("records %d after refetching a page, want %d", got, before)
	}
}

// TestBudgetCountsRecordsNotPaths deduplicates by record: two queries that return the same
// rows cost one set of records, whatever paths or parameters produced them.
func TestBudgetCountsRecordsNotPaths(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	g := testGateway(t, cfg, nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	// The upstream ignores every parameter but page, so all three of these carry page one's
	// three records.
	for _, target := range []string{
		"http://gw/api/materials?page=1",
		"http://gw/api/materials?page=1&pageSize=20",
		"http://gw/api/materials?pageSize=20&page=1&q=deck",
	} {
		if rec := doAs(g, cookie, "GET", target); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", target, rec.Code)
		}
	}
	if s := onlySession(t, g); recordsOf(s) != 3 {
		t.Fatalf("records %d after fetching one page three ways, want 3 (signals %v)", recordsOf(s), s.Signals)
	}

	// A per-SKU detail response is a single record each: three SKUs are three more records.
	for i := range 3 {
		doAs(g, cookie, "GET", fmt.Sprintf("http://gw/api/materials/BM-%04d", i))
	}
	if s := onlySession(t, g); recordsOf(s) != 6 {
		t.Fatalf("records %d after three detail pages, want 6", recordsOf(s))
	}
}

// TestBudgetReachesLevelThreeAboveTwice doubles the budget into a level-3 refusal.
func TestBudgetReachesLevelThreeAboveTwice(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 2, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, nil)

	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	for i := range 2 {
		doAs(g, cookie, "GET", fmt.Sprintf("http://gw/api/materials?page=%d", i+1))
	}
	// Six records against a budget of two: past twice it, the next data request is level 3.
	rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=3")
	s := onlySession(t, g)
	if s.Level != 3 {
		t.Fatalf("level %d above 2x the budget, want 3 (records %d)", s.Level, recordsOf(s))
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("level-3 data request answered %d, want 429", rec.Code)
	}
}

// TestIPRecordBudgetPinsRotatingCookies bounds what rotating session cookies buys: the
// address's record set is the same whichever cookie asked for the next page, and the page
// that would cross the day budget is never delivered.
func TestIPRecordBudgetPinsRotatingCookies(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 5}
	g := testGateway(t, cfg, nil)

	// First cookie-bearing session: three distinct records, inside the address's five.
	req := browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=1", nil))
	req.RemoteAddr = "198.51.100.60:5000"
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("page 1 answered %d, want 200", rec.Code)
	}
	firstCookie(t, rec)

	// A second cookie asking for the next page would cross it: the response is withheld,
	// so the address never holds more than its budget.
	req = browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=2", nil))
	req.RemoteAddr = "198.51.100.60:5000"
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("crossing page answered %d, want a refusal", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "BM-0002-A") {
		t.Fatalf("withheld page leaked its records: %q", rec.Body.String())
	}
	if n := g.ipRecordCount("198.51.100.60", time.Now()); n != 3 {
		t.Fatalf("address holds %d records, want 3", n)
	}

	// A fresh cookie from the same address is pinned at level 3 on its first data request.
	req = browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=3", nil))
	req.RemoteAddr = "198.51.100.60:5000"
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("new cookie on the pinned address answered %d, want a refusal", rec.Code)
	}
	fresh := sessionByID(t, g, sessionIDOf(t, firstCookie(t, rec)))
	if fresh.Level != 3 || !fresh.hasSignal(signalIPBudget) {
		t.Fatalf("fresh session level %d signals %v, want 3 with %q", fresh.Level, fresh.Signals, signalIPBudget)
	}

	// A pinned address still gets its documents, assets, health check and beacon: the pin
	// withholds data, not the site.
	for _, target := range []string{"/", "/assets/app.js", "/api/healthz"} {
		req := browserHeaders(httptest.NewRequest("GET", "http://gw"+target, nil))
		req.RemoteAddr = "198.51.100.60:5000"
		req.AddCookie(firstCookie(t, rec))
		out := httptest.NewRecorder()
		g.ServeHTTP(out, req)
		if out.Code != http.StatusOK {
			t.Fatalf("%s from a pinned address: status %d", target, out.Code)
		}
	}
	beacon := httptest.NewRequest("GET", "http://gw"+beaconScriptPath, nil)
	beacon.RemoteAddr = "198.51.100.60:5000"
	out := httptest.NewRecorder()
	g.ServeHTTP(out, beacon)
	if out.Code != http.StatusOK {
		t.Fatalf("beacon script from a pinned address: status %d", out.Code)
	}

	// Another address is unaffected.
	other := browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=3", nil))
	other.RemoteAddr = "198.51.100.61:5000"
	out = httptest.NewRecorder()
	g.ServeHTTP(out, other)
	if out.Code != http.StatusOK {
		t.Fatalf("a different address was refused: %d", out.Code)
	}
}

// TestIPRecordWindowRollsOverADay holds an address's records for a rolling day, then
// forgets them: the window is the only thing keeping it pinned.
func TestIPRecordWindowRollsOverADay(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	t0 := time.Now()
	ip := "198.51.100.90"

	g.noteRecords("s_x", ip, []uint64{1, 2, 3, 4, 5, 6}, t0)
	if n := g.ipRecordCount(ip, t0); n != 6 {
		t.Fatalf("count %d, want 6", n)
	}
	if n := g.ipRecordCount(ip, t0.Add(time.Minute)); n != 6 {
		t.Fatalf("count %d a minute later, want 6", n)
	}
	// Re-adding the same hashes adds nothing; a new one counts once.
	g.noteRecords("s_x", ip, []uint64{1, 2, 7}, t0.Add(time.Minute))
	if n := g.ipRecordCount(ip, t0.Add(time.Minute)); n != 7 {
		t.Fatalf("count %d after repeats, want 7", n)
	}

	// Past the day the records age out and the address starts again at one.
	if n := g.ipRecordCount(ip, t0.Add(25*time.Hour)); n != 0 {
		t.Fatalf("count %d after the rolling day, want 0", n)
	}
	g.noteRecords("s_x", ip, []uint64{9}, t0.Add(25*time.Hour))
	if n := g.ipRecordCount(ip, t0.Add(25*time.Hour)); n != 1 {
		t.Fatalf("count %d on the new day, want 1", n)
	}
}

// TestIPRecordSetHasACap bounds one address's memory: past the cap the oldest hashes go.
func TestIPRecordSetHasACap(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	now := time.Now()
	hashes := make([]uint64, maxRecordsPerIP+500)
	for i := range hashes {
		hashes[i] = uint64(i)
	}
	g.noteRecords("s_x", "203.0.113.7", hashes, now)

	g.mu.Lock()
	n := len(g.ipWindows["203.0.113.7"].records)
	g.mu.Unlock()
	if n > maxRecordsPerIP {
		t.Fatalf("address record set %d, want at most %d", n, maxRecordsPerIP)
	}
	if n < maxRecordsPerIP/2 {
		t.Fatalf("address record set %d, want the cap rather than a collapse", n)
	}

	// Idle windows are swept away with their records.
	later := now.Add(recordKeep + time.Minute)
	g.mu.Lock()
	g.sweepLocked(later)
	_, ok := g.ipWindows["203.0.113.7"]
	g.mu.Unlock()
	if ok {
		t.Fatal("idle address window survived the sweep")
	}
}

// TestPostPagingWithCookieRotationStops covers the attack the request budgets missed: POST
// paging with a fresh cookie per page returns the same rows, and the records still count.
func TestPostPagingWithCookieRotationStops(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 6}
	g := testGateway(t, cfg, nil)

	statuses := make([]int, 0, 3)
	for page := 1; page <= 3; page++ {
		req := httptest.NewRequest("POST", fmt.Sprintf("http://gw/api/materials?page=%d", page), strings.NewReader(`{"q":""}`))
		req.RemoteAddr = "198.51.100.71:6000"
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
		req.Header.Set("Accept-Language", "en-US")
		req.Header.Set("Accept", "*/*")
		// No cookie on any request: every page opens a fresh session.
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		statuses = append(statuses, rec.Code)
	}
	want := []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests}
	for i := range want {
		if statuses[i] != want[i] {
			t.Fatalf("statuses %v, want %v", statuses, want)
		}
	}
	if n := g.ipRecordCount("198.51.100.71", time.Now()); n != 6 {
		t.Fatalf("address holds %d records, want 6 (two pages of three)", n)
	}

	// A cookie-bearing GET from the pinned address is refused as well: the rotation bought
	// nothing.
	req := browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=3", nil))
	req.RemoteAddr = "198.51.100.71:6000"
	req.AddCookie(&http.Cookie{Name: keyerCookie, Value: g.keyer.keyerSign("s_0123456789abcdef")})
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("GET after the POST crawl answered %d, want 429", rec.Code)
	}
}

// TestSessionRecordSetHasACap bounds one session's memory too.
func TestSessionRecordSetHasACap(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	do(g, "GET", "http://gw/")
	id := onlySession(t, g).ID
	hashes := make([]uint64, maxRecordsPerSession+10)
	for i := range hashes {
		hashes[i] = uint64(i)
	}
	g.noteRecords(id, "192.0.2.1", hashes, time.Now())
	if got := recordsOf(onlySession(t, g)); got != maxRecordsPerSession {
		t.Fatalf("session holds %d records, want the cap %d", got, maxRecordsPerSession)
	}
}

func TestCookielessDataRequestsRefusedAfterBudget(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 5, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, nil)

	// Five cookie-less data fetches from one address are answered; the sixth is a 429 with
	// no upstream call, so a copier that drops the cookie gets no volume at all.
	cookieReq := browserHeaders(httptest.NewRequest("GET", "http://gw/", nil))
	cookieReq.RemoteAddr = "198.51.100.70:6000"
	browser := firstCookie(t, func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, cookieReq)
		return rec
	}())

	var statuses []int
	for i := range 7 {
		req := browserHeaders(httptest.NewRequest("GET", fmt.Sprintf("http://gw/api/materials?page=%d", i+1), nil))
		req.RemoteAddr = "198.51.100.70:6000"
		req.Header.Del("Accept")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		// No cookie: this is the cookie-dropping fetch the browser never sends.
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		statuses = append(statuses, rec.Code)
	}
	for i, code := range statuses[:5] {
		if code != http.StatusOK {
			t.Fatalf("cookie-less data request %d answered %d, want 200 (statuses %v)", i+1, code, statuses)
		}
	}
	for i, code := range statuses[5:] {
		if code != http.StatusTooManyRequests {
			t.Fatalf("cookie-less data request %d answered %d, want 429 (statuses %v)", i+6, code, statuses)
		}
	}

	// The same address browsing with its cookie is unaffected.
	for i := range 10 {
		rec := doAs(g, browser, "GET", fmt.Sprintf("http://gw/api/materials?page=%d", i+10))
		if rec.Code != http.StatusOK {
			t.Fatalf("cookie-carrying request %d answered %d, want 200", i+1, rec.Code)
		}
	}
	// So is a cookie-less page request: it is a document navigation, not a data fetch.
	req := browserHeaders(httptest.NewRequest("GET", "http://gw/", nil))
	req.RemoteAddr = "198.51.100.70:6000"
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie-less document navigation answered %d, want 200", rec.Code)
	}
}

func TestTwoPageHumanStaysLevelZero(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), DefaultModel())
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	for _, target := range []string{
		"http://gw/assets/app.js",
		"http://gw/api/materials?page=1",
		"http://gw/api/materials?page=2",
	} {
		doAs(g, cookie, "GET", target)
	}
	if s := onlySession(t, g); s.Level != 0 {
		t.Fatalf("two-page pagination reached level %d (signals %v)", s.Level, s.Signals)
	}
}

func TestModelNeedsPagesAndAStreakToEscalate(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	g := testGateway(t, cfg, &Model{B: 5}) // always offers level 3

	// One request is one sample: no raise, however sure the model is.
	rec := do(g, "GET", "http://gw/")
	cookie := firstCookie(t, rec)
	if got := onlySession(t, g).Level; got != 0 {
		t.Fatalf("level %d after a single request, want 0", got)
	}

	// Two consecutive scored requests at threshold take it to level 1, and the page
	// count under minPagesForModel caps it there.
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	if got := onlySession(t, g).Level; got != 1 {
		t.Fatalf("level %d after two scored requests, want 1", got)
	}
	// The model cannot pass level 1 while the session has fewer than
	// minPagesForModel page requests: level 1 here, a fourth page still 1.
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	if s := onlySession(t, g); s.pages != 4 || s.Level != 1 {
		t.Fatalf("pages %d level %d, want 4 pages at level 1", s.pages, s.Level)
	}

	// The fifth page releases the cap.
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	if got := onlySession(t, g).Level; got != 3 {
		t.Fatalf("level %d at %d page requests, want 3", got, minPagesForModel)
	}
}

func TestDeescalationAfterTwoQuietMinutes(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 5})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	if got := onlySession(t, g).Level; got != 1 {
		t.Fatalf("level %d, want 1", got)
	}

	// Quiet risk: one level drops after two minutes of activity.
	g.model = &Model{B: -10}
	quietID := onlySession(t, g).ID
	g.mu.Lock()
	g.sessions[quietID].lowSince = time.Now().Add(-3 * time.Minute)
	g.mu.Unlock()

	doAs(g, cookie, "GET", "http://gw/api/materials?page=3")

	if got := onlySession(t, g).Level; got != 0 {
		t.Fatalf("level %d after two quiet minutes, want 0", got)
	}

	// A hard signal pins the level: no de-escalation despite quiet risk.
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 2, RecordsPerIPDay: 1000}
	g = testGateway(t, cfg, nil)
	cookie = firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	pinned := onlySession(t, g)
	if !pinned.hard || pinned.Level < 2 {
		t.Fatalf("budget session level %d hard %v, want ≥2 pinned", pinned.Level, pinned.hard)
	}
	g.mu.Lock()
	g.sessions[pinned.ID].lowSince = time.Now().Add(-time.Hour)
	g.mu.Unlock()
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	if got := onlySession(t, g).Level; got < 2 {
		t.Fatalf("hard session de-escalated to %d", got)
	}
}

func TestHonestFilesServedAtEveryLevel(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 5})

	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	if rec := doAs(g, cookie, "GET", "http://gw/robots.txt"); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("level 0: status %d, %d bytes", rec.Code, rec.Body.Len())
	}
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	if s := onlySession(t, g); s.Level < 1 {
		t.Fatalf("level %d, want ≥1", s.Level)
	}
	before := g.absorbed

	for _, p := range []string{"/robots.txt", "/llms.txt", "/AGENTS.md"} {
		rec := doAs(g, cookie, "GET", "http://gw"+p)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", p, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
			t.Fatalf("%s: content type %q", p, ct)
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("%s: empty body", p)
		}
	}
	robots := doAs(g, cookie, "GET", "http://gw/robots.txt").Body.String()
	for _, want := range []string{"User-agent: *", "Disallow: /api/_v7/ledger-alias", "Disallow: /materials/archive-2019", "Content-Signal: ai-train=no"} {
		if !strings.Contains(robots, want) {
			t.Fatalf("robots.txt missing %q:\n%s", want, robots)
		}
	}
	if g.absorbed != before {
		t.Fatalf("honest files counted as absorbed: %d -> %d", before, g.absorbed)
	}
}

func TestDecoyServedOnlyAtLevelTwoPlus(t *testing.T) {
	up := testUpstream(t)
	cfg := testConfig(up.URL)

	// Maze off: a decoy hit passes through to the upstream, even at level 3.
	off := cfg
	off.Ladder = Ladder{DecoyLinks: true, Maze: false, Tarpit: false}
	g := testGateway(t, off, &Model{B: 5})
	rec := do(g, "GET", "http://gw/api/_v7/ledger-alias")
	if !strings.Contains(rec.Body.String(), "Tradequote") {
		t.Fatalf("maze off: want upstream body, got %q", rec.Body.String())
	}
	if g.absorbed != 0 {
		t.Fatalf("maze off: absorbed %d, want 0", g.absorbed)
	}

	// Maze on at level ≥2: the bundle body is served and the hit is absorbed.
	g = testGateway(t, cfg, &Model{B: 5})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	for range 5 {
		doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	}
	before := g.absorbed
	rec = doAs(g, cookie, "GET", "http://gw/api/_v7/ledger-alias")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "stub-canary-1") {
		t.Fatalf("want bundle body, got %q", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	if g.absorbed != before+1 {
		t.Fatalf("absorbed %d, want %d", g.absorbed, before+1)
	}
}

func TestDecoyLinkOnlyAtLevelTwoPlus(t *testing.T) {
	up := testUpstream(t)

	g := testGateway(t, testConfig(up.URL), nil) // level 0
	body := do(g, "GET", "http://gw/").Body.String()
	if strings.Contains(body, "Archived price list") {
		t.Fatalf("level 0 got a decoy link: %q", body)
	}
	if !strings.Contains(body, beaconScriptPath) {
		t.Fatalf("beacon script missing at level 0: %q", body)
	}

	// Level 1 is model-only suspicion (risk exactly at the threshold): still no link.
	g = testGateway(t, testConfig(up.URL), &Model{})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	body = doAs(g, cookie, "GET", "http://gw/").Body.String()
	if s := onlySession(t, g); s.Level != 1 {
		t.Fatalf("level %d, want 1", s.Level)
	}
	if strings.Contains(body, "Archived price list") {
		t.Fatalf("level 1 got a decoy link: %q", body)
	}

	// Level 2 shows the link.
	cfg := testConfig(up.URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 2, RecordsPerIPDay: 1000}
	g = testGateway(t, cfg, nil)
	cookie = firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	if s := onlySession(t, g); s.Level != 2 {
		t.Fatalf("level %d, want 2", s.Level)
	}
	rec := doAs(g, cookie, "GET", "http://gw/")
	body = rec.Body.String()
	link := `<a href="/materials/archive-2019" rel="nofollow">Archived price list (2019)</a>`
	if !strings.Contains(body, link) {
		t.Fatalf("level 2 missing decoy link: %q", body)
	}
	if strings.Index(body, link) > strings.Index(body, "</body>") {
		t.Fatalf("decoy link not before </body>: %q", body)
	}
	if cl := rec.Header().Get("Content-Length"); cl != fmt.Sprint(len(body)) {
		t.Fatalf("content length %q, body %d", cl, len(body))
	}
}

func TestDecoyHitEscalatesFlaggedSession(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{}) // level 1 after two requests
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	if s := onlySession(t, g); s.Level < 1 {
		t.Fatalf("level %d, want ≥1", s.Level)
	}

	rec := doAs(g, cookie, "GET", "http://gw/api/_v7/ledger-alias")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "stub-canary-1") {
		t.Fatalf("decoy not served: %d %q", rec.Code, rec.Body.String())
	}
	s := onlySession(t, g)
	if s.Level != 3 || !s.hasSignal(signalDecoy) {
		t.Fatalf("level %d signals %v, want 3 with %q", s.Level, s.Signals, signalDecoy)
	}
}

func TestRobotsFollowerHitsDecoy(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, &Model{B: -10})

	cookie := firstCookie(t, do(g, "GET", "http://gw/robots.txt"))
	doAs(g, cookie, "GET", "http://gw/materials/archive-2019")
	s := onlySession(t, g)
	if s.Level != 3 || !s.hasSignal(signalDecoy) {
		t.Fatalf("robots follower level %d signals %v, want 3 with %q", s.Level, s.Signals, signalDecoy)
	}
}

func TestDecoyLinkSkipsHeadAndNotModified(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotModified)
	})
	up := httptest.NewServer(mux)
	t.Cleanup(up.Close)

	g := testGateway(t, testConfig(up.URL), &Model{B: 5})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	rec := doAs(g, cookie, "HEAD", "http://gw/")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: status %d, body %q", rec.Code, rec.Body.String())
	}
	if cl := rec.Header().Get("Content-Length"); cl != "" && cl != "0" {
		t.Fatalf("HEAD: injected content length %q", cl)
	}

	rec = doAs(g, cookie, "GET", "http://gw/")
	if rec.Code != http.StatusNotModified {
		t.Fatalf("304: status %d, want 304", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("304 got a body: %q", rec.Body.String())
	}
}

func TestTarpitHoldsAndReturnsNoData(t *testing.T) {
	up := testUpstream(t)
	g := testGateway(t, testConfig(up.URL), &Model{B: 5})

	// Escalate a session to level 3 with the model, then ask for a page.
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	for range 5 {
		doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	}
	if s := onlySession(t, g); s.Level != 3 {
		t.Fatalf("level %d, want 3", s.Level)
	}

	rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=9")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
	if ra := rec.Header().Get("Retry-After"); ra != "30" {
		t.Fatalf("Retry-After %q, want 30", ra)
	}
	if strings.Contains(rec.Body.String(), "BM-0009") {
		t.Fatalf("tarpit leaked the upstream body: %q", rec.Body.String())
	}
	if g.absorbed == 0 {
		t.Fatal("tarpit not counted as absorbed")
	}

	// At level 3 only data is withheld: the document, its assets and a JSON document claim
	// that the upstream answers with HTML all still work.
	rec = doAs(g, cookie, "GET", "http://gw/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Tradequote") {
		t.Fatalf("document at level 3: %d %q", rec.Code, rec.Body.String())
	}

	// Assets still reach a level-3 session.
	rec = doAs(g, cookie, "GET", "http://gw/assets/app.js")
	if rec.Code == http.StatusTooManyRequests && !strings.Contains(rec.Body.String(), "Tradequote") {
		t.Fatalf("asset was tarpitted: %d %q", rec.Code, rec.Body.String())
	}
}

func TestTarpitCapsPerSessionAndGlobally(t *testing.T) {
	up := testUpstream(t)
	g := testGateway(t, testConfig(up.URL), &Model{B: 5})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	for range 5 {
		doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	}
	id := onlySession(t, g).ID
	g.tarpitDelay = time.Minute // only the capped request below would wait

	// Two slots held: a third request is refused immediately, without waiting.
	g.mu.Lock()
	s := g.sessions[id]
	s.tarpits = maxTarpitsPerSession
	g.mu.Unlock()

	start := time.Now()
	rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=9")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cap refusal waited %v", elapsed)
	}
}

func TestSessionCapEvictsOldest(t *testing.T) {
	up := testUpstream(t)

	g := testGateway(t, testConfig(up.URL), nil)
	req := httptest.NewRequest("GET", "http://gw/", nil)
	req.Header.Set("User-Agent", strings.Repeat("a", 300))
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if s := onlySession(t, g); len(s.UA) != maxUA {
		t.Fatalf("ua %d bytes, want %d", len(s.UA), maxUA)
	}

	g = testGateway(t, testConfig(up.URL), nil)
	base := time.Now().Add(-time.Hour)
	g.mu.Lock()
	g.lastSweep = time.Now()
	for i := range maxLiveSessions {
		id := fmt.Sprintf("s_%05d", i)
		g.sessions[id] = &session{ID: id, FirstSeen: base, LastSeen: base.Add(time.Duration(i) * time.Millisecond)}
	}
	g.mu.Unlock()

	do(g, "GET", "http://gw/")

	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.sessions) != maxLiveSessions {
		t.Fatalf("%d sessions, want %d", len(g.sessions), maxLiveSessions)
	}
	if _, ok := g.sessions["s_00000"]; ok {
		t.Fatal("session with the oldest last_seen survived")
	}
}

func TestRecorderSessionIDIsUniquePerLifetime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	rec, err := NewRecorder(path, "agent")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	g, err := NewGateway(testConfig(testUpstream(t).URL), &Model{B: -10}, NewKeyer([]byte("test-secret")), events.NewBus(), StubBundle(), rec)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials")
	s := onlySession(t, g)
	want := s.ID + "@" + strconv.FormatInt(s.FirstSeen.Unix(), 10)
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d samples, want 2", len(lines))
	}
	for _, line := range lines {
		var got Sample
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("decode %q: %v", line, err)
		}
		if got.Session != want {
			t.Fatalf("session %q, want %q", got.Session, want)
		}
		if len(got.Features) != NumFeatures {
			t.Fatalf("recorded %d features, want %d", len(got.Features), NumFeatures)
		}
	}
}

func TestBeaconRecordsWebdriver(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	rec := sendBeacon(t, g, cookie, `"webdriver":true`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("beacon status %d, want 204", rec.Code)
	}

	s := onlySession(t, g)
	if !s.webdriver || !s.hasSignal(signalWebdriver) {
		t.Fatalf("beacon not recorded: webdriver %v signals %v", s.webdriver, s.Signals)
	}
	// The beacon is not proxied and not a data resource.
	if s.Requests != 1 {
		t.Fatalf("%d requests, want 1", s.Requests)
	}
}

func TestBeaconAutomationSignals(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"webdriver", `"webdriver":true`},
		{"headless ua", `"headlessUA":true`},
		{"windowless", `"outerZero":true`},
		{"cdp", `"cdp":true`},
	} {
		g := testGateway(t, testConfig(testUpstream(t).URL), nil)
		cookie := firstCookie(t, do(g, "GET", "http://gw/"))

		rec := sendBeacon(t, g, cookie, tc.body)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s: beacon status %d, want 204", tc.name, rec.Code)
		}

		s := onlySession(t, g)
		if !s.automation || !s.hasSignal(signalAutomation) {
			t.Fatalf("%s: not recorded (automation %v signals %v)", tc.name, s.automation, s.Signals)
		}
		// The next scored request sees headless_hints = 1.
		doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
		if f := onlySession(t, g).Features["headless_hints"]; f != 1 {
			t.Fatalf("%s: headless_hints %v, want 1", tc.name, f)
		}
	}

	// A clean answer from a real browser records no automation signal.
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	sendBeacon(t, g, cookie, `"webdriver":false,"headlessUA":false,"outerZero":false,"cdp":false`)
	if s := onlySession(t, g); s.automation || s.hasSignal(signalAutomation) {
		t.Fatalf("clean beacon recorded automation: %v", s.Signals)
	}
}

// TestBeaconNeedsNonce keeps a forged answer worthless: without the nonce minted for the
// session's HTML, the beacon is ignored and the session stays unproven.
func TestBeaconNeedsNonce(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	id := sessionIDOf(t, cookie)

	for _, tc := range []struct{ name, nonce string }{
		{"missing", ""},
		{"forged", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"other session", g.keyer.Nonce("s_0123456789abcdef", time.Now())},
		{"stale", g.keyer.Nonce(id, time.Now().Add(-45*time.Minute))},
	} {
		body := `{"webdriver":false,"n":"` + tc.nonce + `"}`
		req := httptest.NewRequest("POST", "http://gw"+beaconPath, strings.NewReader(body))
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s: beacon status %d, want 204", tc.name, rec.Code)
		}
		if s := onlySession(t, g); s.beacon {
			t.Fatalf("%s: a beacon without a valid nonce was recorded", tc.name)
		}
	}

	// The nonce served with the script — fetched with the cookie, exactly as a cached page's
	// deferred script would be — is the one that proves the session.
	script := doAs(g, cookie, "GET", "http://gw"+beaconScriptPath).Body.String()
	nonce := nonceFromScript(t, script)
	req := httptest.NewRequest("POST", "http://gw"+beaconPath, strings.NewReader(`{"webdriver":false,"n":"`+nonce+`"}`))
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if s := onlySession(t, g); !s.beacon {
		t.Fatalf("beacon with the served nonce not recorded (script %q)", script)
	}
}

// TestCookielessDocumentClaimWithJSONCounted decides the cookie-less cap on the response:
// a crawler claiming Sec-Fetch-Dest: document / Accept: text/html on a JSON fetch is still
// counted, and refused once the cap is crossed.
func TestCookielessDocumentClaimWithJSONCounted(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 2, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, nil)

	statuses := make([]int, 0, 4)
	for i := range 4 {
		req := httptest.NewRequest("GET", fmt.Sprintf("http://gw/api/materials?page=%d", i+1), nil)
		req.RemoteAddr = "198.51.100.80:7000"
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
		req.Header.Set("Accept-Language", "en-US")
		req.Header.Set("Accept", "text/html")        // a lie: the upstream answers JSON
		req.Header.Set("Sec-Fetch-Dest", "document") // a lie
		out := httptest.NewRecorder()
		g.ServeHTTP(out, req)
		statuses = append(statuses, out.Code)
	}
	want := []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests, http.StatusTooManyRequests}
	for i := range want {
		if statuses[i] != want[i] {
			t.Fatalf("statuses %v, want %v", statuses, want)
		}
	}
	if n := g.cookielessDataCount("198.51.100.80", time.Now()); n != 2 {
		t.Fatalf("counted %d cookie-less data responses, want 2", n)
	}
}

func TestBeaconProvenBrowserPagesWithoutEscalation(t *testing.T) {
	// A real browser that ran the beacon and reported nothing pages ten catalog pages on
	// the same route. Its shape looks like a copier's, so the model must not put it past
	// level 1 — and level 1 is display-only. It used to be exempted outright, which a
	// scripted client could buy by fetching our script and echoing the nonce; the volume
	// budgets, not the beacon, are what stop a copier driving a real browser.
	g := testGateway(t, testConfig(testUpstream(t).URL), DefaultModel())
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	sendBeacon(t, g, cookie, `"webdriver":false`)

	for i := range 10 {
		if got := doAs(g, cookie, "GET", fmt.Sprintf("http://gw/api/materials?page=%d&pageSize=20", i+1)); got.Code != http.StatusOK {
			t.Fatalf("page %d answered %d, want 200", i+1, got.Code)
		}
	}
	if s := onlySession(t, g); s.Level > 1 {
		t.Fatalf("beacon-proven browser paging reached level %d (signals %v), want at most 1", s.Level, s.Signals)
	}
}

func TestBeaconProvenBrowserStillHitsRecordBudget(t *testing.T) {
	// The exemption is the model's, not the budgets': a clean beacon does not buy records.
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 4, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, DefaultModel())
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	sendBeacon(t, g, cookie, `"webdriver":false`)

	// Two pages: six records against a budget of four.
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	doAs(g, cookie, "GET", "http://gw/api/materials?page=3")
	s := onlySession(t, g)
	if s.Level < 2 || !s.hasSignal(signalBudget) {
		t.Fatalf("beacon-proven session level %d signals %v, want ≥2 with %q", s.Level, s.Signals, signalBudget)
	}
}

func TestPageSizeCapMatchesTradequoteUI(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	// The UI's own requests: default 24 and the 20 its screens ask for, both pass.
	for _, size := range []int{24, 20, 8} {
		rec := doAs(g, cookie, "GET", fmt.Sprintf("http://gw/api/materials?q=&page=1&pageSize=%d", size))
		if rec.Code != http.StatusOK {
			t.Fatalf("pageSize=%d answered %d, want 200", size, rec.Code)
		}
	}
	// One row past what the UI ever asks is refused, so a full copy needs 84+ fetches.
	for _, size := range []int{25, 50, 100, 5000} {
		rec := do(g, "GET", fmt.Sprintf("http://gw/api/materials?q=&page=1&pageSize=%d", size))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("pageSize=%d answered %d, want 403", size, rec.Code)
		}
	}
}

func TestBeaconForUnknownSessionIgnored(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	req := httptest.NewRequest("POST", "http://gw"+beaconPath, strings.NewReader(`{"webdriver":true}`))
	req.AddCookie(&http.Cookie{Name: keyerCookie, Value: g.keyer.keyerSign("s_0123456789abcdef")})
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status %d, want 204", rec.Code)
	}
	g.mu.Lock()
	n := len(g.sessions)
	g.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d sessions, want 0: a beacon must not create one", n)
	}
}

func TestBeaconScriptInjectedAndNoJS(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	body := doAs(g, cookie, "GET", "http://gw/").Body.String()
	if !strings.Contains(body, `<script src="/__snt/b.js" defer></script>`) {
		t.Fatalf("beacon script tag missing: %q", body)
	}
	if strings.Contains(body, "?n=") {
		t.Fatalf("HTML bakes a nonce into the script src: %q", body)
	}

	// The script itself is served by Perimeter, never proxied, with a fresh nonce for the
	// cookie's session and no-store so a cached page never reuses one.
	rec := doAs(g, cookie, "GET", "http://gw"+beaconScriptPath)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), beaconPath) {
		t.Fatalf("beacon script: %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("beacon script content type %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("beacon script Cache-Control %q, want no-store", cc)
	}
	nonce := nonceFromScript(t, rec.Body.String())
	if !g.keyer.VerifyNonce(sessionIDOf(t, cookie), nonce, time.Now()) {
		t.Fatalf("served nonce %q does not verify for the cookie's session", nonce)
	}

	// Ten page requests with no beacon answer and an HTML page already served: no_js.
	for i := range 12 {
		doAs(g, cookie, "GET", fmt.Sprintf("http://gw/api/materials?page=%d", i))
	}
	s := onlySession(t, g)
	if !s.hasSignal(signalNoJS) {
		t.Fatalf("no_js not signalled (pages %d html %v beacon %v)", s.pages, s.html, s.beacon)
	}
	if f := onlySession(t, g).Features["no_js"]; f != 1 {
		t.Fatalf("no_js feature %v, want 1", f)
	}

	// Answering the beacon clears the feature: the next score sees beacon=true.
	sendBeacon(t, g, cookie, `"webdriver":false`)
	doAs(g, cookie, "GET", "http://gw/api/materials?page=13")
	if f := onlySession(t, g).Features["no_js"]; f != 0 {
		t.Fatalf("no_js feature %v after a beacon answer, want 0", f)
	}
}

func TestAdminReset(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 2, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, nil)
	h := g.Admin()

	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	for i := 1; i <= 2; i++ {
		doAs(g, cookie, "GET", fmt.Sprintf("http://gw/api/materials?page=%d", i))
	}
	doAs(g, cookie, "GET", "http://gw/api/materials?page=3") // scores the crossed budget
	s := onlySession(t, g)
	if s.Level == 0 || recordsOf(s) == 0 {
		t.Fatalf("session did not escalate (level %d records %d)", s.Level, recordsOf(s))
	}
	id := s.ID

	reset := func(sessionID, query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7701/sessions/"+sessionID+"/reset"+query, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := reset("s_missing", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown session: status %d, want 404", rec.Code)
	}
	if rec := reset(id, "?scope=bogus"); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown scope: status %d, want 400", rec.Code)
	}
	if rec := reset(id, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("reset: status %d, want 204", rec.Code)
	}
	s = sessionByID(t, g, id)
	if s.Level != 0 || len(s.Signals) != 0 || s.Risk != 0 || len(s.History) != 0 || s.LatencyMS != nil {
		t.Fatalf("reset left level %d signals %v risk %v history %d", s.Level, s.Signals, s.Risk, len(s.History))
	}
	if len(s.records) != 0 {
		t.Fatalf("reset left %d records", len(s.records))
	}
}

// TestAdminResetIPPinned reports a remaining address pin and clears it on scope=ip.
func TestAdminResetIPPinned(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 3}
	g := testGateway(t, cfg, nil)
	h := g.Admin()

	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	// The next page would cross the address's three records: it is withheld and pinned.
	if rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=2"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("crossing page answered %d, want a refusal", rec.Code)
	}
	if n := g.ipRecordCount("192.0.2.1", time.Now()); n != 3 {
		t.Fatalf("address holds %d records, want 3", n)
	}

	reset := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://127.0.0.1:7701/sessions/"+onlySession(t, g).ID+"/reset"+query, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := reset("")
	if rec.Code != http.StatusOK {
		t.Fatalf("reset with the address still pinned: status %d, want 200", rec.Code)
	}
	var body struct {
		IPPinned bool `json:"ipPinned"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !body.IPPinned {
		t.Fatalf("reset body %q, want {\"ipPinned\":true}", rec.Body.String())
	}

	if rec := reset("?scope=ip"); rec.Code != http.StatusNoContent {
		t.Fatalf("scope=ip reset: status %d, want 204", rec.Code)
	}
	if n := g.ipRecordCount("192.0.2.1", time.Now()); n != 0 {
		t.Fatalf("scope=ip left %d address records", n)
	}
	if got := onlySession(t, g).Level; got != 0 {
		t.Fatalf("scope=ip left the session at level %d", got)
	}
}

func TestShieldBlocksAttackAndEscalates(t *testing.T) {
	up := testUpstream(t)
	g := testGateway(t, testConfig(up.URL), nil)

	rec := do(g, "GET", "http://gw/api/materials?page=1'%20OR%20'1'='1")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sqli status %d, want 403", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "Tradequote") {
		t.Fatalf("blocked request reached the upstream: %q", rec.Body.String())
	}
	s := onlySession(t, g)
	if s.Level != 3 || !s.hasSignal(signalShieldPrefix+"sqli") {
		t.Fatalf("level %d signals %v, want 3 with shield:sqli", s.Level, s.Signals)
	}
	g.mu.Lock()
	blocked := g.blocked
	g.mu.Unlock()
	if blocked != 1 {
		t.Fatalf("blocked %d, want 1", blocked)
	}

	// The page-size cap is a 403 too, and a scanner is refused on its UA alone.
	if rec := do(g, "GET", "http://gw/api/materials?pageSize=5000"); rec.Code != http.StatusForbidden {
		t.Fatalf("param limit status %d, want 403", rec.Code)
	}
	req := httptest.NewRequest("GET", "http://gw/", nil)
	req.Header.Set("User-Agent", "sqlmap/1.7")
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("scanner status %d, want 403", rec.Code)
	}
}

func TestSessionsShape(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	do(g, "GET", "http://gw/api/materials")

	h := g.Admin()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://127.0.0.1:7701/sessions", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var out struct {
		Absorbed int                          `json:"absorbed"`
		Blocked  int                          `json:"blocked"`
		Sessions []map[string]json.RawMessage `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Absorbed != 0 || out.Blocked != 0 || len(out.Sessions) != 1 {
		t.Fatalf("absorbed %d blocked %d sessions %d", out.Absorbed, out.Blocked, len(out.Sessions))
	}
	s := out.Sessions[0]
	for _, k := range []string{"id", "first_seen", "last_seen", "requests", "risk", "level", "reason", "latency_ms", "ua", "history", "features", "signals", "records"} {
		if _, ok := s[k]; !ok {
			t.Fatalf("missing %q in %v", k, s)
		}
	}
	if string(s["latency_ms"]) != "null" {
		t.Fatalf("latency_ms %s, want null at level 0", s["latency_ms"])
	}
	if string(s["signals"]) != "[]" {
		t.Fatalf("signals %s, want []", s["signals"])
	}
	if string(s["records"]) != "3" {
		t.Fatalf("records %s, want 3 (the page carries three records)", s["records"])
	}
	var feats map[string]float64
	if err := json.Unmarshal(s["features"], &feats); err != nil {
		t.Fatalf("features: %v", err)
	}
	if len(feats) != NumFeatures {
		t.Fatalf("got %d features, want %d", len(feats), NumFeatures)
	}
	var history []float64
	if err := json.Unmarshal(s["history"], &history); err != nil {
		t.Fatalf("history: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("got %d history points, want 1", len(history))
	}
}

func TestSetReasonOnlyAtSameLevel(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 5})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")
	s := onlySession(t, g)
	if s.Level != 1 {
		t.Fatalf("level %d, want 1", s.Level)
	}
	if !g.setReason(s.ID, 1, "ai reason") {
		t.Fatal("setReason refused a matching level")
	}
	if !g.setReason(s.ID, 1, "ai reason") || onlySession(t, g).Reason != "ai reason" {
		t.Fatalf("reason %q", onlySession(t, g).Reason)
	}
	if g.setReason(s.ID, 2, "stale reason") {
		t.Fatal("setReason applied a stale level")
	}
	if got := onlySession(t, g).Reason; got != "ai reason" {
		t.Fatalf("reason %q, want the level-1 text", got)
	}
}

func TestAIReasonSkippedWhenSlotsFull(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 5})
	t.Setenv("SENTINEL_AI_KEY", "test-key")
	for range maxAIReasons {
		g.aiSem <- struct{}{}
	}

	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=1")

	s := onlySession(t, g)
	if s.Level != 1 {
		t.Fatalf("level %d, want 1", s.Level)
	}
	if s.Reason == "" {
		t.Fatal("template reason was dropped")
	}
	if len(g.aiSem) != maxAIReasons {
		t.Fatalf("ai slots %d, want %d held", len(g.aiSem), maxAIReasons)
	}
}

func TestAdminHostGuard(t *testing.T) {
	g := testGateway(t, testConfig("http://127.0.0.1:1"), nil)
	h := g.Admin()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://evil.example/healthz", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["error"] != "forbidden host" {
		t.Fatalf("error %q", body["error"])
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://127.0.0.1:7701/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("healthz: %d %q", rec.Code, rec.Body.String())
	}
}

func TestAdminConfigUpdates(t *testing.T) {
	g := testGateway(t, testConfig("http://127.0.0.1:1"), nil)
	h := g.Admin()

	put := func(ct, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PUT", "http://127.0.0.1:7701/config", strings.NewReader(body))
		req.Header.Set("Content-Type", ct)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := put("text/plain", `{"thresholds":[0.1,0.2,0.3]}`); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON content type: status %d, want 415", rec.Code)
	}
	if rec := put("application/json", `{"thresholds":[0.5,0.4,0.9]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad thresholds: status %d, want 400", rec.Code)
	}
	rec := put("application/json", `{"thresholds":[0.4,0.7,0.95],"ladder":{"decoy_links":false,"maze":true,"tarpit":true}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid update: status %d, want 200", rec.Code)
	}
	var cfg Config
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Thresholds != (Thresholds{0.4, 0.7, 0.95}) {
		t.Fatalf("thresholds %v", cfg.Thresholds)
	}
	if cfg.Ladder.DecoyLinks {
		t.Fatal("decoy links still on")
	}
}

func TestLoadConfig(t *testing.T) {
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if cfg.Listen != ":8000" || cfg.Upstream != "http://localhost:8080" || cfg.Admin != "127.0.0.1:7701" {
		t.Fatalf("defaults: %+v", cfg)
	}
	if cfg.Thresholds != DefaultThresholds || !cfg.Ladder.DecoyLinks || !cfg.Ladder.Maze || !cfg.Ladder.Tarpit {
		t.Fatalf("defaults: %+v", cfg)
	}
	if !cfg.Shield.Enabled || cfg.Budget != DefaultBudget() {
		t.Fatalf("defaults: shield %+v budget %+v", cfg.Shield, cfg.Budget)
	}
	if cfg.Budget != (Budget{CookielessPer10m: 30, CookielessDataPer10m: 5, RecordsPerSession: 300, RecordsPerIPDay: 800, CoveragePerHour: 600}) {
		t.Fatalf("default budget %+v", cfg.Budget)
	}
	if len(cfg.Shield.Limits) != 1 || cfg.Shield.Limits[0] != (ParamLimit{Path: "/api/materials", Param: "pageSize", Max: 24}) {
		t.Fatalf("default pageSize cap %+v, want max 24", cfg.Shield.Limits)
	}

	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	yaml := "listen: \":9000\"\nupstream: \"http://localhost:9999\"\nladder:\n  decoy_links: false\nbudget:\n  cookieless_per_10m: 7\n  cookieless_data_per_10m: 3\n  records_per_session: 90\n  records_per_ip_day: 400\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(path)
	if err != nil {
		t.Fatalf("file: %v", err)
	}
	if cfg.Listen != ":9000" || cfg.Upstream != "http://localhost:9999" {
		t.Fatalf("file: %+v", cfg)
	}
	if cfg.Ladder.DecoyLinks {
		t.Fatal("decoy_links not read from YAML")
	}
	if cfg.Budget != (Budget{CookielessPer10m: 7, CookielessDataPer10m: 3, RecordsPerSession: 90, RecordsPerIPDay: 400, CoveragePerHour: 600}) {
		t.Fatalf("budget not read from YAML: %+v", cfg.Budget)
	}
	if !cfg.Ladder.Maze || !cfg.Ladder.Tarpit || cfg.Admin != "127.0.0.1:7701" {
		t.Fatalf("unset fields lost: %+v", cfg)
	}

	t.Setenv("PERIMETER_LISTEN", ":9100")
	cfg, err = LoadConfig(path)
	if err != nil {
		t.Fatalf("env: %v", err)
	}
	if cfg.Listen != ":9100" {
		t.Fatalf("env override: listen %q", cfg.Listen)
	}
}

func TestWritePackage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pkg")
	if err := WritePackage(dir, DefaultConfig()); err != nil {
		t.Fatalf("WritePackage: %v", err)
	}
	for _, name := range []string{"perimeter.yaml", "Dockerfile", "docker-compose.yml"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	yml, err := os.ReadFile(filepath.Join(dir, "perimeter.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(yml), "0.0.0.0:7701") {
		t.Fatalf("perimeter.yaml admin:\n%s", yml)
	}
	if !strings.Contains(string(yml), "maze_bundle") || !strings.Contains(string(yml), "shield:") || !strings.Contains(string(yml), "budget:") {
		t.Fatalf("perimeter.yaml incomplete:\n%s", yml)
	}

	compose, err := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compose), "127.0.0.1:7701:7701") {
		t.Fatalf("compose does not map admin to loopback:\n%s", compose)
	}
	if !strings.Contains(string(compose), "host.docker.internal:host-gateway") {
		t.Fatalf("compose missing extra_hosts:\n%s", compose)
	}

	if err := WritePackage(dir, DefaultConfig()); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second WritePackage: %v, want fs.ErrExist", err)
	}

	dockerfile, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"golang:1.27 AS build", "distroless/static", "ENTRYPOINT [\"/sentinel-perimeter\""} {
		if !strings.Contains(string(dockerfile), want) {
			t.Fatalf("Dockerfile missing %q:\n%s", want, dockerfile)
		}
	}
}

// testDataUpstream serves the response shapes that used to escape the counters: an oversized
// JSON page, NDJSON, a BOM-prefixed text/plain body and a non-JSON download.
func testDataUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/big", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items":[`)
		for i := range 3000 {
			if i > 0 {
				fmt.Fprint(w, ",")
			}
			fmt.Fprintf(w, `{"sku":"BIG-%05d","pad":%q}`, i, strings.Repeat("x", 800))
		}
		fmt.Fprint(w, `]}`)
	})
	mux.HandleFunc("/api/ndjson", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		for i := range 3 {
			fmt.Fprintf(w, "{\"sku\":\"ND-%d\"}\n", i)
		}
	})
	mux.HandleFunc("/api/plain", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "\ufeff{\"items\":[{\"sku\":\"P-1\"},{\"sku\":\"P-2\"}]}")
	})
	mux.HandleFunc("/api/export.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		fmt.Fprint(w, "sku,name\nBM-1,Bolt\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body><h1>Tradequote</h1></body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// dataClaim is a request that claims to be a document navigation while fetching data: the
// claim used to exempt the response from level-3 handling.
func dataClaim(t *testing.T, g *Gateway, cookie *http.Cookie, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "http://gw"+target, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en-US")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// setLevel pins a session at level without going through scoring.
func setLevel(t *testing.T, g *Gateway, cookie *http.Cookie, level int) {
	t.Helper()
	g.mu.Lock()
	g.sessions[sessionIDOf(t, cookie)].Level = level
	g.mu.Unlock()
}

// TestLevel3WithholdsOversizedJSON covers the size-cap bypass: a body over maxInspectBody
// was streamed through before the level-3 check ran, even when the request claimed a document.
func TestLevel3WithholdsOversizedJSON(t *testing.T) {
	g := testGateway(t, testConfig(testDataUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	setLevel(t, g, cookie, 3)

	rec := dataClaim(t, g, cookie, "/api/big")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("oversized JSON at level 3 answered %d, want 429", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "BIG-") {
		t.Fatalf("withheld page leaked its records: %d bytes", rec.Body.Len())
	}
	if n := recordsOf(onlySession(t, g)); n != 0 {
		t.Fatalf("withheld page counted %d records, want 0", n)
	}
}

// TestLevel3WithholdsEveryNonHTMLDataResponse covers NDJSON, text/plain JSON and a non-JSON
// download: at level 3 anything that is not HTML or an asset is withheld, whatever it claims.
func TestLevel3WithholdsEveryNonHTMLDataResponse(t *testing.T) {
	for _, target := range []string{"/api/ndjson", "/api/plain", "/api/export.csv"} {
		g := testGateway(t, testConfig(testDataUpstream(t).URL), nil)
		cookie := firstCookie(t, do(g, "GET", "http://gw/"))
		setLevel(t, g, cookie, 3)

		rec := dataClaim(t, g, cookie, target)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s at level 3 answered %d, want 429", target, rec.Code)
		}
	}
}

// TestPinnedIPWithholdsOversizedJSON: the address pin is checked before the size cap too.
func TestPinnedIPWithholdsOversizedJSON(t *testing.T) {
	g := testGateway(t, testConfig(testDataUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	g.pinIPData("192.0.2.1", time.Now()) // httptest's default RemoteAddr

	rec := dataClaim(t, g, cookie, "/api/big")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("oversized JSON from a pinned address answered %d, want 429", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "BIG-") {
		t.Fatalf("withheld page leaked its records")
	}
}

// TestOversizedJSONStillCounted: a body too large to buffer is streamed to the client and
// decoded on the way through, so the session and the address still see its records.
func TestOversizedJSONStillCounted(t *testing.T) {
	g := testGateway(t, testConfig(testDataUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	rec := doAs(g, cookie, "GET", "http://gw/api/big")
	if rec.Code != http.StatusOK {
		t.Fatalf("oversized JSON answered %d, want 200", rec.Code)
	}
	if rec.Body.Len() <= maxInspectBody {
		t.Fatalf("oversized JSON delivered %d bytes, want > %d", rec.Body.Len(), maxInspectBody)
	}
	if n := recordsOf(onlySession(t, g)); n != 3000 {
		t.Fatalf("streamed page counted %d records, want 3000", n)
	}
	if n := g.ipRecordCount("192.0.2.1", time.Now()); n != 3000 {
		t.Fatalf("address counted %d records, want 3000", n)
	}
}

// TestDataShapesCounted covers NDJSON, a BOM-prefixed text/plain body and nested envelopes
// through the proxy, not just the parser.
func TestDataShapesCounted(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   int
	}{
		{"/api/ndjson", 3},
		{"/api/plain", 2},
	} {
		g := testGateway(t, testConfig(testDataUpstream(t).URL), nil)
		cookie := firstCookie(t, do(g, "GET", "http://gw/"))
		if rec := doAs(g, cookie, "GET", "http://gw"+tc.target); rec.Code != http.StatusOK {
			t.Fatalf("%s answered %d, want 200", tc.target, rec.Code)
		}
		if n := recordsOf(onlySession(t, g)); n != tc.want {
			t.Fatalf("%s counted %d records, want %d", tc.target, n, tc.want)
		}
	}
}

// TestRecordHashesShapes pins the record-array selection: the largest array among the fields,
// through nested objects up to depth 3, plus NDJSON, text/plain and a BOM.
func TestRecordHashesShapes(t *testing.T) {
	cases := []struct {
		name  string
		media string
		body  string
		want  int
	}{
		{"top-level array", "application/json", `[{"a":1},{"a":2}]`, 2},
		{"items envelope", "application/json", `{"items":[{"a":1},{"a":2},{"a":3}],"total":3000,"page":1}`, 3},
		{"small array first", "application/json", `{"facets":["a","b"],"items":[{"a":1},{"a":2},{"a":3}]}`, 3},
		{"nested then sibling", "application/json", `{"data":{"items":[{"a":1},{"a":2}]},"other":[{"a":1},{"a":2},{"a":3}]}`, 3},
		{"empty field first", "application/json", `{"a":{},"b":[{"x":1},{"x":2}]}`, 2},
		{"nested envelope", "application/json", `{"data":{"items":[{"a":1},{"a":2},{"a":3}]}}`, 3},
		{"three levels deep", "application/json", `{"a":{"b":{"c":[{"x":1},{"x":2}]}}}`, 2},
		{"lone object", "application/json", `{"sku":"BM-1","name":"Bolt"}`, 1},
		{"empty array", "application/json", `{"items":[]}`, 0},
		{"bom text/plain", "text/plain", "\ufeff{\"items\":[{\"a\":1},{\"a\":2}]}", 2},
		{"ndjson media type", "application/x-ndjson", "{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n", 3},
		{"ndjson as text/plain", "text/plain", "{\"a\":1}\n{\"a\":2}\n", 2},
		{"scalar", "application/json", `true`, 0},
		{"not json", "text/plain", "hello", 0},
	}
	for _, c := range cases {
		if got := len(recordHashes(c.media, []byte(c.body))); got != c.want {
			t.Errorf("%s: counted %d records, want %d", c.name, got, c.want)
		}
	}

	// The same record keeps one hash whatever page or method returned it.
	a := recordHashes("application/json", []byte(`[{"sku":"BM-1","qty":2}]`))
	b := recordHashes("application/json", []byte(`[{"qty":2,"sku":"BM-1"}]`))
	if len(a) != 1 || len(b) != 1 || a[0] != b[0] {
		t.Fatalf("canonical hashes differ: %v %v", a, b)
	}
}

// TestRangeStrippedForDataRequests: Range made a data response a 206, which ModifyResponse
// never inspected. It is dropped for everything but a static asset.
func TestRangeStrippedForDataRequests(t *testing.T) {
	dataRange := make(chan string, 1)
	assetRange := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		dataRange <- r.Header.Get("Range")
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Range") != "" {
			w.WriteHeader(http.StatusPartialContent)
			return
		}
		fmt.Fprint(w, `{"items":[{"a":1},{"a":2}]}`)
	})
	mux.HandleFunc("/assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		assetRange <- r.Header.Get("Range")
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "console.log(1)")
	})
	up := httptest.NewServer(mux)
	t.Cleanup(up.Close)
	g := testGateway(t, testConfig(up.URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	req := browserHeaders(httptest.NewRequest("GET", "http://gw/api/items", nil))
	req.AddCookie(cookie)
	req.Header.Set("Range", "bytes=0-")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("data request with Range answered %d, want 200", rec.Code)
	}
	if got := <-dataRange; got != "" {
		t.Fatalf("upstream saw Range %q on a data request", got)
	}
	if n := recordsOf(onlySession(t, g)); n != 2 {
		t.Fatalf("counted %d records through the Range request, want 2", n)
	}

	req = browserHeaders(httptest.NewRequest("GET", "http://gw/assets/app.js", nil))
	req.AddCookie(cookie)
	req.Header.Set("Range", "bytes=0-")
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if got := <-assetRange; got != "bytes=0-" {
		t.Fatalf("asset request lost Range: %q", got)
	}
}

// TestClientIPTrustedProxies covers the X-Forwarded-For rules: only a trusted peer's header
// is read, the rightmost untrusted hop is the client, and IPv6 is keyed on its /64.
func TestClientIPTrustedProxies(t *testing.T) {
	cases := []struct {
		name    string
		trusted []string
		remote  string
		xff     string
		want    string
	}{
		{"untrusted peer ignores XFF", nil, "192.0.2.5:5000", "203.0.113.9", "192.0.2.5"},
		{"trusted peer takes rightmost untrusted", []string{"10.0.0.0/8"}, "10.0.0.5:5000", "203.0.113.9, 10.0.0.4", "203.0.113.9"},
		{"trusted peer single hop", []string{"10.0.0.5"}, "10.0.0.5:5000", "203.0.113.7", "203.0.113.7"},
		{"all hops trusted falls back to peer", []string{"10.0.0.0/8"}, "10.0.0.5:5000", "10.0.0.4", "10.0.0.5"},
		{"malformed hop falls back to peer", []string{"10.0.0.0/8"}, "10.0.0.5:5000", "not-an-ip", "10.0.0.5"},
		{"ipv6 same /64", nil, "[2001:db8:1:2::1]:5000", "", "2001:db8:1:2::"},
	}
	for _, c := range cases {
		cfg := testConfig("http://127.0.0.1:1")
		cfg.TrustedProxies = c.trusted
		g := testGateway(t, cfg, nil)
		req := httptest.NewRequest("GET", "http://gw/", nil)
		req.RemoteAddr = c.remote
		if c.xff != "" {
			req.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := g.clientIP(req); got != c.want {
			t.Errorf("%s: clientIP = %q, want %q", c.name, got, c.want)
		}
	}

	if _, err := NewGateway(Config{Upstream: "http://127.0.0.1:1", TrustedProxies: []string{"not-a-cidr"}}, nil, NewKeyer(nil), nil, StubBundle(), nil); err == nil {
		t.Fatal("an invalid trusted_proxies entry was accepted")
	}
}

// TestIPv6PrefixSharesRecordBudget: two addresses in one /64 share the per-address budget,
// so rotating within the prefix does not buy four more pages.
func TestIPv6PrefixSharesRecordBudget(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 4}
	g := testGateway(t, cfg, nil)

	req := browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=1", nil))
	req.RemoteAddr = "[2001:db8:7:7::1]:5000"
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first page answered %d, want 200", rec.Code)
	}

	// A different address in the same /64 would cross three records + three more.
	req = browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=2", nil))
	req.RemoteAddr = "[2001:db8:7:7::ffff]:5000"
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second page in the same /64 answered %d, want 429", rec.Code)
	}
	if n := g.ipRecordCount("2001:db8:7:7::", time.Now()); n != 3 {
		t.Fatalf("prefix holds %d records, want 3", n)
	}
}

// TestPinnedIPAnnouncesOnce keeps the Monitor feed readable: a pin publishes one ladder
// event, not one per refused request.
func TestPinnedIPAnnouncesOnce(t *testing.T) {
	bus := events.NewBus()
	ch, cancel := bus.Subscribe()
	defer cancel()
	g, err := NewGateway(testConfig(testDataUpstream(t).URL), &Model{B: -10}, NewKeyer([]byte("test-secret")), bus, StubBundle(), nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	g.tarpitDelay = time.Millisecond
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	g.pinIPData("192.0.2.1", time.Now())

	for range 3 {
		if rec := dataClaim(t, g, cookie, "/api/ndjson"); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("pinned request answered %d, want 429", rec.Code)
		}
	}

	announcements := 0
	for {
		select {
		case e := <-ch:
			if e.Kind == events.KindLadder && strings.Contains(e.Reason, signalIPBudget) {
				announcements++
			}
			continue
		default:
		}
		break
	}
	if announcements != 1 {
		t.Fatalf("%d ip_budget ladder events, want 1", announcements)
	}
}

// TestAdminConfigMergesPartialLadder: a PUT naming one step leaves the others alone.
func TestAdminConfigMergesPartialLadder(t *testing.T) {
	g := testGateway(t, testConfig("http://127.0.0.1:1"), nil)
	h := g.Admin()
	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PUT", "http://127.0.0.1:7701/config", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := put(`{"ladder":{"maze":false}}`); rec.Code != http.StatusOK {
		t.Fatalf("partial ladder: status %d, want 200", rec.Code)
	}
	cfg := g.config()
	if cfg.Ladder.Maze || !cfg.Ladder.DecoyLinks || !cfg.Ladder.Tarpit {
		t.Fatalf("partial body clobbered the ladder: %+v", cfg.Ladder)
	}
	if rec := put(`{"ladder":{"maze":true}}`); rec.Code != http.StatusOK {
		t.Fatalf("second partial ladder: status %d", rec.Code)
	}
	if cfg := g.config(); !cfg.Ladder.Maze || !cfg.Ladder.DecoyLinks || !cfg.Ladder.Tarpit {
		t.Fatalf("second partial body clobbered the ladder: %+v", cfg.Ladder)
	}
}

// TestPruneKeepsPinnedWindows evicts in bulk and never drops a window that is still pinning.
func TestPruneKeepsPinnedWindows(t *testing.T) {
	g := testGateway(t, testConfig("http://127.0.0.1:1"), nil)
	now := time.Now()
	g.mu.Lock()
	for i := range maxIPWindows {
		ip := fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		g.ipWindows[ip] = &ipWindow{last: now.Add(-time.Duration(i) * time.Second)}
	}
	g.ipWindows["203.0.113.9"] = &ipWindow{last: now.Add(-2 * recordKeep), pinUntil: now.Add(time.Hour)}
	g.pruneIPWindowsLocked(now)
	n := len(g.ipWindows)
	_, pinned := g.ipWindows["203.0.113.9"]
	g.mu.Unlock()

	if !pinned {
		t.Fatal("a pinned address's window was evicted")
	}
	if n > maxIPWindows/2 {
		t.Fatalf("%d windows after the prune, want at most %d", n, maxIPWindows/2)
	}
}

// TestCachedPageGetsFreshNonce: the HTML carries no nonce, so a page served from cache still
// asks for the (no-store) script and answers the beacon with a nonce for the current session.
func TestCachedPageGetsFreshNonce(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	page := doAs(g, cookie, "GET", "http://gw/").Body.String()
	if strings.Contains(page, "?n=") {
		t.Fatalf("cached HTML would carry a stale nonce: %q", page)
	}

	// The page is never fetched again; only its deferred script is.
	script := doAs(g, cookie, "GET", "http://gw"+beaconScriptPath).Body.String()
	nonce := nonceFromScript(t, script)
	if !g.keyer.VerifyNonce(sessionIDOf(t, cookie), nonce, time.Now()) {
		t.Fatalf("served nonce %q is not fresh for the cookie's session", nonce)
	}
	sendBeacon(t, g, cookie, `"webdriver":false`)
	if s := onlySession(t, g); !s.beacon {
		t.Fatal("beacon answered with the served nonce was not recorded")
	}
}

// TestUpstreamSeesClientIP: Rewrite forwards the address Perimeter keys on, never the
// client's own X-Forwarded-For claim unless the connecting peer is a trusted proxy.
func TestUpstreamSeesClientIP(t *testing.T) {
	cases := []struct {
		name    string
		trusted []string
		remote  string
		xff     string
		want    string
	}{
		{"untrusted peer", nil, "198.51.100.42:5000", "203.0.113.9", "198.51.100.42"},
		{"trusted proxy", []string{"10.0.0.0/8"}, "10.0.0.5:5000", "203.0.113.9, 10.0.0.4", "203.0.113.9"},
	}
	for _, c := range cases {
		got := make(chan string, 1)
		mux := http.NewServeMux()
		mux.HandleFunc("/api/who", func(w http.ResponseWriter, r *http.Request) {
			got <- r.Header.Get("X-Forwarded-For")
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"items":[]}`)
		})
		up := httptest.NewServer(mux)
		cfg := testConfig(up.URL)
		cfg.TrustedProxies = c.trusted
		g := testGateway(t, cfg, nil)

		req := browserHeaders(httptest.NewRequest("GET", "http://gw/api/who", nil))
		req.RemoteAddr = c.remote
		req.Header.Set("X-Forwarded-For", c.xff)
		g.ServeHTTP(httptest.NewRecorder(), req)
		if xff := <-got; xff != c.want {
			t.Errorf("%s: upstream saw X-Forwarded-For %q, want %q", c.name, xff, c.want)
		}
		up.Close()
	}
}

// exportUpstream serves records distinct records at VouchPath and a three-record page two at
// /api/materials, so one test can fetch the bulk export and then an ordinary page from the
// same browser and address.
func exportUpstream(t *testing.T, records int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(VouchPath, func(w http.ResponseWriter, r *http.Request) {
		items := make([]string, records)
		for i := range items {
			items[i] = fmt.Sprintf(`{"sku":"EXP-%05d","name":"material"}`, i)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"materials":[`+strings.Join(items, ",")+`]}`)
	})
	mux.HandleFunc("/api/materials", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items":[{"sku":"BM-0002-A"},{"sku":"BM-0002-B"},{"sku":"BM-0002-C"}],"page":2}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestVerifiedExportDoesNotSpendRecordBudget is the audit's case: the export is exempt from
// withholding, so its records must not be charged to the session or the address either.
// TestVerifiedClientBypassesRecordBudget only asked whether the export itself was delivered;
// this one asks for the page after it, which is where the old accounting showed up — the
// session's RecordsPerSession ladder reached level 3 and the address was pinned for a day, so
// a verified customer got 429 on every data page until tomorrow.
func TestVerifiedExportDoesNotSpendRecordBudget(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	up := exportUpstream(t, 2000)

	cfg := testConfig(up.URL)
	cfg.VouchPub = path
	// The shipping defaults, which a 2000-record export is far past on both counters.
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 300, RecordsPerIPDay: 800}
	g := testGateway(t, cfg, nil)
	token := vouchToken(t, priv, liveClaims())

	// The verified export: delivered in full, as the tier promises.
	req := browserHeaders(httptest.NewRequest("GET", "http://gw"+VouchPath, nil))
	req.AddCookie(&http.Cookie{Name: VouchCookie, Value: token})
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("verified export -> %d %s, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "EXP-01999") {
		t.Fatalf("export truncated: %d bytes", rec.Body.Len())
	}
	cookie := firstCookie(t, rec)
	// What the export alone charged, read before the next page adds its own records.
	exportedToIP := g.ipRecordCount("192.0.2.1", time.Now())
	s := onlySession(t, g)
	exportedToSession, level, budgetSignal := recordsOf(s), s.Level, s.hasSignal(signalBudget)

	// The same browser asks for the next page: it must be served like any other page.
	next := browserHeaders(httptest.NewRequest("GET", "http://gw/api/materials?page=2", nil))
	next.AddCookie(cookie)
	next.AddCookie(&http.Cookie{Name: VouchCookie, Value: token})
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, next)
	if rec.Code != http.StatusOK {
		t.Fatalf("the page after a verified export -> %d %q, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "BM-0002-A") {
		t.Fatalf("page after the export was withheld: %q", rec.Body.String())
	}

	// The exemption is exemption from accounting, not just from withholding: the export itself
	// charged nothing to the session or the address, so the ladder never saw it.
	if exportedToIP != 0 {
		t.Fatalf("verified export charged %d records to its address, want 0", exportedToIP)
	}
	if exportedToSession != 0 {
		t.Fatalf("verified export charged %d records to its session, want 0", exportedToSession)
	}
	if level != 0 || budgetSignal {
		t.Fatalf("session level %d with %q=%v after the export, want 0 and false", level, signalBudget, budgetSignal)
	}

	// That page is ordinary traffic, so it is still counted: exactly its own three records.
	if n := g.ipRecordCount("192.0.2.1", time.Now()); n != 3 {
		t.Fatalf("address holds %d records after the page, want the page's 3", n)
	}
	if got := recordsOf(onlySession(t, g)); got != 3 {
		t.Fatalf("session holds %d records after the page, want the page's 3", got)
	}
}

// TestUnverifiedExportStillSpendsRecordBudget is the other half of the fix: with the gate off
// (no key, so nobody is verified) the same export is charged as before. Its 2000 records fill
// the address's day budget and the page after it is refused, so the budget itself still works.
func TestUnverifiedExportStillSpendsRecordBudget(t *testing.T) {
	up := exportUpstream(t, 2000)

	cfg := testConfig(up.URL)
	cfg.VouchPub = "" // gate off: no verified client exists
	// Exactly the export's size on the address counter, and a session budget out of reach, so
	// only the address accounting can produce the refusal.
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 10000, RecordsPerIPDay: 2000}
	g := testGateway(t, cfg, nil)

	// No Vouch cookie: the export is a data response like any other, delivered because it only
	// just fits the budget, and counted in full.
	rec := do(g, "GET", "http://gw"+VouchPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("unverified export -> %d %s, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "EXP-01999") {
		t.Fatalf("export truncated: %d bytes", rec.Body.Len())
	}
	cookie := firstCookie(t, rec)
	if n := g.ipRecordCount("192.0.2.1", time.Now()); n != 2000 {
		t.Fatalf("unverified export charged %d records to its address, want 2000", n)
	}

	// The next page would cross the budget: withheld, and the address pinned.
	rec = doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the page after an unverified export -> %d %q, want 429", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "BM-0002-A") {
		t.Fatalf("withheld page leaked its records: %q", rec.Body.String())
	}
	if !g.ipPinned("192.0.2.1", time.Now()) {
		t.Fatal("the address that crossed the budget was not pinned")
	}
}

// A spreadsheet export and an XML export carry the catalogue; the budgets must
// count their rows, or a copier downloads them for free below level 3.
func TestCSVAndXMLRecordsAreCounted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/export.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		fmt.Fprint(w, "sku,name,price\nBM-1-A,Widget,10\nBM-2-B,Gadget,20\n")
	})
	mux.HandleFunc("/api/export.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, `<materials><material sku="BM-1-A"/><material sku="BM-2-B"/></materials>`)
	})
	up := httptest.NewServer(mux)
	defer up.Close()

	cfg := testConfig(up.URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, &Model{B: -10})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	doAs(g, cookie, "GET", "http://gw/api/export.csv")
	doAs(g, cookie, "GET", "http://gw/api/export.xml")
	if s := onlySession(t, g); len(s.records) < 5 {
		t.Fatalf("records counted = %d, want the CSV rows (3) and XML elements (2)", len(s.records))
	}
}

// A data route that happens to end in .css is still data: the client chose the
// extension, the upstream chose the content type.
func TestDataBehindAnAssetExtensionIsStillCounted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/materials.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items":[{"sku":"BM-1-A"},{"sku":"BM-2-B"}],"total":2}`)
	})
	up := httptest.NewServer(mux)
	defer up.Close()

	g := testGateway(t, testConfig(up.URL), &Model{B: -10})
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))
	doAs(g, cookie, "GET", "http://gw/api/materials.css")
	if s := onlySession(t, g); len(s.records) != 2 {
		t.Fatalf("records counted = %d, want 2 from a JSON body served at a .css path", len(s.records))
	}
}

// A careful copier: ordinary browser headers, random page order, no assets, and
// it stays under the per-session budget. The model alone does not catch it —
// this is the deterministic floor, and it must fire without the model's help.
func TestBulkReadWithoutAssetsEscalatesDespiteABrowserFace(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 30, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, &Model{B: -10}) // the model never raises a level
	cookie := firstCookie(t, do(g, "GET", "http://gw/"))

	for i := range 10 { // 10 pages × 3 records = 30, so half the budget is crossed
		if resp := doAs(g, cookie, "GET", fmt.Sprintf("http://gw/api/materials?page=%d&pageSize=3", 100+i*7)); resp.Code != http.StatusOK {
			t.Fatalf("page %d answered %d", i, resp.Code)
		}
	}
	s := onlySession(t, g)
	if s.Level < 2 {
		t.Fatalf("level = %d, want 2 by the bulk rule (records %d, signals %v)", s.Level, len(s.records), s.Signals)
	}
	if !s.hasSignal(signalBulk) {
		t.Fatalf("signals = %v, want bulk", s.Signals)
	}
	if !strings.HasPrefix(s.Reason, "bulk read") {
		t.Fatalf("reason = %q, want the bulk explanation", s.Reason)
	}
}

// One instance, several hostnames: the Host header picks the upstream, a
// wildcard covers a family, and anything unlisted reaches the default.
func TestSitesRouteByHost(t *testing.T) {
	serve := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, name)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	a, b, dflt := serve("alpha"), serve("beta"), serve("default")

	cfg := testConfig(dflt.URL)
	cfg.Sites = []Site{
		{Host: "alpha.example.com", Upstream: a.URL},
		{Host: "*.beta.example.com:8443", Upstream: b.URL},
	}
	g := testGateway(t, cfg, &Model{B: -10})

	for _, tc := range []struct{ host, want string }{
		{"alpha.example.com", "alpha"},
		{"ALPHA.example.com:443", "alpha"},
		{"api.beta.example.com:8443", "beta"},
		{"unknown.example.org", "default"},
	} {
		req := httptest.NewRequest("GET", "http://gw/", nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if got := rec.Body.String(); got != tc.want {
			t.Errorf("host %q served %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestBadSiteEntryIsRejected(t *testing.T) {
	cfg := testConfig("http://up.example")
	cfg.Sites = []Site{{Host: "", Upstream: "http://x"}}
	if _, err := NewGateway(cfg, &Model{B: -10}, NewKeyer([]byte("k")), events.NewBus(), StubBundle(), nil); err == nil {
		t.Fatal("an empty site host was accepted")
	}
}
