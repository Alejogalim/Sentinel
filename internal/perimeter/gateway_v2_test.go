package perimeter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

// adminGet sends one admin request through h. The request comes from loopback,
// as the unauthenticated admin API requires.
func adminGet(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:7701"+path, nil)
	req.RemoteAddr = "127.0.0.1:54321"
	h.ServeHTTP(rec, req)
	return rec
}

// adminPost sends one JSON admin request through h.
func adminPost(h http.Handler, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "http://127.0.0.1:7701"+path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// clientsOf decodes GET /clients (all=1) into the API's answer.
func clientsOf(t *testing.T, g *Gateway, query string) ([]Client, Client) {
	t.Helper()
	rec := adminGet(g.Admin(), "/clients"+query)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /clients%s: status %d: %s", query, rec.Code, rec.Body.String())
	}
	var out struct {
		Clients []Client `json:"clients"`
		Window  string   `json:"window"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode clients: %v", err)
	}
	return out.Clients, Client{State: out.Window}
}

// eventsOf drains ch and returns the events of one kind.
func eventsOf(ch <-chan events.Event, kind events.Kind) []events.Event {
	var out []events.Event
	for {
		select {
		case e := <-ch:
			if e.Kind == kind {
				out = append(out, e)
			}
		default:
			return out
		}
	}
}

// TestAdminTokenAuth: a configured token requires the bearer header on every
// route but /healthz, and makes non-loopback hosts reachable; without it the
// loopback host guard still applies.
func TestAdminTokenAuth(t *testing.T) {
	token := "test" + "-admin-token"
	cfg := testConfig("http://127.0.0.1:1")
	cfg.AdminToken = token
	g := testGateway(t, cfg, nil)
	h := g.Admin()

	get := func(host, path, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://"+host+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := get("203.0.113.9:7701", "/status", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token from a non-loopback host: status %d, want 401", rec.Code)
	}
	if rec := get("203.0.113.9:7701", "/status", "Bearer "+token+"x"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: status %d, want 401", rec.Code)
	}
	rec := get("203.0.113.9:7701", "/status", "Bearer "+token)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token from a non-loopback host: status %d: %s", rec.Code, rec.Body.String())
	}
	if got := get("203.0.113.9:7701", "/healthz", ""); got.Code != http.StatusOK || got.Body.String() != "ok" {
		t.Fatalf("healthz without a token: %d %q", got.Code, got.Body.String())
	}

	// The token is a credential: it never appears in GET /config.
	cfgRec := get("127.0.0.1:7701", "/config", "Bearer "+token)
	if strings.Contains(cfgRec.Body.String(), token) {
		t.Fatal("GET /config leaked the admin token")
	}
	var decoded map[string]any
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if _, ok := decoded["admin_token"]; ok {
		t.Fatal("GET /config carries admin_token")
	}
	if _, ok := decoded["alerts"].(map[string]any)["webhook_url"]; ok {
		t.Fatal("GET /config carries the webhook URL")
	}
	if set, ok := decoded["alerts"].(map[string]any)["webhookSet"]; !ok || set != false {
		t.Fatalf("GET /config webhookSet = %v, want false", set)
	}
}

// TestClientsGroupCookieLessSessions: three cookie-less requests with the same
// address and User-Agent are one client with three sessions, not three clients.
func TestClientsGroupCookieLessSessions(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	for range 3 {
		if rec := do(g, "GET", "http://gw/api/materials"); rec.Code != http.StatusOK {
			t.Fatalf("request: status %d", rec.Code)
		}
	}
	clients, _ := clientsOf(t, g, "?window=15m&all=1")
	if len(clients) != 1 {
		t.Fatalf("got %d clients, want 1: %+v", len(clients), clients)
	}
	c := clients[0]
	if c.Sessions != 3 || c.Requests != 3 {
		t.Fatalf("client sessions %d requests %d, want 3 and 3", c.Sessions, c.Requests)
	}
	if c.UALabel != "Chrome 124" {
		t.Fatalf("uaLabel %q, want Chrome 124", c.UALabel)
	}
	if c.ID == "" || c.IPHash == "" {
		t.Fatalf("client needs an id and an ip hash: %+v", c)
	}
	if c.State != ClientVisitor {
		t.Fatalf("state %q, want visitor", c.State)
	}
	if len(c.TopPaths) == 0 || c.TopPaths[0].Path != "/api/materials" || c.TopPaths[0].Count != 3 {
		t.Fatalf("topPaths %+v, want /api/materials ×3", c.TopPaths)
	}
	// Records is the most one of its sessions received: the same three rows
	// three times are three distinct records, not nine.
	if c.Records != 3 || c.Budget != 1000 {
		t.Fatalf("records %d budget %d, want 3 and 1000", c.Records, c.Budget)
	}
}

// TestBudgetCrossingStopsOnce: crossing the session record budget stops the
// client and publishes exactly one stopped event for the crossing.
func TestBudgetCrossingStopsOnce(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget.RecordsPerSession = 2
	g := testGateway(t, cfg, nil)
	ch, cancel := g.bus.Subscribe()
	defer cancel()

	cookie := firstCookie(t, do(g, "GET", "http://gw/api/materials?page=1"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2") // 3 records > 2: crossing
	doAs(g, cookie, "GET", "http://gw/api/materials?page=3")
	doAs(g, cookie, "GET", "http://gw/api/materials?page=4")

	stopped := eventsOf(ch, events.KindStopped)
	if len(stopped) != 1 {
		t.Fatalf("got %d stopped events, want exactly 1", len(stopped))
	}
	if stopped[0].Client == "" {
		t.Fatal("the stopped event carries no client")
	}
	clients, _ := clientsOf(t, g, "?window=15m")
	if len(clients) != 1 {
		t.Fatalf("got %d clients, want 1", len(clients))
	}
	c := clients[0]
	if c.State != ClientStopped {
		t.Fatalf("state %q, want stopped", c.State)
	}
	if c.ID != stopped[0].Client {
		t.Fatalf("client %q, event names %q", c.ID, stopped[0].Client)
	}
	if c.Records <= c.Budget {
		t.Fatalf("records %d must be over budget %d", c.Records, c.Budget)
	}
	if len(c.Why) == 0 || !strings.Contains(c.Why[0], "budget") {
		t.Fatalf("why %v, want the data budget first", c.Why)
	}
}

// TestAllowLiftsBudgetStop: an allowed client skips the budgets it had crossed.
func TestAllowLiftsBudgetStop(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget.RecordsPerSession = 2
	g := testGateway(t, cfg, nil)

	cookie := firstCookie(t, do(g, "GET", "http://gw/api/materials?page=1"))
	for page := 2; page <= 4; page++ {
		doAs(g, cookie, "GET", "http://gw/api/materials?page="+itoa(page))
	}
	// Level 3 now: a data request is tarpitted.
	if rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=5"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("before allow: status %d, want 429", rec.Code)
	}
	clients, _ := clientsOf(t, g, "?window=15m")
	if len(clients) != 1 || clients[0].State != ClientStopped {
		t.Fatalf("clients before allow: %+v", clients)
	}

	body := `{"clientId":"` + clients[0].ID + `"}`
	if rec := adminPost(g.Admin(), "/allow", body); rec.Code != http.StatusOK {
		t.Fatalf("allow: status %d: %s", rec.Code, rec.Body.String())
	}
	after, _ := clientsOf(t, g, "?window=15m")
	if len(after) != 1 || after[0].State != ClientAllowed || after[0].AllowedUntil == nil {
		t.Fatalf("clients after allow: %+v", after)
	}
	if rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=6"); rec.Code != http.StatusOK {
		t.Fatalf("after allow: status %d, want 200", rec.Code)
	}
}

// TestForgetClearsClientAndSession: forget erases the client's counters and
// memory, and a session forget clears that session's judgement.
func TestForgetClearsClientAndSession(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget.RecordsPerSession = 2

	t.Run("client", func(t *testing.T) {
		g := testGateway(t, cfg, nil)
		cookie := firstCookie(t, do(g, "GET", "http://gw/api/materials?page=1"))
		doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
		clients, _ := clientsOf(t, g, "?window=15m")
		if len(clients) != 1 || clients[0].State != ClientStopped {
			t.Fatalf("clients before forget: %+v", clients)
		}
		if rec := adminPost(g.Admin(), "/forget", `{"clientId":"`+clients[0].ID+`"}`); rec.Code != http.StatusOK {
			t.Fatalf("forget: status %d: %s", rec.Code, rec.Body.String())
		}
		if _, ok := g.ClientInfo(clients[0].ID); ok {
			t.Fatal("the forgotten client is still known")
		}
		after, _ := clientsOf(t, g, "?window=15m&all=1")
		for _, c := range after {
			if c.State == ClientStopped {
				t.Fatalf("a stopped client survived the forget: %+v", c)
			}
		}
		// The next request starts clean.
		rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=3")
		if rec.Code != http.StatusOK {
			t.Fatalf("after forget: status %d, want 200", rec.Code)
		}
	})

	t.Run("session", func(t *testing.T) {
		g := testGateway(t, cfg, nil)
		cookie := firstCookie(t, do(g, "GET", "http://gw/api/materials?page=1"))
		id := sessionIDOf(t, cookie)
		doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
		if s := sessionByID(t, g, id); s.Level < 1 {
			t.Fatalf("session level %d before forget", s.Level)
		}
		if rec := adminPost(g.Admin(), "/forget", `{"sessionId":"`+id+`"}`); rec.Code != http.StatusOK {
			t.Fatalf("forget: status %d: %s", rec.Code, rec.Body.String())
		}
		s := sessionByID(t, g, id)
		if s.Level != 0 || len(s.records) != 0 || s.recordsBase != 0 {
			t.Fatalf("session after forget: level %d records %d base %d", s.Level, len(s.records), s.recordsBase)
		}
	})

	t.Run("unknown", func(t *testing.T) {
		g := testGateway(t, cfg, nil)
		if rec := adminPost(g.Admin(), "/forget", `{"clientId":"nope"}`); rec.Code != http.StatusNotFound {
			t.Fatalf("unknown client: status %d, want 404", rec.Code)
		}
	})
}

// TestSelftestMarker: only a request carrying a valid nonce gets the answer
// header, and its session is flagged, hidden by default and never persisted.
func TestSelftestMarker(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)

	rec := adminPost(g.Admin(), "/selftest/nonce", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("nonce: status %d: %s", rec.Code, rec.Body.String())
	}
	var minted struct {
		Nonce     string `json:"nonce"`
		ExpiresAt string `json:"expiresAt"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	if len(minted.Nonce) != 32 || minted.ExpiresAt == "" {
		t.Fatalf("nonce %q expires %q", minted.Nonce, minted.ExpiresAt)
	}

	selftestRequest := func(nonce, ua string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://gw/", nil)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html")
		if nonce != "" {
			req.Header.Set(selftestHeader, nonce)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		return rec
	}
	if got := selftestRequest(minted.Nonce, "sentinel-selftest/1.0"); got.Header().Get(selftestOKHeader) != "1" {
		t.Fatal("a valid nonce did not answer the self-test header")
	}
	if got := selftestRequest("", "sentinel-selftest-noheader/1.0"); got.Header().Get(selftestOKHeader) != "" {
		t.Fatal("a request without a nonce answered the self-test header")
	}
	if got := selftestRequest("bogus", "sentinel-selftest-forged/1.0"); got.Header().Get(selftestOKHeader) != "" {
		t.Fatal("a forged nonce answered the self-test header")
	}

	def, _ := clientsOf(t, g, "?window=15m")
	for _, c := range def {
		if c.State == ClientSelftest {
			t.Fatalf("a self-test client is visible by default: %+v", c)
		}
	}
	all, _ := clientsOf(t, g, "?window=15m&all=1")
	found := false
	for _, c := range all {
		if c.State == ClientSelftest {
			found = true
		}
	}
	if !found {
		t.Fatal("all=1 does not show the self-test client")
	}
}

// stateRecordingSink remembers what the gateway persisted, so a test can prove a
// self-test session is never written as a copier.
type stateRecordingSink struct {
	mu       sync.Mutex
	sessions []SessionRecord
	events   []EventRecord
	states   []StateRecord
}

func (s *stateRecordingSink) SaveSession(r SessionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = append(s.sessions, r)
	return nil
}

func (s *stateRecordingSink) SaveEvent(r EventRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, r)
	return nil
}

func (s *stateRecordingSink) SaveState(r StateRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states = append(s.states, r)
	return nil
}

func (s *stateRecordingSink) ForgetState(ForgetTarget) error { return nil }

func (s *stateRecordingSink) len() (sessions, eventRows, states int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions), len(s.events), len(s.states)
}

// TestSelftestIsNotPersisted: a self-test session is scored like any other but
// never saved as a copier, and its stop is not counted as real traffic.
func TestSelftestIsNotPersisted(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget.RecordsPerSession = 2
	g := testGateway(t, cfg, nil)
	sink := &stateRecordingSink{}
	g.SetSink(sink)

	rec := adminPost(g.Admin(), "/selftest/nonce", "")
	var minted struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &minted); err != nil {
		t.Fatalf("decode nonce: %v", err)
	}

	req := httptest.NewRequest("GET", "http://gw/api/materials?page=1", nil)
	req.Header.Set("User-Agent", "sentinel-selftest/1.0")
	req.Header.Set(selftestHeader, minted.Nonce)
	rec2 := httptest.NewRecorder()
	g.ServeHTTP(rec2, req)
	cookie := firstCookie(t, rec2)
	for page := 2; page <= 5; page++ {
		req := httptest.NewRequest("GET", "http://gw/api/materials?page="+itoa(page), nil)
		req.Header.Set("User-Agent", "sentinel-selftest/1.0")
		req.Header.Set(selftestHeader, minted.Nonce)
		req.AddCookie(cookie)
		g.ServeHTTP(httptest.NewRecorder(), req)
	}

	clients, _ := clientsOf(t, g, "?window=15m&all=1")
	if len(clients) != 1 || clients[0].State != ClientSelftest {
		t.Fatalf("clients: %+v", clients)
	}
	sessions, eventRows, states := sink.len()
	if sessions != 0 || eventRows != 0 || states != 0 {
		t.Fatalf("self-test wrote %d sessions, %d events, %d state rows; want 0/0/0", sessions, eventRows, states)
	}
	requests, _, stopped, _, _ := g.activity.counts(time.Now(), time.Minute)
	if requests != 0 || stopped != 0 {
		t.Fatalf("self-test counted as real traffic: %d requests, %d stopped", requests, stopped)
	}
}

// TestAPIRouteIgnoresAutomation: an api-policy route is budgets, shield and
// record counting only; the same headless traffic on a browser route escalates.
func TestAPIRouteIgnoresAutomation(t *testing.T) {
	up := testUpstream(t)
	cfg := testConfig(up.URL)
	model := &Model{B: 5}
	const headlessUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0 Safari/537.36"

	drive := func(g *Gateway) *httptest.ResponseRecorder {
		var rec *httptest.ResponseRecorder
		cookie := firstCookie(t, func() *httptest.ResponseRecorder {
			req := httptest.NewRequest("GET", "http://gw/", nil)
			req.Header.Set("User-Agent", headlessUA)
			req.Header.Set("Accept", "text/html")
			r := httptest.NewRecorder()
			g.ServeHTTP(r, req)
			return r
		}())
		for range 6 {
			req := httptest.NewRequest("GET", "http://gw/", nil)
			req.Header.Set("User-Agent", headlessUA)
			req.Header.Set("Accept", "text/html")
			req.AddCookie(cookie)
			rec = httptest.NewRecorder()
			g.ServeHTTP(rec, req)
		}
		return rec
	}

	browser := testGateway(t, cfg, model)
	drive(browser)
	if lvl := onlySession(t, browser).Level; lvl < 1 {
		t.Fatalf("browser route level %d, want the headless traffic to escalate", lvl)
	}

	apiCfg := cfg
	apiCfg.Routes = []Route{{Prefix: "/", Mode: RouteAPI}}
	api := testGateway(t, apiCfg, model)
	drive(api)
	s := onlySession(t, api)
	if s.Level != 0 {
		t.Fatalf("api route level %d, want 0", s.Level)
	}
	if s.hasSignal(signalNoJS) || s.hasSignal(signalAutomation) {
		t.Fatalf("api route recorded browser signals: %v", s.Signals)
	}
}

// TestRoutePolicyLongestPrefix: the longest configured prefix wins, and an
// unmatched path is browser policy.
func TestRoutePolicyLongestPrefix(t *testing.T) {
	routes := []Route{
		{Prefix: "/api/", Mode: RouteAPI},
		{Prefix: "/api/public/", Mode: RouteBrowser},
		{Prefix: "/api/public/copy/", Mode: RouteAPI},
	}
	cases := map[string]string{
		"/api/materials":         RouteAPI,
		"/api/public/materials":  RouteBrowser,
		"/api/public/copy/items": RouteAPI,
		"/console":               RouteBrowser,
	}
	for path, want := range cases {
		if got := routePolicy(routes, path); got != want {
			t.Fatalf("%s: %q, want %q", path, got, want)
		}
	}
}

// TestStatusActivityAndLedger: /status names the bundle and the model,
// /activity buckets the traffic, and /ledger tails the raw watermark file.
func TestStatusActivityAndLedger(t *testing.T) {
	up := testUpstream(t)
	cfg := testConfig(up.URL)
	cfg.App = "Tradequote"
	cfg.Tripwire.Ledger = filepath.Join(t.TempDir(), "ledger.jsonl")
	g := testGateway(t, cfg, nil)
	g.bundle = Bundle{
		V: 1, App: "Tradequote", Rotation: "2026-12-09", Signature: "c2ln",
		Files:  map[string]string{},
		Decoys: []Decoy{{Route: "/materials/archive-2019", Kind: "page", Body: "<html></html>", Canary: "c1"}},
	}
	h := g.Admin()

	do(g, "GET", "http://gw/")
	do(g, "GET", "http://gw/api/materials")

	rec := adminGet(h, "/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d: %s", rec.Code, rec.Body.String())
	}
	var status statusBody
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.App != "Tradequote" || status.Upstream != up.URL || status.PublicURL != "" {
		t.Fatalf("status identity: %+v", status)
	}
	if status.Version == "" || status.StartedAt.IsZero() || status.LastRequestAt == nil {
		t.Fatalf("status timestamps: %+v", status)
	}
	if !status.UpstreamUp {
		t.Fatal("a live upstream reports down before its first failed probe")
	}
	if status.Bundle.Source != "discovered" || !status.Bundle.Verified || status.Bundle.Decoys != 1 || status.Bundle.SignedAt == "" {
		t.Fatalf("bundle block: %+v", status.Bundle)
	}
	if status.Bundle.Signature != "c2ln" {
		t.Fatalf("bundle signature = %q, want the loaded bundle's", status.Bundle.Signature)
	}
	if status.Model.Source != "simulated corpus" || status.Model.N != 0 {
		t.Fatalf("model block: %+v", status.Model)
	}
	if status.Budget.RecordsPerSession != cfg.Budget.RecordsPerSession || status.Budget.RecordsPerIPDay != cfg.Budget.RecordsPerIPDay {
		t.Fatalf("budget block: %+v", status.Budget)
	}
	if status.Last15m.Requests < 2 || status.Last15m.Records < 3 || status.Last15m.Clients != 1 {
		t.Fatalf("last15m: %+v", status.Last15m)
	}

	rec = adminGet(h, "/activity?window=1h")
	var act struct {
		Window        string           `json:"window"`
		BucketSeconds int              `json:"bucketSeconds"`
		Buckets       []activityBucket `json:"buckets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &act); err != nil {
		t.Fatalf("decode activity: %v", err)
	}
	if act.Window != "1h" || act.BucketSeconds != 60 || len(act.Buckets) != 60 {
		t.Fatalf("activity layout: %+v", act)
	}
	requests := 0
	for _, b := range act.Buckets {
		requests += b.Requests
	}
	if requests < 2 {
		t.Fatalf("activity requests %d, want at least 2", requests)
	}

	rec = adminGet(h, "/ledger?from=0&limit=10")
	var tail struct {
		Lines []string `json:"lines"`
		Next  int      `json:"next"`
		Total int      `json:"total"`
		Reset bool     `json:"reset"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tail); err != nil {
		t.Fatalf("decode ledger: %v", err)
	}
	if len(tail.Lines) == 0 || tail.Total != len(tail.Lines) || tail.Next != tail.Total || tail.Reset {
		t.Fatalf("ledger tail: %+v", tail)
	}
	if !strings.HasPrefix(tail.Lines[0], "{") {
		t.Fatalf("ledger line is not raw JSON: %q", tail.Lines[0])
	}
	// From the end the tail is empty, and from beyond it resets to the start.
	rec = adminGet(h, "/ledger?from="+itoa(tail.Next))
	if err := json.Unmarshal(rec.Body.Bytes(), &tail); err != nil {
		t.Fatalf("decode ledger end: %v", err)
	}
	if len(tail.Lines) != 0 || tail.Next != tail.Total || tail.Reset {
		t.Fatalf("ledger tail at the end: %+v", tail)
	}
	rec = adminGet(h, "/ledger?from=99")
	if err := json.Unmarshal(rec.Body.Bytes(), &tail); err != nil {
		t.Fatalf("decode ledger reset: %v", err)
	}
	if !tail.Reset || len(tail.Lines) != tail.Total || tail.Next != tail.Total {
		t.Fatalf("ledger tail past the end: %+v, want reset from 0", tail)
	}
}

// TestUpstreamHealthEvents: an unreachable upstream is announced after the
// threshold, once, and recovery is announced when it answers again.
func TestUpstreamHealthEvents(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	g := testGateway(t, testConfig(deadURL), nil)
	g.setUpstreamDownAfter(0)
	ch, cancel := g.bus.Subscribe()
	defer cancel()

	g.probeUpstream(time.Now())
	if up, _ := g.upstreamStatus(); up {
		t.Fatal("a dead upstream reports up")
	}
	if got := len(eventsOf(ch, events.KindUpstreamDown)); got != 1 {
		t.Fatalf("got %d upstream_down events, want 1", got)
	}
	g.probeUpstream(time.Now())
	if got := len(eventsOf(ch, events.KindUpstreamDown)); got != 0 {
		t.Fatalf("got %d duplicate upstream_down events", got)
	}

	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer live.Close()
	u, err := url.Parse(live.URL)
	if err != nil {
		t.Fatal(err)
	}
	g.target = u
	g.probeUpstream(time.Now())
	if up, _ := g.upstreamStatus(); !up {
		t.Fatal("a recovered upstream reports down")
	}
	if got := len(eventsOf(ch, events.KindUpstreamUp)); got != 1 {
		t.Fatalf("got %d upstream_up events, want 1", got)
	}
}

// TestUALabels: the screen names the client family from its User-Agent.
func TestUALabels(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36":                 "Chrome 131",
		"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0":                                        "Firefox 130",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15": "Safari 17",
		"python-httpx/0.27.0":              "python-httpx",
		"curl/8.5.0":                       "curl",
		"Go-http-client/1.1":               "Go-http-client",
		"node-fetch/1.0 (+https://x.test)": "node-fetch",
		"opencode/2.4.6":                   "opencode/2.4.6",
		"Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":                                         "ClaudeBot",
		"Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)":                                          "GPTBot",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0 Safari/537.36": "Headless Chrome 120",
	}
	for ua, want := range cases {
		if got := uaLabel(ua); got != want {
			t.Fatalf("uaLabel(%q) = %q, want %q", ua, got, want)
		}
	}
}

// TestClientInfoExported: the seam the alerter uses answers a known client and
// refuses an unknown one.
func TestClientInfoExported(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	do(g, "GET", "http://gw/")
	clients, _ := clientsOf(t, g, "?window=15m")
	if len(clients) != 1 {
		t.Fatalf("got %d clients", len(clients))
	}
	info, ok := g.ClientInfo(clients[0].ID)
	if !ok || info.ID != clients[0].ID || info.UALabel != "Chrome 124" {
		t.Fatalf("ClientInfo: %+v ok=%v", info, ok)
	}
	if _, ok := g.ClientInfo("nope"); ok {
		t.Fatal("ClientInfo invented an unknown client")
	}
}

// TestClientDetail: the drawer endpoint answers the client, its timeline and
// the marks it was served, and answers 404 for an unknown client.
func TestClientDetail(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget.RecordsPerSession = 1
	g := testGateway(t, cfg, nil)

	cookie := firstCookie(t, do(g, "GET", "http://gw/api/materials?page=1"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2") // level 2: decoys unlocked
	if rec := doAs(g, cookie, "GET", "http://gw"+"/materials/archive-2019"); rec.Code != http.StatusOK {
		t.Fatalf("decoy page: status %d", rec.Code)
	}
	clients, _ := clientsOf(t, g, "?window=15m")
	if len(clients) != 1 {
		t.Fatalf("got %d clients", len(clients))
	}
	rec := adminGet(g.Admin(), "/clients/"+clients[0].ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client detail: %d: %s", rec.Code, rec.Body.String())
	}
	var detail struct {
		Client
		Timeline []struct {
			Kind string `json:"kind"`
			Path string `json:"path"`
		} `json:"timeline"`
		Marks []struct {
			Canary string `json:"canary"`
			Path   string `json:"path"`
		} `json:"marks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.ID != clients[0].ID {
		t.Fatalf("detail id %q", detail.ID)
	}
	if len(detail.Timeline) == 0 {
		t.Fatal("detail has no timeline")
	}
	if len(detail.Marks) == 0 || detail.Marks[0].Canary == "" {
		t.Fatalf("detail marks: %+v", detail.Marks)
	}
	if got := adminGet(g.Admin(), "/clients/nope"); got.Code != http.StatusNotFound {
		t.Fatalf("unknown client: %d, want 404", got.Code)
	}
}

// TestAllowByLegacyIP: the pre-client body still clears an address.
func TestAllowByLegacyIP(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget.RecordsPerSession = 2
	g := testGateway(t, cfg, nil)
	cookie := firstCookie(t, do(g, "GET", "http://gw/api/materials?page=1"))
	doAs(g, cookie, "GET", "http://gw/api/materials?page=2")
	clients, _ := clientsOf(t, g, "?window=15m")
	if len(clients) != 1 || clients[0].State != ClientStopped {
		t.Fatalf("clients: %+v", clients)
	}

	rec := adminPost(g.Admin(), "/allow", `{"ip":"192.0.2.1","hours":1}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("allow by ip: %d: %s", rec.Code, rec.Body.String())
	}
	var answer struct {
		IPHash string `json:"ipHash"`
		Until  string `json:"until"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decode allow: %v", err)
	}
	if answer.IPHash == "" || answer.Until == "" {
		t.Fatalf("allow answer: %+v", answer)
	}
	after, _ := clientsOf(t, g, "?window=15m")
	if len(after) != 1 || after[0].State != ClientAllowed {
		t.Fatalf("clients after an address allow: %+v", after)
	}
	if rec := doAs(g, cookie, "GET", "http://gw/api/materials?page=3"); rec.Code != http.StatusOK {
		t.Fatalf("allowed address: status %d, want 200", rec.Code)
	}
}

// TestConfigSaveKeepsAdminToken: PUT /config applies budget and routes, saves
// the file (keeping the token) and never clears the live token.
func TestConfigSaveKeepsAdminToken(t *testing.T) {
	token := "config" + "-token"
	cfg := testConfig("http://127.0.0.1:1")
	cfg.AdminToken = token
	g := testGateway(t, cfg, nil)
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	g.SetConfigPath(path)
	h := g.Admin()

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PUT", "http://127.0.0.1:7701/config", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := put(`{"routes":[{"prefix":"","mode":"api"}]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty route prefix: %d, want 400", rec.Code)
	}
	rec := put(`{"thresholds":[0.4,0.7,0.95],"budget":{"records_per_session":123},"routes":[{"prefix":"/api/public/","mode":"api"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT: %d: %s", rec.Code, rec.Body.String())
	}
	var answer struct {
		Config
		Saved bool `json:"saved"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !answer.Saved || answer.Budget.RecordsPerSession != 123 || len(answer.Routes) != 1 || answer.Routes[0].Mode != RouteAPI {
		t.Fatalf("answer: %+v", answer)
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatal("PUT /config leaked the admin token")
	}
	if g.config().AdminToken != token {
		t.Fatal("PUT /config wiped the admin token")
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if !strings.Contains(string(saved), "admin_token: "+token) {
		t.Fatalf("saved config lost the token:\n%s", saved)
	}
	// The token still opens the API after the save.
	req := httptest.NewRequest("GET", "http://127.0.0.1:7701/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	status := httptest.NewRecorder()
	h.ServeHTTP(status, req)
	if status.Code != http.StatusOK {
		t.Fatalf("status after save: %d", status.Code)
	}
}

// TestConfigSaveDataDirOverrides: a gateway with a data_dir saves the mutable
// half to the writable volume (its main config may be a read-only mount), never
// the admin token, and the next LoadConfig replays it over the main file.
func TestConfigSaveDataDirOverrides(t *testing.T) {
	clearConfigEnv(t)
	dataDir := t.TempDir()
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	main := "data_dir: \"" + dataDir + "\"\nbudget:\n  records_per_session: 100\n"
	if err := os.WriteFile(path, []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig("http://127.0.0.1:1")
	cfg.DataDir = dataDir
	cfg.AdminToken = "file" + "-token"
	g := testGateway(t, cfg, nil)
	g.SetConfigPath(path)
	h := g.Admin()

	req := httptest.NewRequest("PUT", "http://127.0.0.1:7701/config",
		strings.NewReader(`{"budget":{"records_per_session":77},"routes":[{"prefix":"/api/public/","mode":"api"}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.AdminToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"saved":true`) {
		t.Fatalf("PUT with data_dir: %d: %s", rec.Code, rec.Body.String())
	}

	overridesPath := filepath.Join(dataDir, "perimeter.overrides.yaml")
	saved, err := os.ReadFile(overridesPath)
	if err != nil {
		t.Fatalf("read overrides: %v", err)
	}
	if !strings.Contains(string(saved), "records_per_session: 77") || !strings.Contains(string(saved), "/api/public/") {
		t.Fatalf("overrides missing the update:\n%s", saved)
	}
	if strings.Contains(string(saved), cfg.AdminToken) {
		t.Fatalf("overrides persisted the admin token:\n%s", saved)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig after save: %v", err)
	}
	if loaded.Budget.RecordsPerSession != 77 || len(loaded.Routes) != 1 || loaded.Routes[0].Mode != RouteAPI {
		t.Fatalf("reloaded config = budget %+v routes %+v, want the saved values", loaded.Budget, loaded.Routes)
	}
}

// TestConfigSaveOmitsEnvToken: a token that came from the environment is not
// written into a file the operator kept it out of.
func TestConfigSaveOmitsEnvToken(t *testing.T) {
	clearConfigEnv(t)
	token := "env" + "-admin" + "-token"
	t.Setenv("PERIMETER_ADMIN_TOKEN", token)
	cfg := testConfig("http://127.0.0.1:1")
	cfg.AdminToken = token
	g := testGateway(t, cfg, nil)
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	g.SetConfigPath(path)
	h := g.Admin()

	req := httptest.NewRequest("PUT", "http://127.0.0.1:7701/config", strings.NewReader(`{"budget":{"records_per_session":55}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT: %d: %s", rec.Code, rec.Body.String())
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if strings.Contains(string(saved), token) {
		t.Fatalf("saved config persisted the env token:\n%s", saved)
	}
	if g.config().AdminToken != token {
		t.Fatal("PUT /config wiped the live env token")
	}
}

// TestActivityWindows: each window answers its documented bucket layout.
func TestActivityWindows(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), nil)
	do(g, "GET", "http://gw/")
	for window, want := range map[string]struct {
		buckets int
		seconds int
	}{"1h": {60, 60}, "24h": {48, 1800}, "7d": {56, 10800}} {
		rec := adminGet(g.Admin(), "/activity?window="+window)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", window, rec.Code)
		}
		var act struct {
			Window        string `json:"window"`
			BucketSeconds int    `json:"bucketSeconds"`
			Buckets       []struct {
				Requests int `json:"requests"`
			} `json:"buckets"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &act); err != nil {
			t.Fatalf("%s: decode: %v", window, err)
		}
		if act.Window != window || len(act.Buckets) != want.buckets || act.BucketSeconds != want.seconds {
			t.Fatalf("%s: got window %q, %d buckets of %ds", window, act.Window, len(act.Buckets), act.BucketSeconds)
		}
	}
}

// TestFlaggedSessionsCountsSessions: two sessions behind one grouped client (the
// same address and User-Agent) count as two flagged sessions, not one client.
func TestFlaggedSessionsCountsSessions(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	cfg.Budget = Budget{CookielessPer10m: 1000, CookielessDataPer10m: 1000, RecordsPerSession: 1000, RecordsPerIPDay: 1000}
	g := testGateway(t, cfg, &Model{B: 5})

	// Each cookie-less request opens a session; the second scored request of a
	// session is what crosses level 1.
	start := func(page string) *http.Cookie {
		return firstCookie(t, do(g, http.MethodGet, "http://gw/api/materials?page="+page))
	}
	first := start("1")
	second := start("2")
	doAs(g, first, http.MethodGet, "http://gw/api/materials?page=3")
	doAs(g, second, http.MethodGet, "http://gw/api/materials?page=4")

	clients, _ := clientsOf(t, g, "?window=15m&all=1")
	if len(clients) != 1 {
		t.Fatalf("clients = %+v, want one grouped client", clients)
	}
	if clients[0].Sessions != 2 || clients[0].FlaggedSessions != 2 {
		t.Fatalf("flagged sessions = %+v, want 2 of 2 sessions", clients[0])
	}

	// A second request on a session already counted does not count it again.
	doAs(g, first, http.MethodGet, "http://gw/api/materials?page=5")
	clients, _ = clientsOf(t, g, "?window=15m&all=1")
	if clients[0].FlaggedSessions != 2 {
		t.Fatalf("a repeat request recounted a session: %+v", clients[0])
	}
}

// TestClientCountersSurviveRestart: honest reads and the two new counters are
// written to the durable state and merged back on start.
func TestClientCountersSurviveRestart(t *testing.T) {
	cfg := testConfig(testUpstream(t).URL)
	g := testGateway(t, cfg, nil)
	sink := &stateRecordingSink{}
	g.SetSink(sink)

	g.ServeHTTP(httptest.NewRecorder(), browserHeaders(httptest.NewRequest(http.MethodGet, "http://gw/AGENTS.md", nil)))

	sink.mu.Lock()
	states := append([]StateRecord(nil), sink.states...)
	sink.mu.Unlock()
	var clientID string
	for _, rec := range states {
		if rec.Kind == StateClient && rec.HonestReads > 0 {
			clientID = rec.ID
		}
	}
	if clientID == "" {
		t.Fatalf("no client state with honest reads was saved: %+v", states)
	}

	restored := testGateway(t, cfg, nil)
	restored.SetSink(nil)
	restored.RestoreState(append(states, StateRecord{
		Kind: StateClient, ID: "flag-counter", DecoysServed: 2, FlaggedSessions: 1,
	}), time.Now())
	restored.mu.Lock()
	c := restored.clients[clientID]
	flagged := restored.clients["flag-counter"]
	restored.mu.Unlock()
	if c == nil || c.HonestReads != 1 {
		t.Fatalf("honest reads after restart = %+v", c)
	}
	if flagged == nil || flagged.DecoysServed != 2 || flagged.FlaggedSessions != 1 {
		t.Fatalf("new counters after restart = %+v", flagged)
	}
}
