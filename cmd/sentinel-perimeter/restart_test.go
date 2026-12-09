package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
)

// stateUpstream serves one page of three distinct JSON records per page number.
func stateUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"items":[{"sku":"P-%04d-A"},{"sku":"P-%04d-B"},{"sku":"P-%04d-C"}]}`, page, page, page)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// restartGateway builds a gateway with the same fixed model and secret every
// call uses, so two processes can be simulated over one cookie secret and store.
func restartGateway(t *testing.T, upstream string, secret []byte) *perimeter.Gateway {
	t.Helper()
	cfg := perimeter.DefaultConfig()
	cfg.Upstream = upstream
	cfg.App = "restart-test"
	cfg.Tripwire.Ledger = ""
	cfg.Budget = perimeter.Budget{
		CookielessPer10m: 1000, CookielessDataPer10m: 1000,
		RecordsPerSession: 2, RecordsPerIPDay: 1000,
	}
	g, err := perimeter.NewGateway(cfg, &perimeter.Model{B: -10}, perimeter.NewKeyer(secret),
		events.NewBus(), perimeter.StubBundle(), nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	return g
}

// gatewayGet sends one proxied request with a browser-less client UA and the
// Accept header a copier uses.
func gatewayGet(g *perimeter.Gateway, cookie *http.Cookie, target, accept string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "http://gw/api/materials"+target, nil)
	req.Header.Set("User-Agent", "python-httpx/0.27.0")
	req.Header.Set("Accept", accept)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// gatewayClients reads the gateway's grouped clients through its admin API.
func gatewayClients(t *testing.T, g *perimeter.Gateway) []perimeter.Client {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:7701/clients?window=15m", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	g.Admin().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /clients: %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Clients []perimeter.Client `json:"clients"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode clients: %v", err)
	}
	return out.Clients
}

// TestGatewayStateSurvivesRestart: a copier stopped before the process restarts
// is still stopped after it, with the records it took, and resumes over budget.
func TestGatewayStateSurvivesRestart(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	up := stateUpstream(t)
	secret := []byte("restart" + "-test-secret")

	first := restartGateway(t, up.URL, secret)
	first.SetSink(storeSink{st: st})

	rec := gatewayGet(first, nil, "?page=1", "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("first request: status %d", rec.Code)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name != "" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("the gateway set no session cookie")
	}
	gatewayGet(first, cookie, "?page=2", "application/json") // six records: past twice the limit

	clients := gatewayClients(t, first)
	if len(clients) != 1 {
		t.Fatalf("got %d clients, want 1", len(clients))
	}
	before := clients[0]
	if before.State != perimeter.ClientStopped || before.Records <= before.Budget {
		t.Fatalf("before restart: %+v", before)
	}

	// A new process with the same store and secret: the sink restores the state
	// the moment it is installed, before any request arrives.
	second := restartGateway(t, up.URL, secret)
	second.SetSink(storeSink{st: st})
	info, ok := second.ClientInfo(before.ID)
	if !ok {
		t.Fatal("the client is unknown after the restart")
	}
	if info.State != perimeter.ClientStopped || info.Records != before.Records {
		t.Fatalf("after restart: %+v, want stopped with %d records", info, before.Records)
	}

	// The copier's cookie still names a session over its budget: the next data
	// request resumes at the level it left at instead of a clean slate.
	if rec := gatewayGet(second, cookie, "?page=3", "text/html"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("resumed request: status %d, want 429 (the JSON is withheld, not forgiven)", rec.Code)
	}
	resumed, ok := second.ClientInfo(before.ID)
	if !ok || resumed.Level < 2 || resumed.Records < before.Records {
		t.Fatalf("resumed client: %+v ok=%v", resumed, ok)
	}
}

// TestForgetStateErasesDurableRows: forget removes the persisted state and the
// durable attribution judgement, so a restart does not resurrect the copier.
func TestForgetStateErasesDurableRows(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	up := stateUpstream(t)
	secret := []byte("forget" + "-test-secret")
	g := restartGateway(t, up.URL, secret)
	g.SetSink(storeSink{st: st})

	rec := gatewayGet(g, nil, "?page=1", "application/json")
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		cookie = c
	}
	gatewayGet(g, cookie, "?page=2", "application/json")
	clients := gatewayClients(t, g)
	if len(clients) != 1 || clients[0].State != perimeter.ClientStopped {
		t.Fatalf("clients: %+v", clients)
	}

	body := `{"clientId":"` + clients[0].ID + `"}`
	req := httptest.NewRequest("POST", "http://127.0.0.1:7701/forget", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	g.Admin().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("forget: %d: %s", rec.Code, rec.Body.String())
	}

	// A restart has nothing to restore, and the durable session row is un-judged.
	second := restartGateway(t, up.URL, secret)
	second.SetSink(storeSink{st: st})
	if info, ok := second.ClientInfo(clients[0].ID); ok {
		t.Fatalf("the forgotten client came back after a restart: %+v", info)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := st.RecentAttribution(ctx, time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatalf("RecentAttribution: %v", err)
	}
	for _, row := range rows {
		if row.IPHash == clients[0].IPHash && row.Level > 0 {
			t.Fatalf("durable attribution still judged after forget: %+v", row)
		}
	}
}
