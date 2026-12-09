package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// fakeGateway is a Perimeter admin API built from the contract's JSON shapes,
// with a public side so a self-test can walk it end to end. Everything is on
// httptest; nothing binds a real port.
type fakeGateway struct {
	t *testing.T

	token      string
	app        string
	publicURL  string
	upstream   string
	bundle     perimeterBundleStatus
	budget     perimeterBudget
	routes     []perimeterRouteStatus
	last15m    perimeterWindowCounts
	upstreamUp bool

	clients []perimeterClientInfo
	detail  map[string]perimeterClientInfo

	mu        sync.Mutex
	ledger    []string
	allow     []map[string]any
	forget    []map[string]any
	pageCalls int
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if g.token != "" && r.Header.Get("Authorization") != "Bearer "+g.token {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch {
	case r.URL.Path == "/status":
		writeJSON(w, http.StatusOK, perimeterStatus{
			App: g.app, Listen: ":8000", Upstream: g.upstream, PublicURL: g.publicURL,
			StartedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), Version: "test",
			UpstreamUp: g.upstreamUp, Bundle: g.bundle, Routes: g.routes,
			Budget: g.budget, Last15m: g.last15m,
		})
	case r.URL.Path == "/clients":
		writeJSON(w, http.StatusOK, perimeterClients{Clients: g.clients, Window: r.URL.Query().Get("window")})
	case strings.HasPrefix(r.URL.Path, "/clients/"):
		id := strings.TrimPrefix(r.URL.Path, "/clients/")
		info, ok := g.detail[id]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown client"})
			return
		}
		writeJSON(w, http.StatusOK, info)
	case r.URL.Path == "/allow":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.mu.Lock()
		g.allow = append(g.allow, body)
		g.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"clientId": body["clientId"], "until": "2026-12-16T00:00:00Z"})
	case r.URL.Path == "/forget":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.mu.Lock()
		g.forget = append(g.forget, body)
		g.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"forgotten": body["clientId"]})
	case r.URL.Path == "/ledger":
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		g.mu.Lock()
		lines := append([]string{}, g.ledger...)
		g.mu.Unlock()
		if from < 0 {
			from = 0
		}
		// A replaced or truncated ledger names a line that no longer exists:
		// the answer starts over from 0 and says so.
		reset := from > len(lines)
		if reset {
			from = 0
		}
		writeJSON(w, http.StatusOK, map[string]any{"lines": lines[from:], "next": len(lines), "total": len(lines), "reset": reset})
	case r.URL.Path == "/selftest/nonce":
		writeJSON(w, http.StatusOK, map[string]any{"nonce": "test-nonce", "expiresAt": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)})
	case r.URL.Path == "/activity":
		writeJSON(w, http.StatusOK, map[string]any{"window": r.URL.Query().Get("window"), "bucketSeconds": 60, "buckets": []any{}})
	case r.URL.Path == "/config":
		writeJSON(w, http.StatusOK, map[string]any{"budget": map[string]int{"recordsPerSession": 300}})
	case strings.HasPrefix(r.URL.Path, "/api/items"):
		g.page(w, r)
	case r.URL.Path == "/":
		w.Header().Set("X-Sentinel-Selftest-Ok", "1")
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html>quotes</html>")
	default:
		http.NotFound(w, r)
	}
}

// page serves 24 JSON rows per call and refuses with 429 once two pages have been
// served, which is the budget stop the self-test looks for.
func (g *fakeGateway) page(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.pageCalls++
	calls := g.pageCalls
	g.mu.Unlock()
	if calls > 2 {
		w.Header().Set("X-Sentinel-Selftest-Ok", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	rows := make([]map[string]string, 24)
	for i := range rows {
		rows[i] = map[string]string{"sku": fmt.Sprintf("BM-7741-Q-%d", i)}
	}
	w.Header().Set("X-Sentinel-Selftest-Ok", "1")
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}

// newPerimeterTestCore is the real router with a bridge the test can inspect.
func newPerimeterTestCore(t *testing.T) (*httptest.Server, *store.Store, *perimeterBridge) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	bridge := newPerimeterBridge(st, events.NewBus())
	srv := httptest.NewServer(guard("7710", coreHandlerWithPerimeter(st, events.NewBus(), nil, bridge)))
	t.Cleanup(srv.Close)
	return srv, st, bridge
}

// newFakeGateway starts a plain-HTTP gateway with a status that names its own
// address as the public URL.
func newFakeGateway(t *testing.T, token string) (*fakeGateway, *httptest.Server) {
	t.Helper()
	g := &fakeGateway{
		t: t, token: token, app: "Tradequote", upstream: "http://127.0.0.1:8080",
		upstreamUp: true,
		bundle:     perimeterBundleStatus{App: "Tradequote", Source: "configured", Verified: true},
		budget:     perimeterBudget{RecordsPerSession: 300, RecordsPerIPDay: 800},
		routes:     []perimeterRouteStatus{{Prefix: "/api/items/", Mode: "api"}},
		detail:     map[string]perimeterClientInfo{},
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	g.publicURL = srv.URL
	return g, srv
}

// app creates one web app in the store.
func createPerimeterApp(t *testing.T, st *store.Store, name, url string) store.App {
	t.Helper()
	app, err := st.CreateApp(context.Background(), store.App{Name: name, Kind: "web", URL: url})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	return app
}

// remoteTarget stores a target the way the package route would.
func remoteTarget(t *testing.T, st *store.Store, appID int64, admin, token, pin string) store.PerimeterTarget {
	t.Helper()
	target, err := st.CreatePerimeterTarget(context.Background(), store.PerimeterTarget{
		AppID: appID, Kind: "remote", AdminURL: admin, Token: token, CertSHA256: pin,
	})
	if err != nil {
		t.Fatalf("CreatePerimeterTarget: %v", err)
	}
	return target
}

func TestPerimeterPackageCreatesPendingTargetAndNeverLeaksTheToken(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	dir := filepath.Join(t.TempDir(), "package")

	res, payload := call(t, core, http.MethodPost, "/api/perimeter/package", map[string]any{
		"appId": app.ID, "dir": dir, "upstream": "http://127.0.0.1:8080",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("package = %d (%s)", res.StatusCode, payload)
	}
	var answer struct {
		TargetID   int64    `json:"targetId"`
		Files      []string `json:"files"`
		CertSHA256 string   `json:"certSha256"`
		Steps      []string `json:"steps"`
	}
	if err := json.Unmarshal(payload, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.TargetID == 0 || len(answer.Files) == 0 || len(answer.Steps) != 3 {
		t.Fatalf("package answer = %s", payload)
	}
	if bytes.Contains(bytes.ToLower(payload), []byte(`"token"`)) {
		t.Fatalf("the package answer has a token field: %s", payload)
	}

	target, ok, err := st.PerimeterTargetByID(context.Background(), answer.TargetID)
	if err != nil || !ok {
		t.Fatalf("pending target: ok=%v err=%v", ok, err)
	}
	if target.Kind != "remote" || target.AdminURL != "" || target.AppID != app.ID {
		t.Fatalf("pending target = %+v", target)
	}

	// A token in the row must not appear in the targets route either.
	if _, err := st.DB.Exec(`UPDATE perimeter_targets SET token = ? WHERE id = ?`, "sk"+"-live-123", target.ID); err != nil {
		t.Fatal(err)
	}
	res, payload = call(t, core, http.MethodGet, "/api/perimeter/targets", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("targets = %d (%s)", res.StatusCode, payload)
	}
	if bytes.Contains(payload, []byte("sk-live-123")) || bytes.Contains(bytes.ToLower(payload), []byte(`"token"`)) {
		t.Fatalf("targets leak the token: %s", payload)
	}
	var views []perimeterTargetView
	if err := json.Unmarshal(payload, &views); err != nil {
		t.Fatal(err)
	}
	if len(views) != 2 {
		t.Fatalf("targets = %+v, want the local gateway and the pending one", views)
	}
	if views[0].Kind != "local" || views[1].Kind != "remote" || views[1].Connected {
		t.Fatalf("targets = %+v", views)
	}
}

// TestPerimeterPinningMismatchIsPlainWords: the desktop authenticates the gateway
// by the certificate fingerprint in the package, not by a CA.
func TestPerimeterPinningMismatchIsPlainWords(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")

	fake, tls := newFakeTLSGateway(t)
	_ = fake
	right := leafSHA256(t, tls)
	wrong := strings.Repeat("0", 64)
	if wrong == right {
		t.Fatal("degenerate test pin")
	}

	mismatch := remoteTarget(t, st, app.ID, "", "tok"+"en", wrong)
	res, payload := call(t, core, http.MethodPatch, fmt.Sprintf("/api/perimeter/targets/%d", mismatch.ID), map[string]any{
		"adminUrl": tls.URL, "publicUrl": "https://quotes.example.com",
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatch = %d (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "certificate does not match the package") {
		t.Fatalf("mismatch error = %s", payload)
	}

	// The same package pin reaches the gateway and returns its status.
	okTarget := remoteTarget(t, st, app.ID, "", "tok"+"en", right)
	res, payload = call(t, core, http.MethodPatch, fmt.Sprintf("/api/perimeter/targets/%d", okTarget.ID), map[string]any{
		"adminUrl": tls.URL, "publicUrl": "https://quotes.example.com",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("pinned patch = %d (%s)", res.StatusCode, payload)
	}
	var status perimeterStatus
	if err := json.Unmarshal(payload, &status); err != nil {
		t.Fatal(err)
	}
	if status.App != "Tradequote" {
		t.Fatalf("status = %+v", status)
	}
}

func TestPerimeterTokenRefusedIsPlainWords(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	_, srv := newFakeGateway(t, "sekrit"+"-token")

	target := remoteTarget(t, st, app.ID, "", "wrong"+"-token", "")
	res, payload := call(t, core, http.MethodPatch, fmt.Sprintf("/api/perimeter/targets/%d", target.ID), map[string]any{
		"adminUrl": srv.URL, "publicUrl": srv.URL,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("token refusal = %d (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "token refused") {
		t.Fatalf("token error = %s", payload)
	}
}

func TestPerimeterOverviewNotConnected(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")

	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("overview = %d (%s)", res.StatusCode, payload)
	}
	var answer struct {
		Target    *perimeterTargetView `json:"target"`
		Connected bool                 `json:"connected"`
		Status    *perimeterStatus     `json:"status"`
		NeedsYou  []perimeterNeed      `json:"needsYou"`
		HasServer bool                 `json:"hasServer"`
	}
	if err := json.Unmarshal(payload, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Target != nil || answer.Connected || answer.Status != nil {
		t.Fatalf("overview with no target = %s", payload)
	}
	if !answer.HasServer || len(answer.NeedsYou) != 1 || answer.NeedsYou[0].Kind != "not_connected" {
		t.Fatalf("needsYou = %+v hasServer=%v", answer.NeedsYou, answer.HasServer)
	}
}

func TestPerimeterOverviewConnectedAndRelays(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	gw, srv := newFakeGateway(t, "")
	gw.clients = []perimeterClientInfo{{
		ID: "d9cf000000000001", IPHash: "aabb", UA: "python-httpx/0.27", UALabel: "python-httpx",
		State: "stopped", Records: 610, Budget: 300, LastPath: "/api/materials", MarksServed: 10,
		Why: []string{"records budget exceeded"},
	}}
	gw.detail["d9cf000000000001"] = gw.clients[0]
	target := remoteTarget(t, st, app.ID, srv.URL, "", "")
	// The public URL is the operator's, never copied from a gateway's /status.
	if err := st.UpdatePerimeterTargetEndpoints(context.Background(), target.ID, srv.URL, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkPerimeterTarget(context.Background(), target.ID, time.Now().UTC(), ""); err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("overview = %d (%s)", res.StatusCode, payload)
	}
	var answer struct {
		Target    *perimeterTargetView `json:"target"`
		Connected bool                 `json:"connected"`
		Status    *perimeterStatus     `json:"status"`
		NeedsYou  []perimeterNeed      `json:"needsYou"`
		HasServer bool                 `json:"hasServer"`
	}
	if err := json.Unmarshal(payload, &answer); err != nil {
		t.Fatal(err)
	}
	if !answer.Connected || answer.Status == nil || answer.Status.App != "Tradequote" {
		t.Fatalf("overview = %s", payload)
	}
	if answer.Target == nil || answer.Target.AdminURL != srv.URL || !answer.Target.Connected {
		t.Fatalf("target view = %+v", answer.Target)
	}
	for _, need := range answer.NeedsYou {
		if need.Kind == "not_connected" || need.Kind == "gateway_down" {
			t.Fatalf("a connected gateway needs %+v", need)
		}
	}

	// The app list says where it is protected.
	res, payload = call(t, core, http.MethodGet, "/api/apps", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apps = %d (%s)", res.StatusCode, payload)
	}
	var apps []appWithPerimeter
	if err := json.Unmarshal(payload, &apps); err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 || apps[0].ProtectedURL != srv.URL || apps[0].Perimeter != "connected" {
		t.Fatalf("apps = %+v", apps)
	}

	// Relay routes pass the gateway's answer through.
	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/clients?app=%d&window=1h&all=1", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("clients = %d (%s)", res.StatusCode, payload)
	}
	var clients perimeterClients
	if err := json.Unmarshal(payload, &clients); err != nil || len(clients.Clients) != 1 || clients.Clients[0].ID != "d9cf000000000001" {
		t.Fatalf("clients = %s", payload)
	}
	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/clients/d9cf000000000001?app=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(payload), "/api/materials") {
		t.Fatalf("client detail = %d (%s)", res.StatusCode, payload)
	}
	res, payload = call(t, core, http.MethodPost, "/api/perimeter/allow", map[string]any{
		"app": app.ID, "clientId": "d9cf000000000001", "hours": 24,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("allow = %d (%s)", res.StatusCode, payload)
	}
	gw.mu.Lock()
	allowed := append([]map[string]any{}, gw.allow...)
	gw.mu.Unlock()
	if len(allowed) != 1 || allowed[0]["clientId"] != "d9cf000000000001" {
		t.Fatalf("relayed allow = %+v", allowed)
	}
	res, payload = call(t, core, http.MethodPost, "/api/perimeter/forget", map[string]any{"app": app.ID, "clientId": "d9cf000000000001"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("forget = %d (%s)", res.StatusCode, payload)
	}
}

// TestPerimeterSelftestPassesWhenTheLadderStopsThePager: the scripted client sees
// the marker on every gateway answer, pages until a 429, and the gateway names
// its action.
func TestPerimeterSelftestPassesWhenTheLadderStopsThePager(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	gw, srv := newFakeGateway(t, "")
	app := createPerimeterApp(t, st, "Tradequote", srv.URL) // same origin as the gateway: no bypass step
	gw.clients = []perimeterClientInfo{{
		ID: "selftest00000001", UA: selftestUA, UALabel: "Chrome 131", State: "stopped",
		Records: 48, Budget: 300, MarksServed: 2, Why: []string{"records budget"},
	}}
	target := remoteTarget(t, st, app.ID, srv.URL, "", "")
	_ = target

	res, payload := call(t, core, http.MethodPost, "/api/perimeter/selftest", map[string]any{"app": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("selftest = %d (%s)", res.StatusCode, payload)
	}
	var result selftestResult
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Pass || !result.ThroughGateway || result.Bypass {
		t.Fatalf("result = %+v", result)
	}
	if result.RecordsAtStop != 48 || result.MarksServed != 2 || result.FirstAction != "records budget" {
		t.Fatalf("numbers = %+v", result)
	}
	if len(result.Steps) < 2 {
		t.Fatalf("steps = %+v", result.Steps)
	}

	// The answer is kept for overview, and no need names a pass.
	_, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil)
	if !strings.Contains(string(payload), `"lastSelftest"`) {
		t.Fatalf("overview lost the self-test: %s", payload)
	}
}

// TestPerimeterSelftestDetectsBypass: the app answers directly without the
// gateway's marker, so the test says traffic is not going through Perimeter.
func TestPerimeterSelftestDetectsBypass(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	gw, srv := newFakeGateway(t, "")
	bypass := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "<html>the app itself</html>")
	}))
	t.Cleanup(bypass.Close)
	app := createPerimeterApp(t, st, "Tradequote", bypass.URL)
	gw.clients = []perimeterClientInfo{{
		ID: "selftest00000001", UA: selftestUA, State: "stopped", Records: 48, Why: []string{"records budget"},
	}}
	remoteTarget(t, st, app.ID, srv.URL, "", "")

	res, payload := call(t, core, http.MethodPost, "/api/perimeter/selftest", map[string]any{"app": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("selftest = %d (%s)", res.StatusCode, payload)
	}
	var result selftestResult
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Bypass || !result.ThroughGateway {
		t.Fatalf("result = %+v", result)
	}

	_, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil)
	if !strings.Contains(string(payload), `"bypass"`) {
		t.Fatalf("overview does not name the bypass: %s", payload)
	}
}

// TestPerimeterLedgerSyncAppendsAndAdvances: the desktop keeps a copy of a
// remote gateway's ledger, starting where the last sync stopped.
func TestPerimeterLedgerSyncAppendsAndAdvances(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("SENTINEL_DATA_DIR", dataDir)
	_, st, bridge := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	gw, srv := newFakeGateway(t, "")
	gw.ledger = []string{`{"ts":"2026-12-09T10:00:00Z","session":"s1","type":"mark","mark":"AAAA2AAA"}`, `{"ts":"2026-12-09T10:01:00Z","session":"s2","type":"mark","mark":"BBBB2BBB"}`}
	target := remoteTarget(t, st, app.ID, srv.URL, "", "")

	if err := bridge.syncLedger(context.Background(), target); err != nil {
		t.Fatalf("syncLedger: %v", err)
	}
	file := filepath.Join(dataDir, "perimeter", strconv.FormatInt(target.ID, 10), "ledger.jsonl")
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("synced ledger: %v", err)
	}
	if lines := strings.Count(string(body), "\n"); lines != 2 {
		t.Fatalf("synced %d lines: %s", lines, body)
	}
	target, _, _ = st.PerimeterTargetByID(context.Background(), target.ID)
	if target.LedgerOffset != 2 {
		t.Fatalf("offset = %d", target.LedgerOffset)
	}

	// A new line is appended, not a copy of the old ones.
	gw.mu.Lock()
	gw.ledger = append(gw.ledger, `{"ts":"2026-12-09T10:02:00Z","session":"s3","type":"mark","mark":"CCCC2CCC"}`)
	gw.mu.Unlock()
	if err := bridge.syncLedger(context.Background(), target); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	body, _ = os.ReadFile(file)
	if lines := strings.Count(string(body), "\n"); lines != 3 {
		t.Fatalf("after a second sync: %d lines: %s", lines, body)
	}
	target, _, _ = st.PerimeterTargetByID(context.Background(), target.ID)
	if target.LedgerOffset != 3 {
		t.Fatalf("offset after second sync = %d", target.LedgerOffset)
	}
}

// TestPerimeterMarksReadsTheLedger: marks come from the ledger the gateway wrote,
// with the client id the gateway's grouping would produce.
func TestPerimeterMarksReadsTheLedger(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	ledger := filepath.Join(t.TempDir(), "tripwire-ledger.jsonl")
	lines := `{"ts":"2026-12-09T10:00:00Z","session":"s1","type":"mark","mark":"AAAA2AAA","canary":"BM-7741-Q","served":"BM-1","path":"/api/materials","ip_hash":"aabb","ua":"python-httpx"}` + "\n" +
		`{"ts":"2026-12-09T10:01:00Z","session":"s2","type":"order","shape":"material","order":["a","b","c","d","e","f"]}` + "\n"
	if err := os.WriteFile(ledger, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PERIMETER_TRIPWIRE_LEDGER", ledger)

	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/marks?app=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("marks = %d (%s)", res.StatusCode, payload)
	}
	var answer perimeterMarksAnswer
	if err := json.Unmarshal(payload, &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Marks) != 1 {
		t.Fatalf("marks = %+v", answer.Marks)
	}
	if answer.Marks[0].Session != "s1" || answer.Marks[0].Canary != "BM-7741-Q" || answer.Marks[0].ClientID == "" {
		t.Fatalf("mark = %+v", answer.Marks[0])
	}
}

// TestPerimeterNotificationsDedupAndGroup: one alert per client per hour, with a
// count when several clients hit the same outcome, and never for an allowed or
// self-test client.
func TestPerimeterNotificationDedupAndGroup(t *testing.T) {
	_, st, bridge := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	gw, srv := newFakeGateway(t, "")
	gw.detail["c1"] = perimeterClientInfo{ID: "c1", UALabel: "Chrome 131", State: "stopped", Records: 610, Budget: 300, LastPath: "/api/materials"}
	gw.detail["c2"] = perimeterClientInfo{ID: "c2", UALabel: "python-httpx", State: "stopped", Records: 400, Budget: 300, LastPath: "/api/items"}
	gw.detail["a1"] = perimeterClientInfo{ID: "a1", State: "allowed"}

	var sent []string
	var mu sync.Mutex
	bridge.notify = func(title, body string) error {
		mu.Lock()
		sent = append(sent, body)
		mu.Unlock()
		return nil
	}
	ep := store.PerimeterTarget{ID: 1, AppID: app.ID, Kind: "remote", AdminURL: srv.URL}
	client, err := newPerimeterClient(ep)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SavePerimeterAlertSettings(context.Background(), store.PerimeterAlertSettings{
		Desktop: true, Types: store.DefaultPerimeterAlertTypes(),
	}); err != nil {
		t.Fatal(err)
	}
	stopped := func(id string) events.Event {
		return events.Event{Kind: events.KindStopped, Client: id, TS: time.Now()}
	}
	bridge.onEvent(ep, client, perimeterStatus{}, stopped("c1"))
	bridge.onEvent(ep, client, perimeterStatus{}, stopped("c1")) // same hour: one
	bridge.onEvent(ep, client, perimeterStatus{}, stopped("c2")) // grouped
	bridge.onEvent(ep, client, perimeterStatus{}, stopped("a1")) // allowed: never

	// Notifications run in the bounded worker now, so the test waits for the
	// two that should arrive rather than assuming they landed synchronously.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(sent)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 {
		t.Fatalf("notifications = %v", sent)
	}
	if !strings.Contains(sent[0], "610 of 300 records") || !strings.Contains(sent[0], "Open Sentinel → Live → Perimeter") {
		t.Fatalf("first body = %q", sent[0])
	}
	if !strings.Contains(sent[1], "(2 this hour)") {
		t.Fatalf("grouped body = %q", sent[1])
	}
}

// TestPerimeterQuietHoursSineAlerts: a quiet window suppresses notifications.
func TestPerimeterQuietHoursSineAlerts(t *testing.T) {
	_, st, bridge := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	if err := st.SavePerimeterAlertSettings(context.Background(), store.PerimeterAlertSettings{
		Desktop: true, Types: store.DefaultPerimeterAlertTypes(), QuietStart: "00:00", QuietEnd: "23:59",
	}); err != nil {
		t.Fatal(err)
	}
	called := false
	bridge.notify = func(string, string) error { called = true; return nil }
	if bridge.sendAlert(app.ID, "stopped", "c1", "Sentinel · Perimeter", "body") {
		t.Fatal("a quiet window still alerted")
	}
	if called {
		t.Fatal("the notifier ran during quiet hours")
	}
}

func TestPerimeterStreamFansOutWithAppID(t *testing.T) {
	_, st, bridge := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	ch, unsubscribe := bridge.subscribe(app.ID)
	defer unsubscribe()

	bridge.fanout(app.ID, events.Event{Kind: events.KindStopped, Client: "c1"})
	select {
	case got := <-ch:
		if got.AppID != app.ID || got.Kind != events.KindStopped {
			t.Fatalf("streamed = %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("no event reached the stream")
	}

	// Request events never reach the screen.
	bridge.onEvent(store.PerimeterTarget{AppID: app.ID}, nil, perimeterStatus{}, events.Event{Kind: events.KindRequest})
	select {
	case got := <-ch:
		t.Fatalf("a request event reached the stream: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
}

// newFakeTLSGateway is the packaged deployment: pinned TLS with a self-signed
// certificate.
func newFakeTLSGateway(t *testing.T) (*fakeGateway, *httptest.Server) {
	t.Helper()
	g := &fakeGateway{
		t: t, app: "Tradequote", upstream: "http://127.0.0.1:8080", upstreamUp: true,
		bundle: perimeterBundleStatus{App: "Tradequote", Source: "configured", Verified: true},
		budget: perimeterBudget{RecordsPerSession: 300, RecordsPerIPDay: 800},
		routes: []perimeterRouteStatus{{Prefix: "/api/items/", Mode: "api"}},
		detail: map[string]perimeterClientInfo{},
	}
	srv := httptest.NewTLSServer(g)
	t.Cleanup(srv.Close)
	g.publicURL = srv.URL
	return g, srv
}

// leafSHA256 is the fingerprint a package would carry.
func leafSHA256(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// TestPerimeterLedgerSyncResetsWhenTheGatewayLedgerIsReplaced: a gateway that
// rotated its ledger says "reset", and the desktop starts its copy over instead
// of keeping an offset that names a line nobody has.
func TestPerimeterLedgerSyncResetsWhenTheGatewayLedgerIsReplaced(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("SENTINEL_DATA_DIR", dataDir)
	_, st, bridge := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	gw, srv := newFakeGateway(t, "")
	gw.ledger = []string{
		`{"ts":"2026-12-09T10:00:00Z","session":"s1","type":"mark","mark":"AAAA2AAA"}`,
		`{"ts":"2026-12-09T10:01:00Z","session":"s2","type":"mark","mark":"BBBB2BBB"}`,
		`{"ts":"2026-12-09T10:02:00Z","session":"s3","type":"mark","mark":"CCCC2CCC"}`,
	}
	target := remoteTarget(t, st, app.ID, srv.URL, "", "")
	if err := bridge.syncLedger(context.Background(), target); err != nil {
		t.Fatalf("syncLedger: %v", err)
	}
	file := filepath.Join(dataDir, "perimeter", strconv.FormatInt(target.ID, 10), "ledger.jsonl")

	// The gateway's file is replaced with a shorter one: from=3 names no line.
	gw.mu.Lock()
	gw.ledger = []string{`{"ts":"2026-12-09T11:00:00Z","session":"n1","type":"mark","mark":"DDDD2DDD"}`}
	gw.mu.Unlock()
	fresh, _, _ := st.PerimeterTargetByID(context.Background(), target.ID)
	if err := bridge.syncLedger(context.Background(), fresh); err != nil {
		t.Fatalf("reset sync: %v", err)
	}

	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("synced ledger: %v", err)
	}
	if lines := strings.Count(string(body), "\n"); lines != 1 {
		t.Fatalf("after a reset the copy has %d lines: %s", lines, body)
	}
	if !strings.Contains(string(body), "DDDD2DDD") {
		t.Fatalf("after a reset the copy is stale: %s", body)
	}
	fresh, _, _ = st.PerimeterTargetByID(context.Background(), target.ID)
	if fresh.LedgerOffset != 1 {
		t.Fatalf("offset after reset = %d, want 1", fresh.LedgerOffset)
	}
}

// TestPerimeterToolingNeedNamesOneClient: the Allow action may only allow the
// client the need names, so the need carries its id and readable label.
func TestPerimeterToolingNeedNamesOneClient(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	gw, srv := newFakeGateway(t, "")
	gw.clients = []perimeterClientInfo{{
		ID: "tool000000000001", UA: "curl/8.7.1", UALabel: "curl", State: "stopped",
		Records: 320, Budget: 300, LastPath: "/api/items", Why: []string{"records budget"},
	}}
	remoteTarget(t, st, app.ID, srv.URL, "", "")

	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("overview = %d (%s)", res.StatusCode, payload)
	}
	var answer struct {
		NeedsYou []perimeterNeed `json:"needsYou"`
	}
	if err := json.Unmarshal(payload, &answer); err != nil {
		t.Fatal(err)
	}
	var tooling *perimeterNeed
	for i := range answer.NeedsYou {
		if answer.NeedsYou[i].Kind == "tooling" {
			tooling = &answer.NeedsYou[i]
		}
	}
	if tooling == nil {
		t.Fatalf("needsYou = %+v", answer.NeedsYou)
	}
	if tooling.ClientID != "tool000000000001" || tooling.Label != "curl" {
		t.Fatalf("tooling need = %+v", *tooling)
	}
	if !strings.Contains(tooling.Text, "320 of 300 records") {
		t.Fatalf("tooling text = %q", tooling.Text)
	}
}

// TestPerimeterPatchRejectsUnsafeAddressesBeforeSaving: a token never travels in
// clear text and a bad address never wipes the saved one.
func TestPerimeterPatchRejectsUnsafeAddressesBeforeSaving(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	target := remoteTarget(t, st, app.ID, "", "tok"+"en", "")

	res, payload := call(t, core, http.MethodPatch, fmt.Sprintf("/api/perimeter/targets/%d", target.ID), map[string]any{
		"adminUrl": "http://203.0.113.9:7701", "publicUrl": "",
	})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(strings.ToLower(string(payload)), "plain http") {
		t.Fatalf("plain-http token = %d (%s)", res.StatusCode, payload)
	}

	res, payload = call(t, core, http.MethodPatch, fmt.Sprintf("/api/perimeter/targets/%d", target.ID), map[string]any{
		"adminUrl": "http://127.0.0.1:9", "publicUrl": "ftp://quotes.example.com",
	})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(payload), "publicUrl") {
		t.Fatalf("bad public url = %d (%s)", res.StatusCode, payload)
	}

	saved, ok, err := st.PerimeterTargetByID(context.Background(), target.ID)
	if err != nil || !ok {
		t.Fatalf("target: ok=%v err=%v", ok, err)
	}
	if saved.AdminURL != "" || saved.PublicURL != "" {
		t.Fatalf("a refused patch was saved: %+v", saved)
	}
}

// TestPerimeterSelftestRefusesWithoutAPublicURL: a gateway that cannot say how
// visitors reach it is not tested against the desktop's own machine.
func TestPerimeterSelftestRefusesWithoutAPublicURL(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	gw, srv := newFakeGateway(t, "")
	gw.publicURL = ""
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	remoteTarget(t, st, app.ID, srv.URL, "", "")

	res, payload := call(t, core, http.MethodPost, "/api/perimeter/selftest", map[string]any{"app": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("selftest = %d (%s)", res.StatusCode, payload)
	}
	var result selftestResult
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	if result.Pass || result.ThroughGateway {
		t.Fatalf("result = %+v", result)
	}
	if len(result.Steps) == 0 || !strings.Contains(result.Steps[0].Result, "no public URL") {
		t.Fatalf("steps = %+v", result.Steps)
	}
}

// TestPerimeterOverviewNeverSavesAStatusPublicURL: a gateway reports where it
// thinks it is reached, but a remote target's address is the operator's. A
// loopback value must never become the app's "Open via Perimeter" link.
func TestPerimeterOverviewNeverSavesAStatusPublicURL(t *testing.T) {
	core, st, _ := newPerimeterTestCore(t)
	gw, srv := newFakeGateway(t, "") // it reports its own loopback httptest address
	_ = gw
	app := createPerimeterApp(t, st, "Tradequote", "http://127.0.0.1:8080")
	target := remoteTarget(t, st, app.ID, srv.URL, "", "")

	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("overview = %d (%s)", res.StatusCode, payload)
	}
	var answer struct {
		Target *perimeterTargetView `json:"target"`
	}
	if err := json.Unmarshal(payload, &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Target == nil || answer.Target.PublicURL != "" {
		t.Fatalf("target view = %+v", answer.Target)
	}
	saved, _, _ := st.PerimeterTargetByID(context.Background(), target.ID)
	if saved.PublicURL != "" {
		t.Fatalf("status public URL was saved into the target: %+v", saved)
	}
}
