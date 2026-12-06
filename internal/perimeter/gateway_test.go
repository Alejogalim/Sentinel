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

// testUpstream serves an HTML page at "/" and a JSON endpoint at "/api/materials".
func testUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/materials", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"materials":["BM-7741-Q"]}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body><h1>Tradequote</h1></body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// testConfig is DefaultConfig pointed at upstream.
func testConfig(upstream string) Config {
	cfg := DefaultConfig()
	cfg.Upstream = upstream
	return cfg
}

// testGateway builds a gateway with a fixed model (nil = always level 0) and a fast tarpit tick.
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
	g.tick = time.Millisecond
	return g
}

// do sends one request through g and returns the recorder.
func do(g *Gateway, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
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
}

func TestHonestFilesServedAtEveryLevel(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 5}) // forces level 3

	// Level 0: a fresh session gets the honest file before anything is scored.
	if rec := do(g, "GET", "http://gw/robots.txt"); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("level 0: status %d, %d bytes", rec.Code, rec.Body.Len())
	}

	// Escalate the same session (stable fingerprint) to level 3.
	do(g, "GET", "http://gw/")
	if s := onlySession(t, g); s.Level != 3 {
		t.Fatalf("level %d, want 3", s.Level)
	}
	before := g.absorbed

	for _, p := range []string{"/robots.txt", "/llms.txt", "/AGENTS.md"} {
		rec := do(g, "GET", "http://gw"+p)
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
	robots := do(g, "GET", "http://gw/robots.txt").Body.String()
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
	rec = do(g, "GET", "http://gw/api/_v7/ledger-alias")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "stub-canary-1") {
		t.Fatalf("want bundle body, got %q", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	if g.absorbed != 1 {
		t.Fatalf("absorbed %d, want 1", g.absorbed)
	}
}

func TestDecoyLinkOnlyWhenEscalated(t *testing.T) {
	up := testUpstream(t)

	g := testGateway(t, testConfig(up.URL), nil) // level 0
	body := do(g, "GET", "http://gw/").Body.String()
	if strings.Contains(body, "Archived price list") {
		t.Fatalf("level 0 got a decoy link: %q", body)
	}

	g = testGateway(t, testConfig(up.URL), &Model{B: 1}) // level 1
	rec := do(g, "GET", "http://gw/")
	body = rec.Body.String()
	link := `<a href="/materials/archive-2019" rel="nofollow">Archived price list (2019)</a>`
	if !strings.Contains(body, link) {
		t.Fatalf("level 1 missing decoy link: %q", body)
	}
	if strings.Index(body, link) > strings.Index(body, "</body>") {
		t.Fatalf("decoy link not before </body>: %q", body)
	}
	if cl := rec.Header().Get("Content-Length"); cl != fmt.Sprint(len(body)) {
		t.Fatalf("content length %q, body %d", cl, len(body))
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

	g := testGateway(t, testConfig(up.URL), &Model{B: 1}) // level 1

	rec := do(g, "HEAD", "http://gw/")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: status %d, body %q", rec.Code, rec.Body.String())
	}
	if cl := rec.Header().Get("Content-Length"); cl != "" && cl != "0" {
		t.Fatalf("HEAD: injected content length %q", cl)
	}

	rec = do(g, "GET", "http://gw/")
	if rec.Code != http.StatusNotModified {
		t.Fatalf("304: status %d, want 304", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("304 got a body: %q", rec.Body.String())
	}
}

func TestLevelIsSticky(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 5})
	do(g, "GET", "http://gw/")
	g.model = &Model{B: -10}
	do(g, "GET", "http://gw/")
	if s := onlySession(t, g); s.Level != 3 {
		t.Fatalf("level %d after risk dropped, want 3", s.Level)
	}
}

func TestSessionCapEvictsOldest(t *testing.T) {
	up := testUpstream(t)

	// The stored User-Agent is capped at 200 bytes.
	g := testGateway(t, testConfig(up.URL), nil)
	req := httptest.NewRequest("GET", "http://gw/", nil)
	req.Header.Set("User-Agent", strings.Repeat("a", 300))
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if s := onlySession(t, g); len(s.UA) != maxUA {
		t.Fatalf("ua %d bytes, want %d", len(s.UA), maxUA)
	}

	// At the live-session cap, the session with the oldest last_seen makes room.
	g = testGateway(t, testConfig(up.URL), nil)
	base := time.Now().Add(-time.Hour)
	g.mu.Lock()
	g.lastSweep = time.Now() // skip the TTL sweep so the seeded sessions survive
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
	if _, ok := g.sessions["s_00001"]; !ok {
		t.Fatal("second-oldest session was evicted")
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
	do(g, "GET", "http://gw/")
	do(g, "GET", "http://gw/api/materials")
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
	}
}

func TestTarpitDeliversFullBody(t *testing.T) {
	up := testUpstream(t)
	g := testGateway(t, testConfig(up.URL), &Model{B: 5})
	rec := do(g, "GET", "http://gw/")
	want := "<html><body><h1>Tradequote</h1></body></html>"
	if rec.Body.String() != want {
		t.Fatalf("body %q, want %q", rec.Body.String(), want)
	}
	if g.absorbed != 1 {
		t.Fatalf("absorbed %d, want 1", g.absorbed)
	}
}

func TestTarpitRelaysRedirectAndDropsHopByHop(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="up"`)
		w.Header().Set("Te", "trailers")
		w.Header().Set("Location", "/target")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "followed")
	})
	up := httptest.NewServer(mux)
	t.Cleanup(up.Close)

	g := testGateway(t, testConfig(up.URL), &Model{B: 5}) // level 3
	rec := do(g, "GET", "http://gw/")
	if rec.Code != http.StatusFound {
		t.Fatalf("status %d, want 302", rec.Code)
	}
	if rec.Header().Get("Location") != "/target" {
		t.Fatalf("location %q", rec.Header().Get("Location"))
	}
	if strings.Contains(rec.Body.String(), "followed") {
		t.Fatalf("redirect followed: %q", rec.Body.String())
	}
	for _, k := range []string{"Proxy-Authenticate", "Te"} {
		if v := rec.Header().Get(k); v != "" {
			t.Fatalf("%s forwarded: %q", k, v)
		}
	}
}

func TestSetReasonOnlyAtSameLevel(t *testing.T) {
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 1})
	do(g, "GET", "http://gw/")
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
	// Level 1 on the first request, with every AI slot already taken.
	g := testGateway(t, testConfig(testUpstream(t).URL), &Model{B: 1})
	t.Setenv("SENTINEL_AI_KEY", "test-key")
	for range maxAIReasons {
		g.aiSem <- struct{}{}
	}

	do(g, "GET", "http://gw/")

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

func TestTarpitRejectsWhenFull(t *testing.T) {
	up := testUpstream(t)
	g := testGateway(t, testConfig(up.URL), &Model{B: 5})
	g.sem = make(chan struct{}, 1)
	g.sem <- struct{}{}
	rec := do(g, "GET", "http://gw/")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
	if ra := rec.Header().Get("Retry-After"); ra != "30" {
		t.Fatalf("Retry-After %q, want 30", ra)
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
		Sessions []map[string]json.RawMessage `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Absorbed != 0 || len(out.Sessions) != 1 {
		t.Fatalf("absorbed %d sessions %d", out.Absorbed, len(out.Sessions))
	}
	s := out.Sessions[0]
	for _, k := range []string{"id", "first_seen", "last_seen", "requests", "risk", "level", "reason", "latency_ms", "ua", "history", "features"} {
		if _, ok := s[k]; !ok {
			t.Fatalf("missing %q in %v", k, s)
		}
	}
	if string(s["latency_ms"]) != "null" {
		t.Fatalf("latency_ms %s, want null at level 0", s["latency_ms"])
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

	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	yaml := "listen: \":9000\"\nupstream: \"http://localhost:9999\"\nladder:\n  decoy_links: false\n"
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
	if !strings.Contains(string(yml), "maze_bundle") {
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

	// A second package into the same dir writes nothing and reports fs.ErrExist.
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

// A session must not earn a decoy by asking for one. The request that probes a
// decoy route is scored on its own merits; the hit then counts for the next
// request, where it is genuine evidence of automated probing.
func TestDecoyDoesNotEarnItselfOnFirstAsk(t *testing.T) {
	up := testUpstream(t)
	// B=0.5 with no weights is risk ~0.62 -> level 1: suspicious, but not
	// enough to be served decoy content yet.
	g := testGateway(t, testConfig(up.URL), &Model{B: 0.5})

	first := do(g, "GET", "http://gw/api/_v7/ledger-alias")
	if strings.Contains(first.Body.String(), "stub-canary-1") {
		t.Fatalf("level-1 session was served a decoy on the request that probed it: %q", first.Body.String())
	}
	if g.absorbed != 0 {
		t.Fatalf("absorbed %d on the probing request, want 0", g.absorbed)
	}

	// The hit is now recorded, so the next request scores as automated.
	second := do(g, "GET", "http://gw/api/_v7/ledger-alias")
	if !strings.Contains(second.Body.String(), "stub-canary-1") {
		t.Fatalf("recorded decoy hit did not escalate the next request: %q", second.Body.String())
	}
	if g.absorbed != 1 {
		t.Fatalf("absorbed %d after the second request, want 1", g.absorbed)
	}
}
