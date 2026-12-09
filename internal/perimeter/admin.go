package perimeter

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"gopkg.in/yaml.v3"
)

// Version is what /status reports as the gateway's version.
const Version = "2"

// Admin returns the admin API handler. With an admin_token configured every
// route but /healthz needs "Authorization: Bearer <token>" and any host is
// accepted; without one the API is loopback-only and unauthenticated, as it has
// always been.
func (g *Gateway) Admin() http.Handler {
	g.startBackground()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		if g.bus == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no event bus"})
			return
		}
		events.ServeSSE(w, r, g.bus)
	})
	mux.HandleFunc("GET /status", g.serveStatus)
	mux.HandleFunc("GET /clients", g.serveClients)
	mux.HandleFunc("GET /clients/{id}", g.serveClient)
	mux.HandleFunc("POST /allow", g.serveAllow)
	mux.HandleFunc("POST /forget", g.serveForget)
	mux.HandleFunc("GET /activity", g.serveActivity)
	mux.HandleFunc("GET /ledger", g.serveLedger)
	mux.HandleFunc("POST /selftest/nonce", g.serveSelftestNonce)
	mux.HandleFunc("GET /sessions", g.serveSessions)
	mux.HandleFunc("POST /sessions/{id}/reset", g.resetSession)
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, configView(g.config()))
	})
	mux.HandleFunc("PUT /config", g.updateConfig)
	mux.HandleFunc("GET /reputation", g.serveReputation)

	if token := g.config().AdminToken; token != "" {
		return bearerAuth(token, mux)
	}
	return hostGuard(mux)
}

// configView is the config as the admin API shows it: the webhook URL can carry
// a token, so the answer reports only whether one is configured.
func configView(cfg Config) Config {
	cfg.Alerts.WebhookSet = cfg.Alerts.WebhookURL != ""
	return cfg
}

// bearerAuth requires "Authorization: Bearer <token>" on every route but the
// health check. The comparison is constant time so a wrong token leaks nothing
// about how much of it was right.
func bearerAuth(token string, next http.Handler) http.Handler {
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		got := []byte(strings.TrimSpace(r.Header.Get("Authorization")))
		if len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="sentinel-perimeter"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostGuard rejects requests whose Host is not localhost or a loopback IP, and
// requests that did not arrive over the loopback interface. The host header is
// client-supplied, so the peer address is what actually keeps the unauthenticated
// API off the network when the listener is bound broadly or sits behind a proxy.
func hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if !strings.EqualFold(host, "localhost") {
			if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden host"})
				return
			}
		}
		if !loopbackPeer(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden address"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loopbackPeer reports whether addr is a connection from this machine.
func loopbackPeer(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// statusBundle is the bundle block of /status: what is actually being served.
type statusBundle struct {
	App       string `json:"app"`
	Source    string `json:"source"` // configured | discovered | honest-only
	Rotation  string `json:"rotation"`
	SignedAt  string `json:"signedAt,omitempty"`
	Signature string `json:"signature"` // the loaded bundle's signature; "" = none
	Decoys    int    `json:"decoys"`
	Verified  bool   `json:"verified"`
}

// statusModel is the model block of /status: its provenance, not a mystery score.
type statusModel struct {
	N      int     `json:"n"`
	AUC    float64 `json:"auc"`
	Source string  `json:"source"`
}

// statusBudget is the two record budgets the screen shows.
type statusBudget struct {
	RecordsPerSession int `json:"recordsPerSession"`
	RecordsPerIPDay   int `json:"recordsPerIpDay"`
}

// statusLast15 is what happened in the last fifteen minutes.
type statusLast15 struct {
	Clients  int `json:"clients"`
	Requests int `json:"requests"`
	Records  int `json:"records"`
	Stopped  int `json:"stopped"`
	Marks    int `json:"marks"`
	Attacks  int `json:"attacks"`
}

// statusBody is GET /status.
type statusBody struct {
	App           string       `json:"app"`
	Listen        string       `json:"listen"`
	Upstream      string       `json:"upstream"`
	PublicURL     string       `json:"publicUrl"`
	StartedAt     time.Time    `json:"startedAt"`
	Version       string       `json:"version"`
	UpstreamUp    bool         `json:"upstreamUp"`
	LastRequestAt *time.Time   `json:"lastRequestAt"`
	Bundle        statusBundle `json:"bundle"`
	Model         statusModel  `json:"model"`
	Routes        []Route      `json:"routes"`
	Budget        statusBudget `json:"budget"`
	Last15m       statusLast15 `json:"last15m"`
}

// serveStatus reports the gateway's identity, its upstream health, the bundle
// it is really serving, the model's provenance and the last fifteen minutes.
func (g *Gateway) serveStatus(w http.ResponseWriter, r *http.Request) {
	cfg := g.config()
	now := time.Now()
	up, _ := g.upstreamStatus()

	requests, records, stopped, marks, attacks := g.activity.counts(now, 15*time.Minute)
	g.mu.Lock()
	clients := 0
	for _, c := range g.clients {
		if c.SelfTests > 0 && c.SelfTests == c.Sessions {
			continue
		}
		if now.Sub(c.LastSeen) <= 15*time.Minute {
			clients++
		}
	}
	g.mu.Unlock()
	last := g.activity.lastRequestAt()

	routes := cfg.Routes
	if routes == nil {
		routes = []Route{}
	}
	// No invented localhost: a remote gateway's visitors do not reach it there,
	// and the desktop opens whatever /status names.
	public := strings.TrimSpace(cfg.PublicURL)
	var lastPtr *time.Time
	if !last.IsZero() {
		when := last
		lastPtr = &when
	}
	bundle := g.servedBundle()
	writeJSON(w, http.StatusOK, statusBody{
		App:           statusApp(cfg, bundle),
		Listen:        cfg.Listen,
		Upstream:      cfg.Upstream,
		PublicURL:     public,
		StartedAt:     g.started,
		Version:       Version,
		UpstreamUp:    up,
		LastRequestAt: lastPtr,
		Bundle:        bundleStatus(cfg, bundle),
		Model: statusModel{
			N:      g.model.N,
			AUC:    g.model.AUC,
			Source: modelSource(g.model),
		},
		Routes:  routes,
		Budget:  statusBudget{cfg.Budget.RecordsPerSession, cfg.Budget.RecordsPerIPDay},
		Last15m: statusLast15{clients, requests, records, stopped, marks, attacks},
	})
}

// statusApp is the app's display name: the configured one, else the bundle's,
// so a gateway started with only PERIMETER_APP and a bundle still names itself.
func statusApp(cfg Config, b Bundle) string {
	if app := strings.TrimSpace(cfg.App); app != "" {
		return app
	}
	if app := strings.TrimSpace(b.App); app != "" {
		return app
	}
	return "perimeter"
}

// bundleStatus describes the bundle this process loaded.
func bundleStatus(cfg Config, b Bundle) statusBundle {
	source := "discovered"
	switch {
	case strings.TrimSpace(cfg.MazeBundle) != "":
		source = "configured"
	case b.Signature == "":
		source = "honest-only"
	}
	signed := ""
	if at, err := time.Parse(time.RFC3339, strings.TrimSpace(b.SignedAt)); err == nil {
		signed = at.UTC().Format(time.RFC3339)
	} else if day, err := time.Parse("2006-01-02", strings.TrimSpace(b.Rotation)); err == nil {
		// Older bundles carry only the day they belong to. A screen still gets
		// a date; new bundles carry the exact signing moment.
		signed = day.UTC().Format(time.RFC3339)
	}
	return statusBundle{
		App:       b.App,
		Source:    source,
		Rotation:  b.Rotation,
		SignedAt:  signed,
		Signature: b.Signature,
		Decoys:    len(b.Decoys),
		Verified:  b.Signature != "",
	}
}

// modelSource names the model's provenance: the hand-set prior is trained on a
// simulated corpus, a weights file carries its own sample count.
func modelSource(m *Model) string {
	if m == nil || m.N == 0 {
		return "simulated corpus"
	}
	return "weights file"
}

// serveActivity answers the /activity buckets for the requested window.
func (g *Gateway) serveActivity(w http.ResponseWriter, r *http.Request) {
	win := activityWindowFor(r.URL.Query().Get("window"))
	buckets := g.activity.buckets(time.Now(), win)
	writeJSON(w, http.StatusOK, map[string]any{
		"window":        win.label,
		"bucketSeconds": int(win.bucket / time.Second),
		"buckets":       buckets,
	})
}

// serveLedger returns raw watermark ledger lines from line index N, for the
// desktop to sync. The lines are returned verbatim: the desktop decodes them
// with the same decoder the CLI uses, so re-encoding here would only hide a
// field this build does not know.
func (g *Gateway) serveLedger(w http.ResponseWriter, r *http.Request) {
	from := queryInt(r, "from", 0)
	limit := queryInt(r, "limit", 500)
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	if from < 0 {
		from = 0
	}
	lines, next, total, reset, err := g.ledger.tail(from, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "next": next, "total": total, "reset": reset})
}

// queryInt reads one integer query parameter, falling back on anything unparsable.
func queryInt(r *http.Request, name string, fallback int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return fallback
	}
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil {
		return fallback
	}
	return n
}

// serveSessions reports the absorbed, blocked and tarpit-seconds counts and up to 100
// sessions, newest first. tarpit_seconds is the time scrapers were actually held in the tarpit.
func (g *Gateway) serveSessions(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	sessions := make([]session, 0, len(g.sessions))
	for _, s := range g.sessions {
		c := *s
		c.Records = s.recordCount() // always the live count, even before the next score
		sessions = append(sessions, c)
	}
	absorbed, blocked := g.absorbed, g.blocked
	tarpitSeconds := math.Round(g.tarpitHeld.Seconds()*10) / 10
	g.mu.Unlock()

	sortSessionsNewest(sessions)
	if len(sessions) > maxSessions {
		sessions = sessions[:maxSessions]
	}
	writeJSON(w, http.StatusOK, struct {
		Absorbed      int       `json:"absorbed"`
		Blocked       int       `json:"blocked"`
		TarpitSeconds float64   `json:"tarpit_seconds"`
		Sessions      []session `json:"sessions"`
	}{absorbed, blocked, tarpitSeconds, sessions})
}

// sortSessionsNewest sorts sessions by last seen, newest first.
func sortSessionsNewest(sessions []session) {
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].LastSeen.After(sessions[j].LastSeen) })
}

// resetSession drops a session back to level 0 with its signals, window and counters
// cleared. scope=ip also clears the session's address state — its record set, cookie-less
// counters and record pin — so a reset can release an address-wide refusal. Without it the
// session alone is cleared; when the address is still pinned the response says so with
// {"ipPinned":true} and a 200, and stays a bare 204 when nothing remains.
func (g *Gateway) resetSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	scope := r.URL.Query().Get("scope")
	switch scope {
	case "", "session", "ip":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scope must be ip"})
		return
	}

	g.mu.Lock()
	s := g.sessions[id]
	if s == nil {
		g.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown session"})
		return
	}
	ip := s.ip
	s.Level = 0
	s.Risk = 0
	s.Reason = ""
	s.LatencyMS = nil
	s.History = []float64{} // the sparkline restarts
	s.Signals = []string{}
	s.Features = featureMap(Features{})
	s.win = Window{}
	s.records = make(map[uint64]struct{})
	s.recordsBase = 0
	s.pages = 0
	s.html = false
	s.beacon = false
	s.webdriver = false
	s.automation = false
	s.robots = false
	s.riskRun = 0
	s.lowSince = time.Time{}
	s.hard = false
	s.stopTold = false
	s.detected = false

	ipPinned := false
	if ip != "" {
		if scope == "ip" {
			delete(g.ipWindows, ip)
		} else if w := g.ipWindows[ip]; w != nil {
			now := time.Now()
			if w.lastPrune.IsZero() || now.Sub(w.lastPrune) >= time.Minute {
				g.pruneIPRecordsLocked(w, now)
			}
			ipPinned = now.Before(w.pinUntil) || w.recordCount() > g.config().Budget.RecordsPerIPDay
		}
	}
	g.mu.Unlock()

	if ipPinned {
		writeJSON(w, http.StatusOK, struct {
			IPPinned bool `json:"ipPinned"`
		}{true})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// updateConfig applies thresholds, ladder, budget and route changes live, and
// saves them to the config file when the gateway was started with one. The
// answer is the effective config plus whether it reached the file; the admin
// token is never written to the response (its JSON tag hides it) and is never
// cleared by a body that does not name it (it cannot).
func (g *Gateway) updateConfig(w http.ResponseWriter, r *http.Request) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "content-type must be application/json"})
		return
	}
	var body struct {
		Thresholds *Thresholds `json:"thresholds"`
		Ladder     *struct {
			DecoyLinks *bool `json:"decoy_links"`
			Maze       *bool `json:"maze"`
			Tarpit     *bool `json:"tarpit"`
		} `json:"ladder"`
		Budget *struct {
			RecordsPerSession *int `json:"records_per_session"`
			RecordsPerIPDay   *int `json:"records_per_ip_day"`
		} `json:"budget"`
		Routes *[]Route `json:"routes"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Thresholds != nil {
		t := *body.Thresholds
		if !(t[0] > 0 && t[0] < t[1] && t[1] < t[2] && t[2] <= 1) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "thresholds must be strictly increasing in (0,1]"})
			return
		}
	}
	if body.Routes != nil {
		for _, route := range *body.Routes {
			if strings.TrimSpace(route.Prefix) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "every route needs a prefix"})
				return
			}
			if route.Mode != RouteBrowser && route.Mode != RouteAPI {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "route mode must be browser or api"})
				return
			}
		}
	}

	g.cfgMu.Lock()
	if body.Thresholds != nil {
		g.cfg.Thresholds = *body.Thresholds
	}
	if body.Ladder != nil {
		// Partial bodies merge: a PUT naming only one step leaves the others as they were.
		if body.Ladder.DecoyLinks != nil {
			g.cfg.Ladder.DecoyLinks = *body.Ladder.DecoyLinks
		}
		if body.Ladder.Maze != nil {
			g.cfg.Ladder.Maze = *body.Ladder.Maze
		}
		if body.Ladder.Tarpit != nil {
			g.cfg.Ladder.Tarpit = *body.Ladder.Tarpit
		}
	}
	if body.Budget != nil {
		if body.Budget.RecordsPerSession != nil {
			g.cfg.Budget.RecordsPerSession = *body.Budget.RecordsPerSession
		}
		if body.Budget.RecordsPerIPDay != nil {
			g.cfg.Budget.RecordsPerIPDay = *body.Budget.RecordsPerIPDay
		}
	}
	if body.Routes != nil {
		g.cfg.Routes = append([]Route(nil), (*body.Routes)...)
	}
	cfg := g.cfg
	g.cfgMu.Unlock()

	saved := g.saveConfig(cfg)
	writeJSON(w, http.StatusOK, struct {
		Config
		Saved bool `json:"saved"`
	}{configView(cfg), saved})
}

// SetConfigPath tells the gateway which file PUT /config saves to. An empty
// path keeps the change in memory only, and the answer says so.
func (g *Gateway) SetConfigPath(path string) {
	g.cfgMu.Lock()
	g.cfgPath = path
	g.cfgMu.Unlock()
}

// configOverrides is the mutable half PUT /config changes: the part a packaged
// gateway can save, since its main config file is a read-only mount. The rest
// comes from that file and the environment on every start.
type configOverrides struct {
	Thresholds Thresholds `yaml:"thresholds"`
	Ladder     Ladder     `yaml:"ladder"`
	Budget     Budget     `yaml:"budget"`
	Routes     []Route    `yaml:"routes"`
}

// savedConfig drops secrets that came from the environment: writing them into a
// saved file would persist a credential the operator deliberately kept out of it.
func savedConfig(cfg Config) Config {
	if v := os.Getenv("PERIMETER_ADMIN_TOKEN"); v != "" && cfg.AdminToken == v {
		cfg.AdminToken = ""
	}
	if v := os.Getenv("PERIMETER_WEBHOOK_URL"); v != "" && cfg.Alerts.WebhookURL == v {
		cfg.Alerts.WebhookURL = ""
	}
	return cfg
}

// saveConfig writes cfg where the next start will read it, and reports whether
// it got there: with a data_dir, the mutable half goes to
// <data_dir>/perimeter.overrides.yaml (replayed over the read-only main config);
// otherwise the whole config goes to the -config file. Failure is logged, not
// fatal: the running gateway keeps enforcing the values it holds.
func (g *Gateway) saveConfig(cfg Config) bool {
	g.cfgMu.RLock()
	path := g.cfgPath
	g.cfgMu.RUnlock()

	var body []byte
	var err error
	if strings.TrimSpace(cfg.DataDir) != "" {
		path = filepath.Join(cfg.DataDir, "perimeter.overrides.yaml")
		body, err = yaml.Marshal(configOverrides{cfg.Thresholds, cfg.Ladder, cfg.Budget, cfg.Routes})
	} else {
		if strings.TrimSpace(path) == "" {
			return false
		}
		body, err = yaml.Marshal(savedConfig(cfg))
	}
	if err != nil {
		log.Printf("perimeter: save config: %v", err)
		return false
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		sinkErrors.note("save config", err)
		return false
	}
	tmp, err := os.CreateTemp(dir, ".perimeter-*.yaml")
	if err != nil {
		log.Printf("perimeter: save config: %v", err)
		return false
	}
	name := tmp.Name()
	defer os.Remove(name)
	fail := func(err error) bool {
		tmp.Close()
		log.Printf("perimeter: save config: %v", err)
		return false
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(body); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	if err := os.Rename(name, path); err != nil {
		return fail(err)
	}
	return true
}

// writeJSON writes v as a JSON response.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// serveReputation reports the clients this gateway remembers, decayed and
// unexpired. It is what the screen shows and what an operator reviews before
// clearing an address.
func (g *Gateway) serveReputation(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	entries := []ReputationEntry{}
	remembered := 0
	if g.rep != nil {
		entries = g.rep.Entries(now)
		remembered = g.rep.Len()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"remembered": remembered,
		"entries":    entries,
	})
}
