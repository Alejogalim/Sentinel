package perimeter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/events"
)

const (
	// sessionTTL is how long a session survives without a request.
	sessionTTL = 10 * time.Minute
	// maxTarpits is how many tarpits may run at once.
	maxTarpits = 50
	// maxHistory is how many risk values a session keeps.
	maxHistory = 60
	// maxSessions is how many sessions the admin API reports.
	maxSessions = 100
	// maxLiveSessions is how many sessions may exist at once; the oldest is evicted first.
	maxLiveSessions = 10000
	// maxUA is how many bytes of a User-Agent a session keeps.
	maxUA = 200
	// maxAIReasons is how many AI reason calls may run at once.
	maxAIReasons = 4
)

// levelKey is the context key carrying a session's level to ModifyResponse.
type levelKey struct{}

// session is one tracked client session.
type session struct {
	ID        string             `json:"id"`
	FirstSeen time.Time          `json:"first_seen"`
	LastSeen  time.Time          `json:"last_seen"`
	Requests  int                `json:"requests"`
	Risk      float64            `json:"risk"`
	Level     int                `json:"level"`
	Reason    string             `json:"reason"`
	LatencyMS *float64           `json:"latency_ms"` // null until level ≥1
	UA        string             `json:"ua"`
	History   []float64          `json:"history"`
	Features  map[string]float64 `json:"features"`

	win      Window
	detected bool
}

// observation is one request's scored outcome.
type observation struct {
	risk      float64
	level     int
	feats     Features
	reason    string
	increased bool
	firstSeen time.Time
}

// Gateway is the Perimeter reverse proxy with agent detection and the response ladder.
type Gateway struct {
	cfgMu sync.RWMutex
	cfg   Config

	model  *Model
	keyer  *Keyer
	bus    *events.Bus
	bundle Bundle
	rec    *Recorder
	vouch  *vouchGate // nil when the verified-client tier is off

	target *url.URL
	client *http.Client
	proxy  *httputil.ReverseProxy

	mu        sync.Mutex
	sessions  map[string]*session
	absorbed  int
	lastSweep time.Time

	sem  chan struct{}
	tick time.Duration // tarpit chunk interval

	aiSem chan struct{} // caps concurrent AI reason calls
}

// NewGateway builds a gateway. rec may be nil (no recording).
func NewGateway(cfg Config, model *Model, keyer *Keyer, bus *events.Bus, bundle Bundle, rec *Recorder) (*Gateway, error) {
	target, err := url.Parse(cfg.Upstream)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("perimeter: bad upstream %q", cfg.Upstream)
	}
	if model == nil {
		model = DefaultModel()
	}
	g := &Gateway{
		cfg:      cfg,
		model:    model,
		keyer:    keyer,
		bus:      bus,
		bundle:   bundle,
		rec:      rec,
		target:   target,
		sessions: make(map[string]*session),
		sem:      make(chan struct{}, maxTarpits),
		tick:     2 * time.Second,
		aiSem:    make(chan struct{}, maxAIReasons),
	}
	if cfg.VouchPub != "" {
		g.vouch = newVouchGate(cfg.VouchPub, VouchPath)
	}
	// A tarpit relays one upstream response; a redirect is that response, never something to follow.
	g.client = &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)                    // routes to the upstream and drops the inbound Host
			pr.Out.Header.Del("Accept-Encoding") // identity encoding, so ModifyResponse can edit HTML
		},
		ModifyResponse: g.modify,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream unavailable"})
		},
	}
	return g, nil
}

// ServeHTTP proxies one request, scoring its session and applying the response ladder.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, set := g.keyer.Key(r)
	if set != nil {
		http.SetCookie(w, set)
	}

	// Vouch: one endpoint needs a verified-client token. The gate answers before
	// scoring and before the upstream, so a refused request touches neither.
	if g.vouch != nil && g.vouch.guards(r.URL.Path) && !g.vouch.allow(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": vouchDenied})
		return
	}

	// Honest files reach everyone at every level, unscored.
	if r.Method == http.MethodGet {
		if body, ok := g.bundle.Files[strings.TrimPrefix(r.URL.Path, "/")]; ok {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, body)
			return
		}
	}

	now := time.Now()
	decoy, isDecoy := g.decoy(r.URL.Path)
	cfg := g.config()
	asset := IsAsset(r)

	// Score this request WITHOUT its decoy flag: asking for a decoy is evidence
	// about the next request, not about whether this one should be served.
	// Counting it first let a level-1 session escalate itself into a decoy.
	obs := g.observe(id, Request{
		T:        now,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		Referer:  r.Header.Get("Referer") != "",
		Asset:    asset,
		Decoy:    false,
	}, HeadlessHints(r.Header), cfg.Thresholds, r.UserAgent())

	// Now record the hit, so later requests see it.
	if isDecoy {
		g.markDecoy(id)
	}

	if g.rec != nil {
		g.rec.record(id+"@"+strconv.FormatInt(obs.firstSeen.Unix(), 10), obs.feats)
	}

	g.publish(events.Event{TS: now, Session: id, Kind: events.KindRequest, Path: r.URL.Path, Risk: obs.risk, Level: obs.level})
	if obs.increased {
		g.publish(events.Event{TS: now, Session: id, Kind: events.KindLadder, Path: r.URL.Path, Risk: obs.risk, Level: obs.level, Reason: obs.reason})
		if os.Getenv("SENTINEL_AI_KEY") != "" {
			select {
			case g.aiSem <- struct{}{}:
				go func() {
					defer func() { <-g.aiSem }()
					g.aiReason(id, obs.risk, obs.level, obs.feats)
				}()
			default: // all slots busy: keep the template reason
			}
		}
	}

	// Decoy content is only ever served to a session at level ≥2, and only when the maze step is on.
	if isDecoy && obs.level >= 2 && cfg.Ladder.Maze {
		g.absorbedAdd(1)
		g.publish(events.Event{TS: now, Session: id, Kind: events.KindDecoyHit, Path: r.URL.Path, Risk: obs.risk, Level: obs.level})
		w.Header().Set("Content-Type", decoyContentType(decoy.Kind))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, decoy.Body)
		return
	}

	if obs.level >= 3 && cfg.Ladder.Tarpit && !asset {
		g.tarpit(w, r, id, obs.risk, obs.level)
		return
	}

	g.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), levelKey{}, obs.level)))
}

// observe records one request in its session, scores it and returns the outcome.
func (g *Gateway) observe(id string, req Request, headless float64, th Thresholds, ua string) observation {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.sweepLocked(req.T)
	s := g.sessions[id]
	if s == nil {
		if len(g.sessions) >= maxLiveSessions {
			g.evictOldestLocked()
		}
		s = &session{ID: id, FirstSeen: req.T}
		g.sessions[id] = s
	}
	s.LastSeen = req.T
	s.Requests++
	if s.UA == "" {
		s.UA = truncate(ua, maxUA)
	}
	s.win.Add(req)

	f := s.win.Features(headless)
	risk := g.model.Score(f)
	prev := s.Level
	level := Level(risk, th)
	if level < prev {
		level = prev // sticky: a session never de-escalates
	}
	increased := level > prev
	var reason string
	if increased {
		reason = reasonText(f, g.model.Contributions(f))
		s.Reason = reason
	}
	s.Level = level
	s.Risk = risk
	s.Features = featureMap(f)
	s.History = append(s.History, risk)
	if len(s.History) > maxHistory {
		s.History = s.History[len(s.History)-maxHistory:]
	}
	if level >= 1 && !s.detected {
		s.detected = true
		ms := float64(req.T.Sub(s.FirstSeen).Milliseconds())
		s.LatencyMS = &ms
	}
	return observation{risk: risk, level: level, feats: f, reason: reason, increased: increased, firstSeen: s.FirstSeen}
}

// markDecoy flags the newest request in the session's window as a decoy hit.
// It runs after the request was scored, so the hit informs the next score
// rather than the decision it is part of.
func (g *Gateway) markDecoy(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil {
		return
	}
	if n := len(s.win.reqs); n > 0 {
		s.win.reqs[n-1].Decoy = true
	}
}

// evictOldestLocked drops the session with the oldest last_seen; the caller holds g.mu.
func (g *Gateway) evictOldestLocked() {
	var oldestID string
	var oldest time.Time
	for k, s := range g.sessions {
		if oldestID == "" || s.LastSeen.Before(oldest) {
			oldestID, oldest = k, s.LastSeen
		}
	}
	if oldestID != "" {
		delete(g.sessions, oldestID)
	}
}

// truncate shortens s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sweepLocked drops sessions idle past sessionTTL, at most once a minute.
func (g *Gateway) sweepLocked(now time.Time) {
	if now.Sub(g.lastSweep) < time.Minute {
		return
	}
	g.lastSweep = now
	for k, s := range g.sessions {
		if now.Sub(s.LastSeen) > sessionTTL {
			delete(g.sessions, k)
		}
	}
}

// modify injects the visible decoy link into upstream HTML for sessions at level ≥1.
func (g *Gateway) modify(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK || resp.Request == nil || resp.Request.Method != http.MethodGet {
		return nil // HEAD, 304 and partial-content responses stay untouched
	}
	level, _ := resp.Request.Context().Value(levelKey{}).(int)
	if level < 1 || !g.config().Ladder.DecoyLinks {
		return nil
	}
	if !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return nil
	}
	route, ok := g.linkRoute()
	if !ok {
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()

	link := `<p><a href="` + route + `" rel="nofollow">Archived price list (2019)</a></p>`
	out := make([]byte, 0, len(body)+len(link)+2)
	if at := lastIndexFold(string(body), "</body>"); at >= 0 {
		out = append(out, body[:at]...)
		out = append(out, '\n')
		out = append(out, link...)
		out = append(out, '\n')
		out = append(out, body[at:]...)
	} else {
		out = append(out, body...)
		out = append(out, '\n')
		out = append(out, link...)
		out = append(out, '\n')
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Content-Encoding")
	return nil
}

// lastIndexFold returns the last byte index of sub in s, ignoring ASCII case, or -1.
func lastIndexFold(s, sub string) int {
	for i := len(s) - len(sub); i >= 0; i-- {
		if strings.EqualFold(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

// tarpit buffers the upstream response and releases it in ≤15 slow chunks; it refuses when full.
func (g *Gateway) tarpit(w http.ResponseWriter, r *http.Request, id string, risk float64, level int) {
	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	default:
		w.Header().Set("Retry-After", "30")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}

	u := *g.target
	u.Path = strings.TrimRight(g.target.Path, "/") + r.URL.Path
	u.RawQuery = r.URL.RawQuery
	out := r.Clone(r.Context())
	out.URL = &u
	out.RequestURI = ""
	out.Host = u.Host
	out.Header.Del("Accept-Encoding")

	resp, err := g.client.Do(out)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream unavailable"})
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream read failed"})
		return
	}

	h := w.Header()
	for k, vs := range resp.Header {
		if skipUpstreamHeader(k) {
			continue
		}
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(resp.StatusCode)

	g.absorbedAdd(1)
	g.publish(events.Event{TS: time.Now(), Session: id, Kind: events.KindTarpit, Path: r.URL.Path, Risk: risk, Level: level})

	fl, _ := w.(http.Flusher)
	chunks := 15
	if len(body) < chunks {
		chunks = len(body)
	}
	if chunks == 0 {
		return
	}
	size := (len(body) + chunks - 1) / chunks
	for i := 0; i < len(body); i += size {
		if i > 0 && g.tick > 0 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(g.tick):
			}
		}
		end := i + size
		if end > len(body) {
			end = len(body)
		}
		if _, err := w.Write(body[i:end]); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

// skipUpstreamHeader reports a header the tarpit must not relay: hop-by-hop headers (RFC 9110 §7.6.1)
// plus Content-Length, which is recomputed from the buffered body.
func skipUpstreamHeader(k string) bool {
	switch http.CanonicalHeaderKey(k) {
	case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length":
		return true
	}
	return false
}

// aiReason asks the hosted model for one plain sentence about the features alone, then publishes it.
func (g *Gateway) aiReason(id string, risk float64, level int, f Features) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var b strings.Builder
	fmt.Fprintf(&b, "Level %d, risk %.2f. Feature values: ", level, risk)
	for i, name := range FeatureNames {
		fmt.Fprintf(&b, "%s=%.3f; ", name, f[i])
	}
	msgs := []ai.Message{
		{Role: "system", Content: "Explain in one sentence of at most 20 words why these aggregate web-session features look automated. Use only the features given; never mention people, paths or addresses."},
		{Role: "user", Content: b.String()},
	}
	rep, err := ai.New(ai.SentinelCloud()).Chat(ctx, msgs, ai.ChatOpts{MaxTokens: 256})
	if err != nil {
		return
	}
	reason := strings.TrimSpace(rep.Text)
	if reason == "" {
		return
	}
	if !g.setReason(id, level, reason) {
		return // the session escalated again meanwhile; its newer reason stands
	}
	g.publish(events.Event{TS: time.Now(), Session: id, Kind: events.KindScore, Risk: risk, Level: level, Reason: reason})
}

// setReason stores a session's reason text and reports whether the session is still at level.
func (g *Gateway) setReason(id string, level int, reason string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	if s == nil || s.Level != level {
		return false
	}
	s.Reason = reason
	return true
}

// publish emits e when the gateway has a bus.
func (g *Gateway) publish(e events.Event) {
	if g.bus != nil {
		g.bus.Publish(e)
	}
}

// absorbedAdd counts n requests absorbed by the maze or tarpit.
func (g *Gateway) absorbedAdd(n int) {
	g.mu.Lock()
	g.absorbed += n
	g.mu.Unlock()
}

// config returns a copy of the current configuration.
func (g *Gateway) config() Config {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	return g.cfg
}

// decoy returns the bundle decoy whose route matches p.
func (g *Gateway) decoy(p string) (Decoy, bool) {
	for _, d := range g.bundle.Decoys {
		if d.Route == p {
			return d, true
		}
	}
	return Decoy{}, false
}

// linkRoute returns the first page-kind decoy route.
func (g *Gateway) linkRoute() (string, bool) {
	for _, d := range g.bundle.Decoys {
		if d.Kind == "page" {
			return d.Route, true
		}
	}
	return "", false
}

// decoyContentType maps a decoy kind to its content type.
func decoyContentType(kind string) string {
	switch kind {
	case "endpoint":
		return "application/json"
	case "page":
		return "text/html; charset=utf-8"
	default:
		return "text/plain; charset=utf-8"
	}
}

// featureMap names each feature value for the admin API.
func featureMap(f Features) map[string]float64 {
	m := make(map[string]float64, NumFeatures)
	for i, name := range FeatureNames {
		m[name] = f[i]
	}
	return m
}

// reasonText is the deterministic summary of the strongest positive contributions.
func reasonText(f Features, c Features) string {
	idx := make([]int, 0, NumFeatures)
	for i := range NumFeatures {
		if c[i] > 0 {
			idx = append(idx, i)
		}
	}
	sort.Slice(idx, func(a, b int) bool { return c[idx[a]] > c[idx[b]] })
	if len(idx) > 3 {
		idx = idx[:3]
	}
	if len(idx) == 0 {
		return "behavioral features flagged"
	}
	parts := make([]string, 0, len(idx))
	for _, i := range idx {
		parts = append(parts, phrase(i, f[i]))
	}
	return strings.Join(parts, " · ")
}

// phrase renders one feature value for humans.
func phrase(i int, v float64) string {
	switch i {
	case 0:
		return fmt.Sprintf("%.0f req/min", v)
	case 1:
		return fmt.Sprintf("%.0f%% unique routes", v*100)
	case 2:
		return fmt.Sprintf("%.1f bits route entropy", v)
	case 3:
		return fmt.Sprintf("%.2f timing variation", v)
	case 4:
		if v == 0 {
			return "no route revisits"
		}
		return fmt.Sprintf("%.0f%% route revisits", v*100)
	case 5:
		return fmt.Sprintf("%.0f%% sequential requests", v*100)
	case 6:
		if v == 0 {
			return "no assets loaded"
		}
		return fmt.Sprintf("%.0f%% assets", v*100)
	case 7:
		if v >= 0.995 {
			return "no referer"
		}
		return fmt.Sprintf("%.0f%% requests without referer", v*100)
	case 8:
		if v >= 1 {
			return "hit a decoy route"
		}
		return fmt.Sprintf("%.0f decoy hits", v)
	case 9:
		return "automation header hints"
	}
	return "behavioral anomaly"
}

// Recorder appends labeled samples to a JSONL file for training.
type Recorder struct {
	mu    sync.Mutex
	f     *os.File
	label string
}

// NewRecorder opens path for append; label must be "human" or "agent".
func NewRecorder(path, label string) (*Recorder, error) {
	if label != "human" && label != "agent" {
		return nil, fmt.Errorf("perimeter: recorder label must be human or agent, got %q", label)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("perimeter: recorder: %w", err)
	}
	return &Recorder{f: f, label: label}, nil
}

// Close closes the sample file.
func (r *Recorder) Close() error {
	return r.f.Close()
}

// record appends one labeled sample.
func (r *Recorder) record(id string, f Features) {
	b, err := json.Marshal(Sample{Session: id, Label: r.label, Features: f})
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, _ = r.f.Write(append(b, '\n'))
}
