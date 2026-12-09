package perimeter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

// Client states reported by /clients.
const (
	ClientStopped  = "stopped"
	ClientWatching = "watching"
	ClientVisitor  = "visitor"
	ClientAllowed  = "allowed"
	ClientSelftest = "selftest"
)

// DefaultAllowHours is how long POST /allow clears a client for when the body
// names no hours: a week, the same span recognition remembers a client.
const DefaultAllowHours = 168

// maxClientPaths bounds one client's path histogram; maxClientTimeline and
// maxClientMarks bound the detail rings.
const (
	maxClientPaths    = 64
	maxClientTimeline = 100
	maxClientMarks    = 100
	// clientKeep is how long an idle client row is kept before the sweep drops it.
	clientKeep = 7 * 24 * time.Hour
)

// PathCount is one entry of a client's top paths.
type PathCount struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
}

// Client is the grouped identity /clients reports: every session that shared an
// address hash and a User-Agent. Its JSON is the contract's Client body.
type Client struct {
	ID              string      `json:"id"`
	IPHash          string      `json:"ipHash,omitempty"`
	UA              string      `json:"ua,omitempty"`
	UALabel         string      `json:"uaLabel"`
	State           string      `json:"state"`
	Level           int         `json:"level"`
	Why             []string    `json:"why"`
	FirstSeen       time.Time   `json:"firstSeen"`
	LastSeen        time.Time   `json:"lastSeen"`
	Requests        int         `json:"requests"`
	Sessions        int         `json:"sessions"`
	Records         int         `json:"records"`
	Budget          int         `json:"budget"`
	LastPath        string      `json:"lastPath,omitempty"`
	TopPaths        []PathCount `json:"topPaths"`
	MarksServed     int         `json:"marksServed"`
	HonestReads     int         `json:"honestReads"`
	DecoysServed    int         `json:"decoysServed"`
	FlaggedSessions int         `json:"flaggedSessions"`
	Attacks         int         `json:"attacks"`
	Policy          string      `json:"policy"`
	AllowedUntil    *time.Time  `json:"allowedUntil,omitempty"`
}

// clientTimeline is one line of a client's detail timeline.
type clientTimeline struct {
	TS     time.Time `json:"ts"`
	Kind   string    `json:"kind"`
	Path   string    `json:"path,omitempty"`
	Reason string    `json:"reason,omitempty"`
	Level  int       `json:"level"`
}

// clientMark is one mark served to a client.
type clientMark struct {
	TS     time.Time `json:"ts"`
	Canary string    `json:"canary"`
	Served string    `json:"served,omitempty"`
	Path   string    `json:"path,omitempty"`
}

// clientState is the gateway's live row for one grouped client. It aggregates
// what the sessions alone cannot answer cheaply (requests, top paths, marks,
// attacks) and carries what must survive a restart (level, hard flag, records).
type clientState struct {
	ID              string
	IPHash          string
	UA              string
	FirstSeen       time.Time
	LastSeen        time.Time
	Requests        int
	Sessions        int
	SelfTests       int
	Records         int
	MarksServed     int
	HonestReads     int
	DecoysServed    int
	FlaggedSessions int
	Attacks         int
	Level           int
	Stopped         bool
	LastPath        string
	Policy          string
	AllowedUntil    time.Time
	Paths           map[string]int
	Timeline        []clientTimeline
	Marks           []clientMark
	signals         map[string]struct{}
	live            map[string]struct{}

	// stateAt throttles the durable copy of this row, like a session's
	// persistedAt: a busy client writes at most every attributionEvery.
	stateAt      time.Time
	stateRecords int
	stateLevel   int
	stateStopped bool
	stateHonest  int
	stateDecoys  int
	stateFlagged int
}

// clientID is the grouped identity of a client: hex(sha256(ipHash + "\x00" + UA))
// truncated to 16 characters. Every session that shares the address hash and the
// exact User-Agent shares this id.
func clientID(ipHash, ua string) string {
	sum := sha256.Sum256([]byte(ipHash + "\x00" + ua))
	return hex.EncodeToString(sum[:])[:16]
}

// uaLabel renders a User-Agent as the short plain words the screen shows:
// "Chrome 131", "python-httpx", "curl", "opencode/2.4.6".
func uaLabel(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return "unknown"
	}
	lower := strings.ToLower(ua)
	// Named agents and tools first: their UAs often carry a Mozilla prefix or a
	// Chrome token, and "Chrome" would be the wrong answer for ClaudeBot.
	switch {
	case strings.Contains(lower, "claudebot"):
		return "ClaudeBot"
	case strings.Contains(lower, "gptbot"):
		return "GPTBot"
	case strings.Contains(lower, "oai-searchbot"):
		return "OAI-SearchBot"
	case strings.Contains(lower, "ccbot"):
		return "CCBot"
	case strings.Contains(lower, "perplexitybot"):
		return "PerplexityBot"
	case strings.Contains(lower, "bytespider"):
		return "Bytespider"
	case strings.Contains(lower, "python-httpx"):
		return "python-httpx"
	case strings.Contains(lower, "python-requests"):
		return "python-requests"
	case strings.Contains(lower, "python-urllib"):
		return "python-urllib"
	case strings.Contains(lower, "aiohttp"):
		return "aiohttp"
	case strings.Contains(lower, "scrapy"):
		return "Scrapy"
	case strings.Contains(lower, "curl/"):
		return "curl"
	case strings.Contains(lower, "wget/"):
		return "wget"
	case strings.Contains(lower, "go-http-client"):
		return "Go-http-client"
	case strings.Contains(lower, "node-fetch"):
		return "node-fetch"
	case strings.Contains(lower, "undici"):
		return "undici"
	case strings.Contains(lower, "axios"):
		return "axios"
	}
	tokenVersion := func(name string) string {
		i := strings.Index(lower, strings.ToLower(name)+"/")
		if i < 0 {
			return ""
		}
		rest := ua[i+len(name)+1:]
		j := strings.IndexAny(rest, " \t;")
		if j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	if strings.Contains(lower, "opencode") {
		if v := tokenVersion("opencode"); v != "" {
			return "opencode/" + v
		}
		return "opencode"
	}
	major := func(name string) string {
		v := tokenVersion(name)
		if i := strings.IndexByte(v, '.'); i >= 0 {
			v = v[:i]
		}
		return v
	}
	switch {
	case strings.Contains(lower, "headlesschrome"):
		if v := major("HeadlessChrome"); v != "" {
			return "Headless Chrome " + v
		}
		return "Headless Chrome"
	case strings.Contains(lower, "edg/"):
		return "Edge " + major("Edg")
	case strings.Contains(lower, "opr/"):
		return "Opera " + major("OPR")
	case strings.Contains(lower, "firefox/"):
		return "Firefox " + major("Firefox")
	case strings.Contains(lower, "chrome/"):
		return "Chrome " + major("Chrome")
	case strings.Contains(lower, "version/") && strings.Contains(lower, "safari"):
		return "Safari " + major("Version")
	case strings.Contains(lower, "applewebkit"):
		return "Safari"
	}
	if strings.HasPrefix(lower, "mozilla/") {
		return "browser"
	}
	// A product token we do not know: its own name reads better than the prefix.
	first := ua
	if i := strings.IndexAny(first, " \t"); i >= 0 {
		first = first[:i]
	}
	return truncate(first, 40)
}

// attributeSessionLocked stamps the grouped identity, the route policy and the
// self-test flag onto a session. The caller holds g.mu.
func (g *Gateway) attributeSessionLocked(s *session, client, ua, policy string, selftest bool) {
	s.client = client
	s.policy = policy
	if s.UA == "" {
		s.UA = truncate(ua, maxUA)
	}
	if selftest {
		s.selftest = true
	}
}

// newClientState returns an empty row for id.
func newClientState(id, ipHash, ua string, now time.Time) *clientState {
	return &clientState{
		ID:        id,
		IPHash:    ipHash,
		UA:        truncate(ua, maxUA),
		FirstSeen: now,
		LastSeen:  now,
		Policy:    RouteBrowser,
		Paths:     map[string]int{},
		signals:   map[string]struct{}{},
		live:      map[string]struct{}{},
	}
}

// clientLocked returns the row for id, creating it when this is the first
// request we attribute to it. The caller holds g.mu.
func (g *Gateway) clientLocked(id, ipHash, ua string, now time.Time) *clientState {
	c := g.clients[id]
	if c == nil {
		c = newClientState(id, ipHash, ua, now)
		g.clients[id] = c
	}
	c.IPHash = ipHash
	if c.UA == "" {
		c.UA = truncate(ua, maxUA)
	}
	return c
}

// recordClientLocked adds one scored request to its client row and, for a new
// session, counts the session. The caller holds g.mu.
func (g *Gateway) recordClientLocked(s *session, facts requestFacts, now time.Time, newSession bool) *clientState {
	c := g.clientLocked(facts.client, facts.ipHash, facts.ua, now)
	c.LastSeen = now
	c.Requests++
	c.Policy = s.policy
	c.LastPath = facts.req.Path
	if path := facts.req.Path; path != "" {
		if _, ok := c.Paths[path]; ok || len(c.Paths) < maxClientPaths {
			c.Paths[path]++
		}
	}
	c.live[s.ID] = struct{}{}
	if newSession {
		c.Sessions++
		if s.selftest {
			c.SelfTests++
		}
	}
	if n := s.recordCount(); n > c.Records {
		c.Records = n
	}
	c.Level = s.Level
	if s.hard {
		for _, sig := range s.Signals {
			c.signals[sig] = struct{}{}
		}
	}
	c.Timeline = appendClientTimeline(c.Timeline, clientTimeline{TS: now, Kind: "request", Path: facts.req.Path, Level: s.Level})
	return c
}

// appendClientTimeline keeps the newest entry last and the ring bounded.
func appendClientTimeline(ring []clientTimeline, e clientTimeline) []clientTimeline {
	ring = append(ring, e)
	if len(ring) > maxClientTimeline {
		ring = append(ring[:0], ring[len(ring)-maxClientTimeline:]...)
	}
	return ring
}

// clientMarkLocked records one mark served to a client.
func (g *Gateway) clientMarkLocked(clientID, canary, served, path string, now time.Time) {
	c := g.clients[clientID]
	if c == nil {
		return
	}
	c.MarksServed++
	c.Marks = append(c.Marks, clientMark{TS: now, Canary: canary, Served: served, Path: path})
	if len(c.Marks) > maxClientMarks {
		c.Marks = append(c.Marks[:0], c.Marks[len(c.Marks)-maxClientMarks:]...)
	}
	c.Timeline = appendClientTimeline(c.Timeline, clientTimeline{TS: now, Kind: "canary_served", Path: path, Reason: canary})
}

// decoyServedLocked counts one decoy page or row handed to a real client. Marks
// served also counts the reference line in the honest files, so Maze's trap
// number needs its own counter. The caller holds g.mu.
func (g *Gateway) decoyServedLocked(clientID string) {
	if c := g.clients[clientID]; c != nil {
		c.DecoysServed++
	}
}

// noteSessionFlaggedLocked counts a session the first time it reaches level 1 or
// above. The client row is a group (same address and User-Agent), so counting the
// row's level would answer "how many clients", not "how many sessions". The
// caller holds g.mu and has already stamped the session's client.
func (g *Gateway) noteSessionFlaggedLocked(s *session) {
	if s == nil || s.selftest || s.flagged || s.Level < 1 {
		return
	}
	s.flagged = true
	if c := g.clients[s.client]; c != nil {
		c.FlaggedSessions++
	}
}

// touchClientLocked counts one request the gateway answered without scoring (a
// shield refusal or an honest file), creating the client row when this is the
// first thing the client ever did. The caller holds g.mu.
func (g *Gateway) touchClientLocked(client, ipHash, ua, path string, api, selftest bool, now time.Time) *clientState {
	c := g.clientLocked(client, ipHash, ua, now)
	c.LastSeen = now
	c.Requests++
	c.Policy = policyName(api)
	if path != "" {
		c.LastPath = path
		if _, ok := c.Paths[path]; ok || len(c.Paths) < maxClientPaths {
			c.Paths[path]++
		}
	}
	if selftest {
		if c.Sessions == 0 {
			c.Sessions = 1
		}
		if c.SelfTests == 0 && c.Sessions == 1 {
			c.SelfTests = 1
		}
	} else if isHonestRead(path) {
		// A real reader asking for the terms. Self-test probes are excluded so
		// the number the Maze screen shows is not its own checks.
		c.HonestReads++
	}
	return c
}

// isHonestRead reports whether path is one of the two notices an agent reads for
// permission, rather than robots.txt (which every crawler and monitor fetches).
func isHonestRead(path string) bool {
	path = strings.TrimSpace(path)
	return strings.EqualFold(path, "/AGENTS.md") || strings.EqualFold(path, "/llms.txt")
}

// clientAttackLocked counts one refused attack for a client.
func (g *Gateway) clientAttackLocked(clientID, path string, now time.Time) {
	c := g.clients[clientID]
	if c == nil {
		return
	}
	c.Attacks++
	c.Timeline = appendClientTimeline(c.Timeline, clientTimeline{TS: now, Kind: "attack", Path: path})
}

// clientStopLocked marks a client stopped at a budget.
func (g *Gateway) clientStopLocked(clientID, path, reason string, level int, now time.Time) {
	c := g.clients[clientID]
	if c == nil {
		return
	}
	c.Stopped = true
	c.stateAt = time.Time{} // persist immediately
	c.Timeline = appendClientTimeline(c.Timeline, clientTimeline{TS: now, Kind: "stopped", Path: path, Reason: reason, Level: level})
}

// announceStopped publishes a budget stop once (the callers decide "once") and
// records it on the client and the activity ring. A self-test stop is published
// so the desktop can show the test, but it counts as no real traffic.
func (g *Gateway) announceStopped(sessionID, client, path, reason string, level int) {
	now := time.Now()
	if !g.isSelftest(sessionID) {
		g.activity.stopped(now)
		g.mu.Lock()
		g.clientStopLocked(client, path, reason, level, now)
		g.mu.Unlock()
	}
	g.publish(events.Event{TS: now, Session: sessionID, Client: client, Kind: events.KindStopped,
		Path: path, Risk: 1, Level: level, Reason: reason})
}

// isSelftest reports whether a session is a self-test session.
func (g *Gateway) isSelftest(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[id]
	return s != nil && s.selftest
}

// allowedLocked reports whether a client (or its address) is inside an allow window.
// The caller holds g.mu.
func (g *Gateway) allowedLocked(clientID, ipHash string, now time.Time) bool {
	if c := g.clients[clientID]; c != nil {
		if now.Before(c.AllowedUntil) {
			return true
		}
		if !c.AllowedUntil.IsZero() {
			c.AllowedUntil = time.Time{}
		}
	}
	if until, ok := g.addrAllow[ipHash]; ok {
		if now.Before(until) {
			return true
		}
		delete(g.addrAllow, ipHash)
	}
	return false
}

// announceCookielessStop marks a client stopped at the cookie-less data cap: a
// client refused every data request is not a visitor, and the operator has to be
// able to allow it. The cap is per address and window, so one crossing speaks
// once; a self-test crossing publishes the event but never counts as traffic.
func (g *Gateway) announceCookielessStop(sessionID, client, ip, path, reason string, selftest bool, now time.Time) {
	g.mu.Lock()
	w := g.ipWindowLocked(ip, now)
	first := !w.cookielessStop
	w.cookielessStop = true
	if first && !selftest {
		if c := g.clients[client]; c != nil {
			c.signals[signalCookielessFlood] = struct{}{}
		}
	}
	g.mu.Unlock()
	if !first {
		return
	}
	if selftest {
		g.publish(events.Event{TS: now, Session: sessionID, Client: client, Kind: events.KindStopped,
			Path: path, Risk: 1, Level: 3, Reason: reason})
		return
	}
	g.announceStopped(sessionID, client, path, reason, 3)
	// The refusal happens before a session exists (the client keeps no cookie), so
	// the deferred per-session save never sees this row: persist it here or a
	// restart would forgive it.
	g.mu.Lock()
	var snap *StateRecord
	if c := g.clients[client]; c != nil {
		rec := clientStateRecord(c)
		snap = &rec
	}
	g.mu.Unlock()
	if snap != nil {
		g.saveState(*snap)
	}
}

// allowed reports whether this request's client may skip budgets and levels.
func (g *Gateway) allowed(clientID, ipHash string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.allowedLocked(clientID, ipHash, now)
}

// allowedUntilLocked returns the effective allow expiry for a client: the later
// of its own and its address's window.
func (g *Gateway) allowedUntilLocked(c *clientState, now time.Time) time.Time {
	until := c.AllowedUntil
	if a, ok := g.addrAllow[c.IPHash]; ok && a.After(until) {
		until = a
	}
	if !until.IsZero() && !now.Before(until) {
		return time.Time{}
	}
	return until
}

// clientJSONLocked renders one client row as the API sees it. The caller holds g.mu.
func (g *Gateway) clientJSONLocked(c *clientState, now time.Time) Client {
	cfg := g.config()
	level := c.Level
	stopped := c.Stopped
	records := c.Records
	signals := make(map[string]struct{}, len(c.signals))
	for s := range c.signals {
		signals[s] = struct{}{}
	}
	for id := range c.live {
		s := g.sessions[id]
		if s == nil {
			delete(c.live, id)
			continue
		}
		if s.Level > level {
			level = s.Level
		}
		if s.Level >= 3 {
			stopped = true
		}
		if s.hard && (s.hasSignal(signalBudget) || s.hasSignal(signalIPBudget) || s.hasSignal(signalCoverage)) {
			stopped = true
		}
		if n := s.recordCount(); n > records {
			records = n
		}
		for _, sig := range s.Signals {
			signals[sig] = struct{}{}
		}
	}
	until := g.allowedUntilLocked(c, now)
	budget := cfg.Budget.RecordsPerSession
	if budget < 0 {
		budget = 0
	}

	state := ClientVisitor
	switch {
	case c.SelfTests > 0 && c.SelfTests == c.Sessions:
		state = ClientSelftest
	case !until.IsZero():
		state = ClientAllowed
	case stopped:
		state = ClientStopped
	case level >= 1 || (budget > 0 && records*4 >= budget) || c.Attacks > 0 || len(signals) > 0:
		state = ClientWatching
	}

	top := make([]PathCount, 0, len(c.Paths))
	for p, n := range c.Paths {
		top = append(top, PathCount{Path: p, Count: n})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Count != top[j].Count {
			return top[i].Count > top[j].Count
		}
		return top[i].Path < top[j].Path
	})
	if len(top) > 5 {
		top = top[:5]
	}
	if top == nil {
		top = []PathCount{}
	}
	why := clientWhy(signals, budget, records)
	out := Client{
		ID:              c.ID,
		IPHash:          c.IPHash,
		UA:              c.UA,
		UALabel:         uaLabel(c.UA),
		State:           state,
		Level:           level,
		Why:             why,
		FirstSeen:       c.FirstSeen,
		LastSeen:        c.LastSeen,
		Requests:        c.Requests,
		Sessions:        c.Sessions,
		Records:         records,
		Budget:          budget,
		LastPath:        c.LastPath,
		TopPaths:        top,
		MarksServed:     c.MarksServed,
		HonestReads:     c.HonestReads,
		DecoysServed:    c.DecoysServed,
		FlaggedSessions: c.FlaggedSessions,
		Attacks:         c.Attacks,
		Policy:          c.Policy,
	}
	if !until.IsZero() {
		u := until
		out.AllowedUntil = &u
	}
	return out
}

// clientWhy renders up to three plain-word reasons, strongest first.
func clientWhy(signals map[string]struct{}, budget, records int) []string {
	type reason struct {
		signal string
		text   string
	}
	order := []reason{
		{signalBudget, "hit the session data budget"},
		{signalIPBudget, "address daily record budget"},
		{signalCoverage, "hourly coverage budget"},
		{signalDecoy, "followed a decoy route"},
		{signalCookielessFlood, "cookie-less request flood"},
		{signalAutomation, "automation fingerprint"},
		{signalWebdriver, "automation fingerprint"},
		{signalNoJS, "no JavaScript ever ran"},
		{signalVouchQuota, "export quota spent"},
		{"reputation", "recognised from an earlier visit"},
	}
	seen := map[string]bool{}
	out := make([]string, 0, 3)
	for _, r := range order {
		if _, ok := signals[r.signal]; !ok {
			continue
		}
		if seen[r.text] {
			continue
		}
		seen[r.text] = true
		out = append(out, r.text)
		if len(out) == 3 {
			return out
		}
	}
	// A shield rule is the strongest thing a client can be, and the rule name is
	// plain enough to stand alone.
	for sig := range signals {
		if !strings.HasPrefix(sig, signalShieldPrefix) || seen["attack signature"] {
			continue
		}
		seen["attack signature"] = true
		out = append(out, "attack signature")
		if len(out) == 3 {
			break
		}
	}
	if len(out) == 0 && budget > 0 && records*4 >= budget {
		out = append(out, "nearing the data budget")
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// ClientInfo returns one client row by id. It is the exported seam the
// gateway's own alerter uses, so a notification can name a client and skip the
// operator's own traffic.
func (g *Gateway) ClientInfo(id string) (Client, bool) {
	if g == nil || id == "" {
		return Client{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.clients[id]
	if c == nil {
		return Client{}, false
	}
	return g.clientJSONLocked(c, time.Now()), true
}

// parseClientWindow maps the ?window= label to a span. Unknown labels fall back
// to 15 minutes.
func parseClientWindow(label string) (time.Duration, string) {
	switch label {
	case "1h":
		return time.Hour, "1h"
	case "24h":
		return 24 * time.Hour, "24h"
	case "7d":
		return 7 * 24 * time.Hour, "7d"
	case "15m", "":
		return 15 * time.Minute, "15m"
	default:
		return 15 * time.Minute, "15m"
	}
}

// serveClients reports the grouped clients inside the requested window, stopped
// first and then by records taken. Self-test clients are hidden unless all=1.
func (g *Gateway) serveClients(w http.ResponseWriter, r *http.Request) {
	span, label := parseClientWindow(r.URL.Query().Get("window"))
	all := r.URL.Query().Get("all") == "1"
	now := time.Now()
	cut := now.Add(-span)

	g.mu.Lock()
	out := make([]Client, 0, len(g.clients))
	for _, c := range g.clients {
		until := g.allowedUntilLocked(c, now)
		if c.LastSeen.Before(cut) && until.IsZero() {
			continue
		}
		cl := g.clientJSONLocked(c, now)
		if cl.State == ClientSelftest && !all {
			continue
		}
		out = append(out, cl)
	}
	g.mu.Unlock()

	rank := func(s string) int {
		switch s {
		case ClientStopped:
			return 0
		case ClientWatching:
			return 1
		case ClientAllowed:
			return 2
		case ClientVisitor:
			return 3
		default:
			return 4
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].State) != rank(out[j].State) {
			return rank(out[i].State) < rank(out[j].State)
		}
		if out[i].Records != out[j].Records {
			return out[i].Records > out[j].Records
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	writeJSON(w, http.StatusOK, struct {
		Clients []Client `json:"clients"`
		Window  string   `json:"window"`
	}{out, label})
}

// serveClient reports one client with its timeline and marks.
func (g *Gateway) serveClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g.mu.Lock()
	c := g.clients[id]
	if c == nil {
		g.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown client"})
		return
	}
	now := time.Now()
	cl := g.clientJSONLocked(c, now)
	timeline := append([]clientTimeline(nil), c.Timeline...)
	marks := append([]clientMark(nil), c.Marks...)
	g.mu.Unlock()

	// Newest first, capped: the drawer reads the latest actions at the top.
	for i, j := 0, len(timeline)-1; i < j; i, j = i+1, j-1 {
		timeline[i], timeline[j] = timeline[j], timeline[i]
	}
	if len(timeline) > maxClientTimeline {
		timeline = timeline[:maxClientTimeline]
	}
	for i, j := 0, len(marks)-1; i < j; i, j = i+1, j-1 {
		marks[i], marks[j] = marks[j], marks[i]
	}
	if timeline == nil {
		timeline = []clientTimeline{}
	}
	if marks == nil {
		marks = []clientMark{}
	}
	writeJSON(w, http.StatusOK, struct {
		Client
		Timeline []clientTimeline `json:"timeline"`
		Marks    []clientMark     `json:"marks"`
	}{cl, timeline, marks})
}

// allowRequest is the body POST /allow accepts: a grouped client, or a raw
// address or its hash for the pre-client API.
type allowRequest struct {
	ClientID string `json:"clientId"`
	IP       string `json:"ip"`
	IPHash   string `json:"ipHash"`
	Hours    int    `json:"hours"`
}

// serveAllow clears a client or an address for the requested hours and
// publishes the outcome. An allowed client skips every budget and level.
func (g *Gateway) serveAllow(w http.ResponseWriter, r *http.Request) {
	var body allowRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	hours := body.Hours
	if hours <= 0 {
		hours = DefaultAllowHours
	}
	now := time.Now()
	until := now.Add(time.Duration(hours) * time.Hour)

	clientID := strings.TrimSpace(body.ClientID)
	hash := strings.TrimSpace(body.IPHash)
	if ip := strings.TrimSpace(body.IP); ip != "" {
		hash = g.hashIP(ipKey(ip))
	}
	var snap *StateRecord
	if clientID != "" {
		g.mu.Lock()
		c := g.clients[clientID]
		if c == nil {
			g.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown client"})
			return
		}
		c.AllowedUntil = until
		c.Stopped = false
		hash = c.IPHash
		for id := range c.live {
			if s := g.sessions[id]; s != nil {
				s.Level = 0
				s.hard = false
			}
		}
		rec := clientStateRecord(c)
		snap = &rec
		g.mu.Unlock()
	} else if hash == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "give a clientId, an ip or an ipHash"})
		return
	}
	g.mu.Lock()
	g.addrAllow[hash] = until
	addr := StateRecord{Kind: StateAddress, ID: hash, IPHash: hash, AllowedUntil: until, LastSeen: now}
	if w := g.ipWindowPeek(hash); w != nil {
		addr.Records, addr.RecordsSince, addr.PinUntil = w.recordsBase, w.recordsSince, w.pinUntil
	}
	g.mu.Unlock()

	if g.rep != nil {
		g.rep.Allow(hash, until)
	}
	if snap != nil {
		g.saveState(*snap)
	}
	g.saveState(addr)
	g.publish(events.Event{TS: now, Client: clientID, Kind: events.KindAllowed,
		Reason: "allowed until " + until.UTC().Format(time.RFC3339)})
	writeJSON(w, http.StatusOK, map[string]any{
		"clientId": clientID,
		"ipHash":   hash,
		"until":    until.UTC().Format(time.RFC3339),
	})
}

// forgetRequest is the body POST /forget accepts.
type forgetRequest struct {
	ClientID  string `json:"clientId"`
	SessionID string `json:"sessionId"`
}

// serveForget erases what the gateway held about a client or a session: its
// reputation, record counters, address window, persisted state and the durable
// attribution rows' judgement. It publishes the outcome.
func (g *Gateway) serveForget(w http.ResponseWriter, r *http.Request) {
	var body forgetRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	clientTarget := strings.TrimSpace(body.ClientID)
	sessionTarget := strings.TrimSpace(body.SessionID)
	if clientTarget == "" && sessionTarget == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "give a clientId or a sessionId"})
		return
	}
	now := time.Now()

	g.mu.Lock()
	var (
		client string
		hash   string
		ip     string
		ua     string
		ids    []string
	)
	if sessionTarget != "" {
		s := g.sessions[sessionTarget]
		if s == nil {
			g.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown session"})
			return
		}
		client, ip = s.client, s.ip
		hash = g.hashIP(ip)
		ids = append(ids, sessionTarget)
		g.clearSessionLocked(s)
		if c := g.clients[client]; c != nil {
			c.Stopped = false
			c.signals = map[string]struct{}{}
			c.Records = 0
			c.Level = 0
			delete(c.live, sessionTarget)
		}
	} else {
		c := g.clients[clientTarget]
		if c == nil {
			g.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown client"})
			return
		}
		client, hash, ua = c.ID, c.IPHash, c.UA
		for id := range c.live {
			if s := g.sessions[id]; s != nil {
				ids = append(ids, id)
				ip = s.ip
				g.clearSessionLocked(s)
			}
		}
		delete(g.clients, client)
	}
	if ip == "" && hash != "" {
		for addr := range g.ipWindows {
			if g.hashIP(addr) == hash {
				ip = addr
				break
			}
		}
	}
	if ip != "" {
		delete(g.ipWindows, ip)
	}
	if hash != "" {
		delete(g.addrAllow, hash)
	}
	if ua == "" && client != "" {
		if c := g.clients[client]; c != nil {
			ua = c.UA
		}
	}
	g.mu.Unlock()

	if g.rep != nil {
		g.rep.Forget(hash, ids...)
	}
	g.forgetState(ForgetTarget{Client: client, Sessions: ids, IPHash: hash, UA: ua})
	g.publish(events.Event{TS: now, Session: sessionTarget, Client: client, Kind: events.KindForgotten,
		Reason: strconv.Itoa(len(ids)) + " session(s)"})
	writeJSON(w, http.StatusOK, map[string]any{
		"forgotten": client,
		"sessions":  len(ids),
	})
}

// clearSessionLocked resets a session's judgement and counters, and detaches it
// from its client row. The caller holds g.mu.
func (g *Gateway) clearSessionLocked(s *session) {
	s.Level = 0
	s.Risk = 0
	s.Reason = ""
	s.hard = false
	s.Signals = []string{}
	s.records = nil
	s.recordsBase = 0
	s.policy = RouteBrowser
	s.stopTold = false
	if c := g.clients[s.client]; c != nil {
		delete(c.live, s.ID)
	}
	s.client = ""
}

// restoreClients installs the client rows loaded from the store on start, so a
// restart never shows a copier as a fresh visitor.
func (g *Gateway) restoreClients(records []StateRecord, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, rec := range records {
		if rec.Kind != StateClient || rec.ID == "" {
			continue
		}
		c := g.clients[rec.ID]
		if c == nil {
			c = newClientState(rec.ID, rec.IPHash, rec.UA, rec.FirstSeen)
			g.clients[rec.ID] = c
		}
		if rec.FirstSeen.Before(c.FirstSeen) || c.FirstSeen.IsZero() {
			c.FirstSeen = rec.FirstSeen
		}
		if rec.LastSeen.After(c.LastSeen) {
			c.LastSeen = rec.LastSeen
		}
		if rec.Level > c.Level {
			c.Level = rec.Level
		}
		if rec.Records > c.Records {
			c.Records = rec.Records
		}
		if rec.MarksServed > c.MarksServed {
			c.MarksServed = rec.MarksServed
		}
		if rec.HonestReads > c.HonestReads {
			c.HonestReads = rec.HonestReads
		}
		if rec.DecoysServed > c.DecoysServed {
			c.DecoysServed = rec.DecoysServed
		}
		if rec.FlaggedSessions > c.FlaggedSessions {
			c.FlaggedSessions = rec.FlaggedSessions
		}
		if rec.Attacks > c.Attacks {
			c.Attacks = rec.Attacks
		}
		c.Stopped = c.Stopped || rec.Stopped
		if rec.AllowedUntil.After(c.AllowedUntil) {
			c.AllowedUntil = rec.AllowedUntil
		}
		if c.Sessions < rec.Sessions {
			c.Sessions = rec.Sessions
		}
		for _, sig := range rec.Signals {
			c.signals[sig] = struct{}{}
		}
	}
}

// restoreAddresses installs the address day counts and pins loaded on start.
// They are keyed by the address hash (the raw address is not persisted), so the
// first request from that address adopts them through ipWindowLocked.
func (g *Gateway) restoreAddresses(records []StateRecord) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, rec := range records {
		if rec.Kind != StateAddress || rec.IPHash == "" {
			continue
		}
		w := g.addrRestored[rec.IPHash]
		if w == nil {
			w = &ipWindow{records: map[uint64]time.Time{}}
			g.addrRestored[rec.IPHash] = w
		}
		if rec.Records > w.recordsBase {
			w.recordsBase = rec.Records
			w.recordsSince = rec.RecordsSince
		}
		if rec.PinUntil.After(w.pinUntil) {
			w.pinUntil = rec.PinUntil
			w.pinTold = true
		}
		if rec.LastSeen.After(w.last) {
			w.last = rec.LastSeen
		}
		if rec.AllowedUntil.After(g.addrAllow[rec.IPHash]) {
			g.addrAllow[rec.IPHash] = rec.AllowedUntil
		}
	}
}
