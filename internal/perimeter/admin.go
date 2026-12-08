package perimeter

import (
	"encoding/json"
	"math"
	"mime"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

// Admin returns the admin API handler (health, events, sessions, config).
func (g *Gateway) Admin() http.Handler {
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
	mux.HandleFunc("GET /sessions", g.serveSessions)
	mux.HandleFunc("POST /sessions/{id}/reset", g.resetSession)
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, g.config())
	})
	mux.HandleFunc("PUT /config", g.updateConfig)
	mux.HandleFunc("GET /reputation", g.serveReputation)
	mux.HandleFunc("POST /allow", g.allowAddress)
	return hostGuard(mux)
}

// hostGuard rejects requests whose Host is not localhost or a loopback IP.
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
		next.ServeHTTP(w, r)
	})
}

// serveSessions reports the absorbed, blocked and tarpit-seconds counts and up to 100
// sessions, newest first. tarpit_seconds is the time scrapers were actually held in the tarpit.
func (g *Gateway) serveSessions(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	sessions := make([]session, 0, len(g.sessions))
	for _, s := range g.sessions {
		c := *s
		c.Records = len(s.records) // always the live count, even before the next score
		sessions = append(sessions, c)
	}
	absorbed, blocked := g.absorbed, g.blocked
	tarpitSeconds := math.Round(g.tarpitHeld.Seconds()*10) / 10
	g.mu.Unlock()

	sort.Slice(sessions, func(i, j int) bool { return sessions[i].LastSeen.After(sessions[j].LastSeen) })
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
	s.pages = 0
	s.html = false
	s.beacon = false
	s.webdriver = false
	s.automation = false
	s.robots = false
	s.riskRun = 0
	s.lowSince = time.Time{}
	s.hard = false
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
			ipPinned = now.Before(w.pinUntil) || len(w.records) > g.config().Budget.RecordsPerIPDay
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

// updateConfig applies thresholds and ladder changes live.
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
	cfg := g.cfg
	g.cfgMu.Unlock()

	writeJSON(w, http.StatusOK, cfg)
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

// allowAddress clears an address from memory and from what future sweeps would
// restore. It accepts a raw ip or a stored hash: the hash is what survives the
// retention sweep, so both paths must work.
func (g *Gateway) allowAddress(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP     string `json:"ip"`
		IPHash string `json:"ipHash"`
		Hours  int    `json:"hours"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	hash := strings.TrimSpace(body.IPHash)
	if ip := strings.TrimSpace(body.IP); ip != "" {
		hash = g.hashIP(ip)
	}
	if hash == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "give an ip or an ipHash"})
		return
	}
	hours := body.Hours
	if hours <= 0 {
		hours = 168 // a week: the operator can repeat it, and a mistake expires
	}
	until := time.Now().Add(time.Duration(hours) * time.Hour)
	if g.rep != nil {
		g.rep.Allow(hash, until)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ipHash": hash, "until": until.UTC().Format(time.RFC3339)})
}
