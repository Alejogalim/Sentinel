package perimeter

import (
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"sort"
	"strings"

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
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, g.config())
	})
	mux.HandleFunc("PUT /config", g.updateConfig)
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

// serveSessions reports the absorbed count and up to 100 sessions, newest first.
func (g *Gateway) serveSessions(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	sessions := make([]session, 0, len(g.sessions))
	for _, s := range g.sessions {
		sessions = append(sessions, *s)
	}
	absorbed := g.absorbed
	g.mu.Unlock()

	sort.Slice(sessions, func(i, j int) bool { return sessions[i].LastSeen.After(sessions[j].LastSeen) })
	if len(sessions) > maxSessions {
		sessions = sessions[:maxSessions]
	}
	writeJSON(w, http.StatusOK, struct {
		Absorbed int       `json:"absorbed"`
		Sessions []session `json:"sessions"`
	}{absorbed, sessions})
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
		Ladder     *Ladder     `json:"ladder"`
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
		g.cfg.Ladder = *body.Ladder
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
