package maze

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// SessionHeader is how Perimeter tells Maze which session a request belongs to.
// Perimeter's signed cookie (SessionCookie, from the L1 plan) is the fallback for
// plain HTTP tests and for the hosted deployment where headers are rewritten.
const (
	SessionHeader = "X-Sentinel-Session"
	SessionCookie = "snt_s"
)

// SessionStore maps sessions to the response level Perimeter has assigned them.
// It is in-memory on purpose: levels are short-lived, and the store is what
// Perimeter (and later the hosted gateway) writes while Maze reads.
type SessionStore struct {
	mu       sync.RWMutex
	sessions map[string]sessionRecord
}

type sessionRecord struct {
	level int
	path  string
}

// Sessions returns an empty in-memory store.
func Sessions() *SessionStore { return newSessionStore() }

func newSessionStore() *SessionStore {
	return &SessionStore{sessions: map[string]sessionRecord{}}
}

// Set records that session is at level, last seen on path. The path is kept for
// correlation with Perimeter's event stream (which path first escalated a
// session); the level is what the middleware acts on. An empty session is ignored:
// anonymous requests are humans by definition.
func (st *SessionStore) Set(path, session string, level int) {
	if session == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions == nil {
		st.sessions = map[string]sessionRecord{}
	}
	st.sessions[session] = sessionRecord{level: level, path: path}
}

// Level returns the session's level, or 0 for a session nobody has flagged. That
// default is the safety rule: unknown means human, so unknown means real content.
func (st *SessionStore) Level(session string) int {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.sessions[session].level
}

// Path returns where the session was last seen, or "" when it is unknown.
func (st *SessionStore) Path(session string) string {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.sessions[session].path
}

// Stats is the counter snapshot the Vantage Monitor screen reads. There is
// deliberately no tarpit delay or tarpit counter here: Maze stays fast and
// honest, and slowing an agent down is Perimeter's ladder step 3.
type Stats struct {
	Requests    int         `json:"requests"`
	ByLevel     map[int]int `json:"by_level"`
	DecoyHits   int         `json:"decoy_hits"`
	CanaryHits  int         `json:"canary_hits"`
	HonestFiles int         `json:"honest_files"`
}

// Server is the reference Maze policy: honest files for everyone, decoys only for
// sessions Perimeter has already flagged. Set Bundle before serving, or swap it
// with SetBundle when a new signed bundle lands at rotation.
type Server struct {
	Bundle Bundle

	mu    sync.Mutex
	store *SessionStore
	stats Stats
}

// Sessions returns the server's store. The zero Server is usable: the store is
// created on first use.
func (s *Server) Sessions() *SessionStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		s.store = newSessionStore()
	}
	return s.store
}

// SetBundle swaps in a freshly loaded, verified bundle under the lock. Reading
// the exported Bundle field directly is only safe before serving starts.
func (s *Server) SetBundle(b Bundle) {
	s.mu.Lock()
	s.Bundle = b
	s.mu.Unlock()
}

func (s *Server) bundle() Bundle {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Bundle
}

// Stats returns a snapshot; the ByLevel map is copied so callers cannot race with
// the request path.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.stats
	out.ByLevel = make(map[int]int, len(s.stats.ByLevel))
	for level, n := range s.stats.ByLevel {
		out.ByLevel[level] = n
	}
	return out
}

func (s *Server) observe(level int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Requests++
	if s.stats.ByLevel == nil {
		s.stats.ByLevel = map[int]int{}
	}
	s.stats.ByLevel[level]++
}

func (s *Server) observeDecoy(d Decoy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.DecoyHits++
	if d.Canary != "" {
		s.stats.CanaryHits++
	}
}

func (s *Server) observeHonest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.HonestFiles++
}

// Handler wraps the real app. It is plain HTTP middleware: no sniffing, no hidden
// markup, no accessibility tricks. A human (or an unflagged crawler) always sees
// whatever next serves, including on decoy routes; only level >= 1 gets a decoy.
func (s *Server) Handler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := s.bundle()
		session := sessionFrom(r)
		level := s.Sessions().Level(session)
		s.observe(level)

		// The honest tier is not a trap: every session gets it, at every level.
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if body, ok := honestFile(b.Files, r.URL.Path); ok {
				s.observeHonest()
				writeContent(w, r, body, "text/plain; charset=utf-8")
				return
			}
		}

		if level >= 1 {
			if d, ok := findDecoy(b.Decoys, r.URL.Path); ok {
				s.observeDecoy(d)
				writeContent(w, r, d.Body, decoyContentType(d.Kind))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// sessionFrom reads the header first, then Perimeter's signed cookie. Empty means
// an unknown session, which Level treats as 0.
func sessionFrom(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get(SessionHeader)); v != "" {
		return v
	}
	if c, err := r.Cookie(SessionCookie); err == nil {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

// honestFile looks up an honest-tier file by request path. Map lookup means a
// traversal path simply misses instead of escaping a directory.
func honestFile(files map[string]string, path string) (string, bool) {
	name := strings.TrimPrefix(path, "/")
	if name == "" || strings.Contains(name, "..") {
		return "", false
	}
	body, ok := files[name]
	return body, ok
}

// findDecoy matches a decoy route exactly, ignoring a trailing slash. Query
// strings are already outside r.URL.Path.
func findDecoy(decoys []Decoy, path string) (Decoy, bool) {
	want := cleanPath(path)
	for _, d := range decoys {
		if cleanPath(d.Route) == want {
			return d, true
		}
	}
	return Decoy{}, false
}

func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

func decoyContentType(kind string) string {
	switch kind {
	case DecoyEndpoint, DecoyRow:
		return "application/json; charset=utf-8"
	case DecoyPage:
		return "text/html; charset=utf-8"
	default:
		return "text/plain; charset=utf-8"
	}
}

// writeContent sets an explicit type (never sniffed) and keeps decoys out of
// caches, so a browser that later hosts a human request cannot replay them.
func writeContent(w http.ResponseWriter, r *http.Request, body, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, body)
}
