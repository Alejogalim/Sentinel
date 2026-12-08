package perimeter

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"sync"
	"time"
)

// attributionEvery is how often a session is copied to the sink while it is
// unchanged. A level change persists immediately: the ladder is what the
// evidence pack cites, so it must never lag behind the request that caused it.
const attributionEvery = 5 * time.Second

// SessionRecord is one client session as the store sees it. It is a plain
// struct, not a *session, because the gateway mutates its own copy under a lock
// and the sink must receive a snapshot: a pointer would let a late write observe
// state from a different request.
type SessionRecord struct {
	ID        string
	FirstSeen time.Time
	LastSeen  time.Time
	Requests  int
	Risk      float64
	Level     int
	UA        string
	IP        string
	IPHash    string
	TLSFP     string
	Records   int
	Reason    string
	Signals   []string
}

// EventRecord is one gateway event worth keeping: a decoy hit or a canary
// served. Ordinary request and score events stay on the SSE bus only; writing
// one row per request would turn a live counter into a write amplification
// problem and add nothing an evidence pack can use.
type EventRecord struct {
	TS      time.Time
	Session string
	Kind    string
	Path    string
	Reason  string
	Risk    float64
	Level   int
}

// Sink is where attribution goes to survive this process. The gateway never
// import something that talks to a database directly: the adapter lives in the
// command, so the detector stays testable with a nil sink and a fake one.
//
// Both methods may be called from request goroutines. An error is logged once
// per backoff window by the adapter; returning one here never fails a request.
type Sink interface {
	SaveSession(SessionRecord) error
	SaveEvent(EventRecord) error
}

// SetSink installs the durable copy. Nil disables it, which is what the tests
// use and what a standalone gateway run does when it has nowhere to write.
func (g *Gateway) SetSink(s Sink) {
	g.mu.Lock()
	g.sink = s
	g.mu.Unlock()
}

// SetReputation installs the memory of clients already judged. Nil (or a
// reputation whose age is zero) means what it always meant: a restart forgets.
func (g *Gateway) SetReputation(r *Reputation) {
	g.mu.Lock()
	g.rep = r
	g.mu.Unlock()
}

// HashIP is hashIP for callers outside the package: the command backfills the
// keyed hash for rows stored before the column existed, and it must use exactly
// the same derivation the gateway does or the two would never match.
func (g *Gateway) HashIP(ip string) string { return g.hashIP(ip) }

// hashIP is the keyed hash of an address that recognition uses once the raw
// value is gone. Keyed, not plain, so it cannot be brute-forced back from the
// whole IPv4 space, and truncated because 128 bits of it are plenty to
// distinguish one client from another.
func (g *Gateway) hashIP(ip string) string {
	if g == nil || g.keyer == nil || ip == "" {
		return ""
	}
	m := hmac.New(sha256.New, g.keyer.secret)
	_, _ = m.Write([]byte("ip|" + ip))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// sinkErrorLogger bounds the log noise from a broken sink: the first failure is
// reported, then at most one every half minute.
type sinkErrorLogger struct {
	mu   sync.Mutex
	last time.Time
}

func (l *sinkErrorLogger) note(what string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.last) < 30*time.Second {
		return
	}
	l.last = now
	log.Printf("perimeter: attribution: %s: %v (further errors suppressed for 30s)", what, err)
}

var sinkErrors sinkErrorLogger

// attributionLocked builds the record for s when it is due, and reports whether
// it should be written. The caller holds g.mu and writes the record after
// releasing it: a slow disk must not stall every other request.
func (g *Gateway) attributionLocked(s *session, now time.Time) (SessionRecord, bool) {
	if g.sink == nil {
		return SessionRecord{}, false
	}
	due := s.persistedAt.IsZero() || s.Level != s.persistedLevel || now.Sub(s.persistedAt) >= attributionEvery
	if !due {
		return SessionRecord{}, false
	}
	s.persistedAt = now
	s.persistedLevel = s.Level
	signals := append([]string(nil), s.Signals...)
	rec := SessionRecord{
		ID:        s.ID,
		FirstSeen: s.FirstSeen,
		LastSeen:  s.LastSeen,
		Requests:  s.Requests,
		Risk:      s.Risk,
		Level:     s.Level,
		UA:        s.UA,
		IP:        s.ip,
		IPHash:    g.hashIP(s.ip),
		TLSFP:     s.TLS,
		Records:   len(s.records),
		Reason:    s.Reason,
		Signals:   signals,
	}
	// Memory and disk share the schedule: what is persisted is exactly what a
	// restart will remember, so the two can never disagree about a client.
	if g.rep != nil {
		g.rep.Remember(ReputationEntry{
			Session: rec.ID, IPHash: rec.IPHash, UA: rec.UA, TLSFP: rec.TLSFP, Level: rec.Level,
			Risk: rec.Risk, Records: rec.Records, Signals: rec.Signals, LastSeen: rec.LastSeen,
		}, now)
	}
	return rec, true
}

// reputationFloor is what a new session starts at when we have met the client
// before. The caller holds g.mu.
func (g *Gateway) reputationFloor(id string, facts requestFacts, now time.Time) (int, string, []string) {
	if g.rep == nil {
		return 0, "", nil
	}
	return g.rep.Floor(id, g.hashIP(facts.ip), facts.ua, facts.tlsfp, now)
}

// saveSession writes one snapshot. Errors are reported and swallowed: the
// gateway's job is to answer the request, and a full disk must not become a
// failed page view.
func (g *Gateway) saveSession(rec SessionRecord) {
	g.mu.Lock()
	sink := g.sink
	g.mu.Unlock()
	if sink == nil {
		return
	}
	if err := sink.SaveSession(rec); err != nil {
		sinkErrors.note("session "+rec.ID, err)
	}
}

// saveEvent writes one event the same way.
func (g *Gateway) saveEvent(rec EventRecord) {
	g.mu.Lock()
	sink := g.sink
	g.mu.Unlock()
	if sink == nil {
		return
	}
	if err := sink.SaveEvent(rec); err != nil {
		sinkErrors.note("event "+rec.Session, err)
	}
}
