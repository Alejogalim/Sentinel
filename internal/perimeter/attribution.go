package perimeter

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"sort"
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
	Client    string
	FirstSeen time.Time
	LastSeen  time.Time
	Requests  int
	Risk      float64
	Level     int
	UA        string
	IP        string
	IPHash    string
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
	Client  string
	Kind    string
	Path    string
	Reason  string
	Risk    float64
	Level   int
}

// State kinds, as StateRecord.Kind reports them.
const (
	StateSession = "session"
	StateClient  = "client"
	StateAddress = "address"
)

// stateRetention bounds what a restart loads: state older than this is not
// worth restoring, and the client list never grows without a bound.
const stateRetention = 7 * 24 * time.Hour

// StateRecord is one piece of gateway state a restart must not forgive: a
// session's ladder and record count, a client's grouped row, or an address's
// rolling-day count and pin. It is deliberately flat so one sink method can
// carry all three.
type StateRecord struct {
	Kind            string
	ID              string
	Client          string
	IPHash          string
	UA              string
	Level           int
	Hard            bool
	Records         int
	Stopped         bool
	MarksServed     int
	HonestReads     int
	DecoysServed    int
	FlaggedSessions int
	Attacks         int
	Sessions        int
	Signals         []string
	RecordsSince    time.Time
	PinUntil        time.Time
	AllowedUntil    time.Time
	FirstSeen       time.Time
	LastSeen        time.Time
}

// ForgetTarget names what POST /forget erases from durable state.
type ForgetTarget struct {
	Client   string
	Sessions []string
	IPHash   string
	UA       string
}

// StateSink is the optional durable half of the gateway's own state. A Sink
// that does not implement it still receives attribution, but a restart then
// forgets what a client had taken.
type StateSink interface {
	SaveState(StateRecord) error
	ForgetState(ForgetTarget) error
}

// StateLoader is a StateSink that can hand back what it kept, so SetSink can
// restore it the moment the durable copy is installed at startup.
type StateLoader interface {
	LoadState(since time.Time) ([]StateRecord, error)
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
	// The durable state of a running gateway is restored as soon as the store is
	// installed, before the listeners start: a restart then meets a copier with
	// the level and the records it left at, not a clean slate.
	if loader, ok := s.(StateLoader); ok && s != nil {
		records, err := loader.LoadState(time.Now().Add(-stateRetention))
		if err != nil {
			sinkErrors.note("load state", err)
		} else if len(records) > 0 {
			g.RestoreState(records, time.Now())
		}
	}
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
	if g.sink == nil || s.selftest {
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
		Client:    s.client,
		FirstSeen: s.FirstSeen,
		LastSeen:  s.LastSeen,
		Requests:  s.Requests,
		Risk:      s.Risk,
		Level:     s.Level,
		UA:        s.UA,
		IP:        s.ip,
		IPHash:    g.hashIP(s.ip),
		Records:   s.recordCount(),
		Reason:    s.Reason,
		Signals:   signals,
	}
	// Memory and disk share the schedule: what is persisted is exactly what a
	// restart will remember, so the two can never disagree about a client.
	if g.rep != nil {
		g.rep.Remember(ReputationEntry{
			Session: rec.ID, IPHash: rec.IPHash, UA: rec.UA, Level: rec.Level,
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
	return g.rep.Floor(id, g.hashIP(facts.ip), facts.ua, now)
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

// stateSink returns the durable state half of the installed sink, when it has one.
func (g *Gateway) stateSink() StateSink {
	g.mu.Lock()
	sink := g.sink
	g.mu.Unlock()
	ss, _ := sink.(StateSink)
	return ss
}

// saveState writes one state record. Errors are reported and swallowed: losing
// the durable copy must never fail a request.
func (g *Gateway) saveState(rec StateRecord) {
	ss := g.stateSink()
	if ss == nil {
		return
	}
	if err := ss.SaveState(rec); err != nil {
		sinkErrors.note("state "+rec.ID, err)
	}
}

// forgetState erases what the durable copy held for one forget target.
func (g *Gateway) forgetState(t ForgetTarget) {
	ss := g.stateSink()
	if ss == nil {
		return
	}
	if err := ss.ForgetState(t); err != nil {
		sinkErrors.note("forget state "+t.Client, err)
	}
}

// saveStateFor persists the session, its client row and its address's day
// count when they changed (or every attributionEvery while busy). It runs after
// the response, so it sees the records this request delivered.
func (g *Gateway) saveStateFor(id string, now time.Time) {
	if g.stateSink() == nil {
		return
	}
	var recs []StateRecord
	g.mu.Lock()
	s := g.sessions[id]
	if s != nil && !s.selftest {
		records := s.recordCount()
		if s.stateAt.IsZero() || now.Sub(s.stateAt) >= attributionEvery ||
			records != s.stateRecords || s.Level != s.stateLevel || s.hard != s.stateHard {
			s.stateAt, s.stateRecords, s.stateLevel, s.stateHard = now, records, s.Level, s.hard
			recs = append(recs, StateRecord{
				Kind: StateSession, ID: s.ID, Client: s.client, IPHash: g.hashIP(s.ip), UA: s.UA,
				Level: s.Level, Hard: s.hard, Records: records,
				FirstSeen: s.FirstSeen, LastSeen: s.LastSeen,
			})
		}
		if c := g.clients[s.client]; c != nil {
			if c.stateAt.IsZero() || now.Sub(c.stateAt) >= attributionEvery ||
				c.Records != c.stateRecords || c.Level != c.stateLevel || c.Stopped != c.stateStopped ||
				c.HonestReads != c.stateHonest || c.DecoysServed != c.stateDecoys || c.FlaggedSessions != c.stateFlagged {
				c.stateAt, c.stateRecords, c.stateLevel, c.stateStopped = now, c.Records, c.Level, c.Stopped
				c.stateHonest, c.stateDecoys, c.stateFlagged = c.HonestReads, c.DecoysServed, c.FlaggedSessions
				recs = append(recs, clientStateRecord(c))
			}
		}
		if w := g.ipWindows[s.ip]; w != nil {
			if w.stateAt.IsZero() || now.Sub(w.stateAt) >= attributionEvery ||
				w.recordCount() != w.stateRecords || !w.pinUntil.Equal(w.statePin) {
				w.stateAt, w.stateRecords, w.statePin = now, w.recordCount(), w.pinUntil
				recs = append(recs, StateRecord{
					Kind: StateAddress, ID: g.hashIP(s.ip), IPHash: g.hashIP(s.ip),
					Records: w.recordsBase, RecordsSince: w.recordsSince,
					PinUntil: w.pinUntil, AllowedUntil: g.addrAllow[g.hashIP(s.ip)],
					LastSeen: w.last,
				})
			}
		}
	}
	g.mu.Unlock()
	for _, rec := range recs {
		g.saveState(rec)
	}
}

// clientStateRecord snapshots one client row for the store.
func clientStateRecord(c *clientState) StateRecord {
	signals := make([]string, 0, len(c.signals))
	for sig := range c.signals {
		signals = append(signals, sig)
	}
	sortStrings(signals)
	return StateRecord{
		Kind: StateClient, ID: c.ID, Client: c.ID, IPHash: c.IPHash, UA: c.UA,
		Level: c.Level, Records: c.Records, Stopped: c.Stopped,
		MarksServed: c.MarksServed, Attacks: c.Attacks, Sessions: c.Sessions,
		HonestReads: c.HonestReads, DecoysServed: c.DecoysServed, FlaggedSessions: c.FlaggedSessions,
		Signals: signals, AllowedUntil: c.AllowedUntil,
		FirstSeen: c.FirstSeen, LastSeen: c.LastSeen,
	}
}

// sortStrings sorts in place; the package imports sort already in gateway.go and
// clients.go, but a helper keeps this file's dependencies obvious.
func sortStrings(s []string) {
	sort.Strings(s)
}
