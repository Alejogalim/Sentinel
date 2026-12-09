package perimeter

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// Reputation is what the gateway remembers about clients it has already judged,
// so a restart, a deploy or a ten-minute idle window does not hand a known
// copier a clean slate.
//
// It is deliberately graduated. Recognising the same *session* is strongest;
// recognising the same address *and* the same user agent is strong; recognising
// only the address is weak, because addresses are shared by offices, mobile
// carriers and VPNs. So an address alone never earns more than level 1, and the
// stored level decays a step per quiet day and expires, so a wrong flag cannot
// condemn a network forever.
type Reputation struct {
	mu       sync.Mutex
	byID     map[string]ReputationEntry // session id
	byClient map[string]ReputationEntry // ipHash + user agent
	byAddr   map[string]ReputationEntry // ipHash alone
	allowed  map[string]time.Time       // ipHash → allowlist expiry

	maxAge time.Duration // entries older than this are forgotten
	decay  time.Duration // one level is forgiven per this much quiet time
}

// ReputationEntry is one remembered client. It is also the JSON shape the admin
// route reports, so an operator can see what is held and clear it.
type ReputationEntry struct {
	Session  string    `json:"session"`
	IPHash   string    `json:"ipHash,omitempty"`
	UA       string    `json:"ua,omitempty"`
	Level    int       `json:"level"`
	Risk     float64   `json:"risk,omitempty"`
	Records  int       `json:"records,omitempty"`
	Signals  []string  `json:"signals,omitempty"`
	LastSeen time.Time `json:"lastSeen"`
	// Decayed is the level this entry contributes today, after forgiveness.
	// Level is what was recorded; Decayed is what applies now.
	Decayed int `json:"decayed"`
}

// DefaultReputationAge and DefaultReputationDecay are the defaults the config
// carries: a week of memory, a level forgiven per day of silence.
const (
	DefaultReputationAge   = 7 * 24 * time.Hour
	DefaultReputationDecay = 24 * time.Hour
)

// NewReputation returns an empty memory. A non-positive age disables it (the
// gateway then behaves as it did before: every restart is a clean slate).
func NewReputation(maxAge, decay time.Duration) *Reputation {
	if decay <= 0 {
		decay = DefaultReputationDecay
	}
	return &Reputation{
		byID:     map[string]ReputationEntry{},
		byClient: map[string]ReputationEntry{},
		byAddr:   map[string]ReputationEntry{},
		allowed:  map[string]time.Time{},
		maxAge:   maxAge,
		decay:    decay,
	}
}

// Enabled reports whether memory is on at all.
func (r *Reputation) Enabled() bool { return r != nil && r.maxAge > 0 }

// clientKey joins the address hash and the user agent. It is the "same client"
// signal: both halves must be present, because either alone is too weak.
func clientKey(ipHash, ua string) string {
	ua = strings.ToLower(strings.TrimSpace(ua))
	if ipHash == "" || ua == "" {
		return ""
	}
	return ipHash + "|" + ua
}

// decayed applies forgiveness: one level per quiet decay period, floored at 0.
func (r *Reputation) decayed(e ReputationEntry, now time.Time) int {
	if e.Level <= 0 {
		return 0
	}
	quiet := now.Sub(e.LastSeen)
	if quiet <= 0 {
		return e.Level
	}
	steps := int(quiet / r.decay)
	level := e.Level - steps
	if level < 0 {
		level = 0
	}
	return level
}

func (r *Reputation) expired(e ReputationEntry, now time.Time) bool {
	return r.maxAge <= 0 || now.Sub(e.LastSeen) > r.maxAge
}

// Load seeds the memory from durable rows. Expired rows are skipped; duplicates
// keep the newest, so two sessions from one address do not fight over the slot.
func (r *Reputation) Load(entries []ReputationEntry, now time.Time) {
	if !r.Enabled() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range entries {
		if e.Session == "" || r.expired(e, now) || e.Level <= 0 {
			continue
		}
		r.rememberLocked(e)
	}
}

// Remember records what a session looks like now. It is called on the same
// schedule as the durable snapshot, so memory and disk agree.
func (r *Reputation) Remember(e ReputationEntry, now time.Time) {
	if !r.Enabled() || e.Session == "" || e.Level <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rememberLocked(e)
}

func (r *Reputation) rememberLocked(e ReputationEntry) {
	r.byID[e.Session] = e
	if k := clientKey(e.IPHash, e.UA); k != "" {
		if old, ok := r.byClient[k]; !ok || !e.LastSeen.Before(old.LastSeen) {
			r.byClient[k] = e
		}
	}
	if e.IPHash != "" {
		if old, ok := r.byAddr[e.IPHash]; !ok || !e.LastSeen.Before(old.LastSeen) {
			r.byAddr[e.IPHash] = e
		}
	}
}

// Floor is the level a returning client starts at, with the reason to show. A
// session match keeps its decayed level; the same address *and* user agent is
// worth at least level 2; the address alone is worth level 1 and no more.
// An allowlisted address is worth nothing at all.
func (r *Reputation) Floor(session, ipHash, ua string, now time.Time) (level int, reason string, signals []string) {
	if !r.Enabled() {
		return 0, "", nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if until, ok := r.allowed[ipHash]; ok && ipHash != "" {
		if now.Before(until) {
			return 0, "", nil
		}
		delete(r.allowed, ipHash)
	}
	if e, ok := r.byID[session]; ok && !r.expired(e, now) {
		if l := r.decayed(e, now); l > 0 {
			return l, "returning session: seen before at level " + itoa(e.Level), []string{"reputation"}
		}
	}
	if k := clientKey(ipHash, ua); k != "" {
		if e, ok := r.byClient[k]; ok && !r.expired(e, now) {
			// Forgiveness applies before the floor: a client that has been quiet
			// long enough is forgotten, not promoted back to level 2.
			if l := r.decayed(e, now); l > 0 {
				if l < 2 {
					l = 2
				}
				return l, "returning client: same address and client signature", []string{"reputation"}
			}
		}
	}
	if ipHash != "" {
		if e, ok := r.byAddr[ipHash]; ok && !r.expired(e, now) {
			if r.decayed(e, now) > 0 {
				return 1, "returning address: seen before, different client", []string{"reputation"}
			}
		}
	}
	return 0, "", nil
}

// Allow clears an address for the given duration and forgets what was held for
// it. It is the operator's "this one was a false positive" switch, and it must
// survive a restart, so the caller also clears the durable rows.
func (r *Reputation) Allow(ipHash string, until time.Time) {
	if r == nil || ipHash == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allowed[ipHash] = until
	delete(r.byAddr, ipHash)
	for k, e := range r.byClient {
		if e.IPHash == ipHash {
			delete(r.byClient, k)
		}
	}
	for k, e := range r.byID {
		if e.IPHash == ipHash {
			delete(r.byID, k)
		}
	}
}

// Forget erases what the memory holds about an address and, when ids are given,
// those sessions. It is what POST /forget calls: a false positive must stop
// costing the client its level as soon as the operator says so.
func (r *Reputation) Forget(ipHash string, sessions ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range sessions {
		delete(r.byID, id)
	}
	if ipHash != "" {
		delete(r.byAddr, ipHash)
		delete(r.allowed, ipHash)
		for k, e := range r.byClient {
			if e.IPHash == ipHash {
				delete(r.byClient, k)
			}
		}
		for k, e := range r.byID {
			if e.IPHash == ipHash {
				delete(r.byID, k)
			}
		}
	}
}

// Entries reports the memory, decayed and unexpired, newest first: what the
// admin route shows and what an operator reviews before allowing an address.
func (r *Reputation) Entries(now time.Time) []ReputationEntry {
	if r == nil {
		return []ReputationEntry{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []ReputationEntry{}
	for _, e := range r.byID {
		if r.expired(e, now) {
			continue
		}
		d := r.decayed(e, now)
		if d <= 0 {
			continue
		}
		e.Decayed = d
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// Len is how many sessions are remembered, for logs and tests.
func (r *Reputation) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byID)
}

// itoa is the smallest dependency-free integer formatter, kept here so the
// package needs no strconv just for a reason string.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
