package perimeter

import (
	"sync"
	"time"
)

// activityMinutes is how many one-minute slots the request/outcome ring keeps:
// seven days, the widest window /activity answers.
const activityMinutes = 7 * 24 * 60

// activityWindow is one /activity span: how far back it reads, how wide each
// bucket is, and how many buckets it answers.
type activityWindow struct {
	label  string
	span   time.Duration
	bucket time.Duration
	count  int
}

// activityWindowFor maps the ?window= label to its bucket layout. 1h is sixty
// one-minute buckets, 24h is forty-eight half-hour buckets, 7d is fifty-six
// three-hour buckets.
func activityWindowFor(label string) activityWindow {
	switch label {
	case "1h":
		return activityWindow{label: "1h", span: time.Hour, bucket: time.Minute, count: 60}
	case "24h":
		return activityWindow{label: "24h", span: 24 * time.Hour, bucket: 30 * time.Minute, count: 48}
	case "7d":
		return activityWindow{label: "7d", span: 7 * 24 * time.Hour, bucket: 3 * time.Hour, count: 56}
	default:
		return activityWindow{label: "24h", span: 24 * time.Hour, bucket: 30 * time.Minute, count: 48}
	}
}

// activity is the gateway's rolling minute ring: what happened, when. It is
// display state only (never evidence), so it is not persisted.
type activity struct {
	mu          sync.Mutex
	slots       []actMinute
	lastRequest time.Time
}

// actMinute is one minute's counters.
type actMinute struct {
	minute   int64
	requests int
	records  int
	stopped  int
	marks    int
	attacks  int
}

// add applies f to now's minute slot, resetting it when the ring wrapped.
func (a *activity) add(now time.Time, f func(*actMinute)) {
	if a.slots == nil {
		a.slots = make([]actMinute, activityMinutes)
	}
	minute := now.Unix() / 60
	slot := &a.slots[minute%activityMinutes]
	if slot.minute != minute {
		*slot = actMinute{minute: minute}
	}
	f(slot)
}

// request counts one proxied request (or a request the gateway answered itself).
func (a *activity) request(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastRequest = now
	a.add(now, func(m *actMinute) { m.requests++ })
}

// records counts n data records delivered.
func (a *activity) records(now time.Time, n int) {
	if n <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.add(now, func(m *actMinute) { m.records += n })
}

// stopped counts one client stopped at a budget.
func (a *activity) stopped(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.add(now, func(m *actMinute) { m.stopped++ })
}

// marks counts one canary mark served.
func (a *activity) marks(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.add(now, func(m *actMinute) { m.marks++ })
}

// attacks counts one refused attack request.
func (a *activity) attacks(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.add(now, func(m *actMinute) { m.attacks++ })
}

// counts returns the counters of the last span, summed over the ring.
func (a *activity) counts(now time.Time, span time.Duration) (requests, records, stopped, marks, attacks int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.slots == nil {
		return 0, 0, 0, 0, 0
	}
	first := now.Add(-span).Unix() / 60
	last := now.Unix() / 60
	for minute := first; minute <= last; minute++ {
		m := &a.slots[minute%activityMinutes]
		if m.minute != minute {
			continue
		}
		requests += m.requests
		records += m.records
		stopped += m.stopped
		marks += m.marks
		attacks += m.attacks
	}
	return requests, records, stopped, marks, attacks
}

// lastRequestAt returns the newest request time, zero before the first one.
func (a *activity) lastRequestAt() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastRequest
}

// activityBucket is one answered /activity bucket.
type activityBucket struct {
	T        time.Time `json:"t"`
	Requests int       `json:"requests"`
	Records  int       `json:"records"`
	Stopped  int       `json:"stopped"`
	Marks    int       `json:"marks"`
	Attacks  int       `json:"attacks"`
}

// buckets aggregates the ring into the window's fixed buckets, oldest first.
func (a *activity) buckets(now time.Time, win activityWindow) []activityBucket {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]activityBucket, win.count)
	step := int64(win.bucket / time.Minute)
	if step < 1 {
		step = 1
	}
	// Align the newest bucket's start to its width, then walk back.
	last := now.Truncate(win.bucket)
	for i := range win.count {
		out[i].T = last.Add(-time.Duration(win.count-1-i) * win.bucket)
	}
	if a.slots == nil {
		return out
	}
	first := out[0].T.Unix() / 60
	end := last.Add(win.bucket).Unix() / 60
	for minute := first; minute < end; minute++ {
		m := &a.slots[minute%activityMinutes]
		if m.minute != minute {
			continue
		}
		idx := int((minute - first) / step)
		if idx < 0 || idx >= len(out) {
			continue
		}
		out[idx].Requests += m.requests
		out[idx].Records += m.records
		out[idx].Stopped += m.stopped
		out[idx].Marks += m.marks
		out[idx].Attacks += m.attacks
	}
	return out
}
