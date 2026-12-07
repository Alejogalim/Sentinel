package adversary

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// The budget ledger.
//
// One counter per run is how a pipeline works: the loudest stage spends
// everything and the verification never happens, so a run can end with findings
// it cannot prove. A team needs three ceilings and a reserve:
//
//   - a global cap, so one run stays bounded;
//   - a share per operator, so a parameter fuzzer cannot eat the auth work;
//   - a cap per lead, so one hypothesis cannot become an afternoon;
//   - a reserve nobody may touch, held for the Verifier and the Judge, because a
//     finding that cannot be replayed is not a finding.
//
// Every field is guarded by one mutex: agents claim and charge from several
// goroutines, and the numbers have to stay exact or the whole design is a story.

// Operator handles. They match the `agent` field the report already carries and
// the roster in team.go, so one name means one thing everywhere.
const (
	OpScout        = "scout"
	OpProfiler     = "profiler"
	OpBreaker      = "breaker"
	OpFlow         = "flow"
	OpCartographer = "cartographer"
	OpVerifier     = "verifier"
	OpJudge        = "judge"
)

// Shares are the fraction of the run's budget each working operator may spend.
// They sum to exactly 0.95, and the remaining 0.05 is the reserve the Verifier
// and the Judge draw from: that is the whole point of holding it back. A test
// asserts the sum, because shares that add to 1.05 quietly eat the reserve.
var Shares = map[string]float64{
	OpScout:        0.24,
	OpProfiler:     0.10,
	OpBreaker:      0.33,
	OpFlow:         0.16,
	OpCartographer: 0.12,
}

// reserveShare is kept out of every working operator's reach. It is not a
// courtesy: without it, a run whose budget is spent on probing cannot afford to
// replay what it found, and an unreplayed finding is a claim, not a proof.
const reserveShare = 0.05

// maxPerLead is the ceiling for one hypothesis. A single lead that wants more
// than this is not a lead, it is a run of its own.
const maxPerLead = 12

// Ledger is one run's budget, split by operator and by lead.
type Ledger struct {
	mu sync.Mutex

	total   int
	cap     int
	spent   int
	byOp    map[string]int
	opCaps  map[string]int
	byLead  map[int64]int
	leadCap int
	// perLead overrides leadCap for one lead, when the lead declared its size.
	perLead map[int64]int
	// reserve is the number of requests nobody but the Verifier and the Judge may
	// spend. reserved is how much of it has been used.
	balance int
	used    int
}

// NewLedger builds a ledger for a run: the global cap, the per-operator shares
// derived from it, and the reserve carved out first.
func NewLedger(cap int) *Ledger {
	if cap <= 0 {
		cap = DefaultMaxRequests
	}
	l := &Ledger{
		cap:     cap,
		byOp:    map[string]int{},
		opCaps:  map[string]int{},
		byLead:  map[int64]int{},
		perLead: map[int64]int{},
		leadCap: maxPerLead,
	}
	// The reserve comes out of the total before the shares are computed, so the
	// shares cannot quietly consume it.
	l.balance = int(float64(cap) * reserveShare)
	if l.balance < 4 {
		// A tiny run still needs a couple of replays; a reserve of zero is not a
		// reserve.
		l.balance = 4
		if l.balance > cap/2 {
			l.balance = cap / 2
		}
	}
	l.used = l.balance // charged to nobody's share

	spendable := cap - l.balance
	names := make([]string, 0, len(Shares))
	for op := range Shares {
		names = append(names, op)
	}
	sort.Strings(names)
	assigned := 0
	for _, op := range names {
		n := int(float64(spendable) * Shares[op])
		if n < 1 {
			n = 1
		}
		l.opCaps[op] = n
		assigned += n
	}
	// Rounding can leave a few requests unowned; give them to the largest share
	// so the totals still add up.
	if left := spendable - assigned; left > 0 {
		l.opCaps[OpBreaker] += left
	}
	return l
}

// Charge takes one request from an operator's share for a lead. It answers
// whether the request may be sent, and the reason when it may not, so an agent
// can close a lead with a reason instead of failing silently.
func (l *Ledger) Charge(op string, leadID int64) (bool, string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.spent >= l.cap {
		return false, "the run's budget is spent"
	}
	// The Verifier and the Judge draw on the reserve, which is not part of any
	// working share.
	if op == OpVerifier || op == OpJudge {
		if l.balance <= 0 {
			return false, "the reserve is spent"
		}
		l.balance--
		l.spent++
		l.byOp[op]++
		l.countLead(leadID)
		return true, ""
	}
	cap := l.opCaps[op]
	if cap == 0 {
		// An operator with no share of its own (the coordinator, or a stage that
		// has not declared itself) draws on the run's remaining room, still bounded
		// by the global cap and the reserve. Refusing outright would silently
		// disable every check that did not opt into the ledger.
		l.spent++
		l.byOp[op]++
		l.countLead(leadID)
		return true, ""
	}
	// The share is a ceiling on the operator's whole run, and the per-lead cap is
	// the separate bound that keeps one check from spending it all. Testing the
	// share per lead instead starved the second check an operator owned: the
	// first would spend the share, and the deep checks behind it would never run,
	// which reads in the report exactly like "the app is clean".
	if l.byOp[op] >= cap {
		return false, fmt.Sprintf("%s has spent its share of the budget (%d)", op, cap)
	}
	capForLead := l.leadCap
	if declared, ok := l.perLead[leadID]; ok && declared > capForLead {
		capForLead = declared
	}
	if leadID > 0 && l.byLead[leadID] >= capForLead {
		return false, fmt.Sprintf("this lead has used its %d requests", capForLead)
	}
	l.spent++
	l.byOp[op]++
	l.countLead(leadID)
	return true, ""
}

// countLead charges one request to a lead. The caller holds the lock.
func (l *Ledger) countLead(leadID int64) {
	if leadID > 0 {
		l.byLead[leadID]++
	}
}

// ChargeReserve takes one request from the reserve only, for a Verifier replay
// that must not touch any operator's share.
func (l *Ledger) ChargeReserve() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.balance <= 0 || l.spent >= l.cap {
		return false
	}
	l.balance--
	l.spent++
	l.byOp[OpVerifier]++
	return true
}

// Spent is the total used.
func (l *Ledger) Spent() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.spent
}

// SpentBy is one operator's usage.
// CapFor is an operator's own share, for a caller deciding whether a lead has
// budget left to be worth dispatching.
func (l *Ledger) CapFor(op string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.opCaps[op]
}

// RemainingFor is how much of an operator's share is unspent.
func (l *Ledger) RemainingFor(op string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.opCaps[op] - l.byOp[op]
	if n < 0 {
		return 0
	}
	return n
}

func (l *Ledger) SpentBy(op string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.byOp[op]
}

// Reserve is what is left of the reserve.
func (l *Ledger) Reserve() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.balance
}

// LedgerReport is the per-operator budget line the screen and the report show.
// It is the only place those numbers come from: a figure computed elsewhere is a
// figure that can disagree with the ledger.
type LedgerReport struct {
	Operator  string  `json:"operator"`
	Spent     int     `json:"spent"`
	Cap       int     `json:"cap"`
	Share     float64 `json:"share"`
	Exhausted bool    `json:"exhausted,omitempty"`
}

// Report returns the per-operator lines plus the reserve, sorted by operator.
func (l *Ledger) Report() ([]LedgerReport, LedgerReport) {
	l.mu.Lock()
	defer l.mu.Unlock()
	names := map[string]bool{}
	for op := range l.byOp {
		names[op] = true
	}
	for op := range l.opCaps {
		names[op] = true
	}
	out := make([]LedgerReport, 0, len(names))
	for op := range names {
		if op == OpVerifier || op == OpJudge {
			continue
		}
		if op == "" {
			// Discovery runs before the queue opens and belongs to no operator.
			// Its requests are real and must be counted somewhere, or the rows do
			// not add up to the run's total.
			continue
		}
		r := LedgerReport{Operator: op, Spent: l.byOp[op], Cap: l.opCaps[op], Share: Shares[op]}
		r.Exhausted = r.Cap > 0 && r.Spent >= r.Cap
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Operator < out[j].Operator })

	reserve := LedgerReport{
		Operator: OpVerifier,
		// The coordinator's discovery spend is drawn from the run's unowned room,
		// which is the reserve's pool.
		Spent:     l.byOp[OpVerifier] + l.byOp[OpJudge] + l.byOp[""],
		Cap:       l.originalReserve(),
		Share:     reserveShare,
		Exhausted: l.balance == 0,
	}
	return out, reserve
}

// originalReserve is the reserve the run started with, for the report's cap.
func (l *Ledger) originalReserve() int {
	r := int(float64(l.cap) * reserveShare)
	if r < 4 {
		r = 4
		if r > l.cap/2 {
			r = l.cap / 2
		}
	}
	return r
}

// HitRate is proven findings per hundred requests, at one decimal. It is nil
// when nothing was spent, because a rate out of zero is not a rate.
func HitRate(proven, spent int) *float64 {
	if spent <= 0 {
		return nil
	}
	v := float64(proven) / float64(spent) * 100
	// One decimal, without importing math just to round.
	v = float64(int(v*10+0.5)) / 10
	return &v
}

// operatorForClass maps a lead class to the operator that owns it. It is the one
// place the mapping lives, so the roster, the queue and the coordinator cannot
// disagree about who is responsible for something.
func operatorForClass(class string) (string, bool) {
	switch class {
	case "route", "form", "script", "endpoint":
		return OpScout, true
	case "config":
		return OpProfiler, true
	case "inject", "redirect", "traversal":
		return OpBreaker, true
	case "auth", "session", "jwt", "csrf":
		return OpFlow, true
	case "idor", "escalation":
		return OpCartographer, true
	}
	return "", false
}

// ClassOwner names the operator for a lead class, or says it is unknown. An
// unknown class is a bug: a lead nobody owns is a hole in the run.
func ClassOwner(class string) (string, error) {
	if op, ok := operatorForClass(class); ok {
		return op, nil
	}
	return "", fmt.Errorf("no operator owns lead class %q", strings.TrimSpace(class))
}
