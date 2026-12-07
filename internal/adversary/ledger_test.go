package adversary

import (
	"math"
	"sync"
	"testing"
)

func almost(a, b float64) bool { return math.Abs(a-b) < 0.001 }

// The reserve comes out of the total first, so the working shares cannot spend
// it. This is the property the whole design rests on: a run that used every
// working request still has room to replay what it found.
func TestLedgerReservesRoomForTheVerifier(t *testing.T) {
	l := NewLedger(100)
	if got := l.Reserve(); got != 5 {
		t.Fatalf("reserve = %d, want 5", got)
	}

	// Spend every working share.
	for op := range Shares {
		for l.SpentBy(op) < l.opCaps[op] {
			if ok, reason := l.Charge(op, 0); !ok {
				t.Fatalf("%s was refused before its cap: %s", op, reason)
			}
		}
	}
	if l.Reserve() != 5 {
		t.Errorf("the working shares spent the reserve: %d left", l.Reserve())
	}
	if ok, reason := l.Charge(OpVerifier, 0); !ok {
		t.Errorf("the Verifier was refused: %s", reason)
	}
	if l.Reserve() != 4 {
		t.Errorf("reserve = %d after one replay, want 4", l.Reserve())
	}
}

// A small run still gets a usable reserve, and never more than half the total.
func TestLedgerReserveForSmallRuns(t *testing.T) {
	for _, c := range []struct{ cap, want int }{
		{10, 4}, // the floor
		{100, 5},
		{4, 2}, // half, because a reserve bigger than the run is not a reserve
		{1, 0},
	} {
		l := NewLedger(c.cap)
		if got := l.Reserve(); got != c.want {
			t.Errorf("cap %d: reserve = %d, want %d", c.cap, got, c.want)
		}
	}
}

// An operator cannot spend past its share, and it is told why.
func TestLedgerPerOperatorShare(t *testing.T) {
	l := NewLedger(100)
	cap := l.opCaps[OpBreaker]
	if cap == 0 {
		t.Fatal("breaker has no share")
	}
	for i := 0; i < cap; i++ {
		if ok, _ := l.Charge(OpBreaker, 0); !ok {
			t.Fatalf("refused at %d of %d", i, cap)
		}
	}
	ok, reason := l.Charge(OpBreaker, 0)
	if ok {
		t.Fatal("breaker spent past its share")
	}
	if reason == "" {
		t.Error("no reason given: a refusal an agent cannot explain is a silent failure")
	}
	// Another operator is unaffected.
	if ok, reason := l.Charge(OpScout, 0); !ok {
		t.Errorf("scout was blocked by breaker's exhaustion: %s", reason)
	}
}

// Shares add up to the spendable total: no request is unowned by accident.
func TestLedgerSharesSumToTheSpendable(t *testing.T) {
	for _, cap := range []int{100, 220, 320, 80} {
		l := NewLedger(cap)
		sum := 0
		for op := range Shares {
			sum += l.opCaps[op]
		}
		spendable := cap - l.Reserve()
		if sum != spendable {
			t.Errorf("cap %d: shares sum to %d, spendable is %d", cap, sum, spendable)
		}
	}
}

// One lead cannot become an afternoon.
func TestLedgerPerLeadCap(t *testing.T) {
	l := NewLedger(320)
	const lead = 7
	for i := 0; i < maxPerLead; i++ {
		if ok, _ := l.Charge(OpBreaker, lead); !ok {
			t.Fatalf("refused at attempt %d", i)
		}
	}
	ok, reason := l.Charge(OpBreaker, lead)
	if ok {
		t.Fatal("a lead spent past its cap")
	}
	if reason == "" {
		t.Error("no reason for the lead refusal")
	}
	// Another lead is fresh.
	if ok, _ := l.Charge(OpBreaker, 8); !ok {
		t.Error("the per-lead cap leaked into a different lead")
	}
}

// The global cap still bounds everything, whatever the shares say.
func TestLedgerGlobalCap(t *testing.T) {
	l := NewLedger(50)
	spent := 0
	for _, op := range []string{OpScout, OpProfiler, OpBreaker, OpFlow, OpCartographer} {
		for {
			if ok, _ := l.Charge(op, 0); !ok {
				break
			}
			spent++
			if spent > 50 {
				t.Fatal("the ledger handed out more than its cap")
			}
		}
	}
	if spent != 50-l.Reserve()-0 {
		// Every working share is exhausted, so the total is cap minus what the
		// reserve holds.
		t.Errorf("spent %d, want %d", spent, 50-l.Reserve())
	}
}

// Parallel agents charging at once must not overspend, and the sum must be exact.
func TestLedgerUnderConcurrency(t *testing.T) {
	l := NewLedger(200)
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	ops := []string{OpScout, OpProfiler, OpBreaker, OpFlow, OpCartographer, OpVerifier}
	for _, op := range ops {
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(op string) {
				defer wg.Done()
				for {
					ok, _ := l.Charge(op, int64(len(op)))
					if !ok {
						return
					}
					mu.Lock()
					granted++
					mu.Unlock()
				}
			}(op)
		}
	}
	wg.Wait()
	if granted != l.Spent() {
		t.Errorf("granted %d, ledger says %d", granted, l.Spent())
	}
	if l.Spent() > 200 {
		t.Errorf("spent %d over a cap of 200", l.Spent())
	}
}

func TestLedgerReportIsTheOnlySource(t *testing.T) {
	l := NewLedger(100)
	l.Charge(OpScout, 1)
	l.Charge(OpScout, 2)
	l.Charge(OpBreaker, 3)
	l.ChargeReserve()

	lines, reserve := l.Report()
	byOp := map[string]LedgerReport{}
	for _, r := range lines {
		byOp[r.Operator] = r
	}
	if byOp[OpScout].Spent != 2 {
		t.Errorf("scout spent %d, want 2", byOp[OpScout].Spent)
	}
	if byOp[OpBreaker].Spent != 1 {
		t.Errorf("breaker spent %d, want 1", byOp[OpBreaker].Spent)
	}
	if reserve.Spent != 1 {
		t.Errorf("reserve line says %d spent, want 1", reserve.Spent)
	}
	if _, ok := byOp[OpVerifier]; ok {
		t.Error("the Verifier appears twice: as a working operator and as the reserve")
	}
	// Every working operator has a line, spent or not.
	for op := range Shares {
		if _, ok := byOp[op]; !ok {
			t.Errorf("%s has no budget line", op)
		}
	}
}

// A rate out of zero requests is not a rate.
func TestHitRate(t *testing.T) {
	if HitRate(3, 0) != nil {
		t.Error("a hit rate with no requests was invented")
	}
	got := HitRate(1, 8)
	if got == nil || !almost(*got, 12.5) {
		t.Errorf("HitRate(1,8) = %v, want 12.5", got)
	}
	if g := HitRate(0, 10); g == nil || *g != 0 {
		t.Errorf("HitRate(0,10) = %v, want 0", g)
	}
}

// Every lead class has exactly one owner, and an unknown class is an error rather
// than a lead nobody works.
func TestEveryClassHasAnOwner(t *testing.T) {
	classes := []string{"route", "form", "script", "endpoint", "config",
		"inject", "redirect", "traversal", "auth", "session", "jwt", "csrf",
		"idor", "escalation"}
	owners := map[string][]string{}
	for _, c := range classes {
		op, err := ClassOwner(c)
		if err != nil {
			t.Errorf("class %q has no owner: %v", c, err)
			continue
		}
		owners[op] = append(owners[op], c)
		if Shares[op] == 0 && op != OpVerifier && op != OpJudge {
			t.Errorf("class %q is owned by %q, which has no budget share", c, op)
		}
	}
	if len(owners) != 5 {
		t.Errorf("classes are owned by %d operators, want the 5 that claim leads", len(owners))
	}
	if _, err := ClassOwner("nonsense"); err == nil {
		t.Error("an unknown class was given an owner")
	}
}

// The report's reserve line must not drift from the ledger's own count.
func TestReserveLineMatchesTheLedger(t *testing.T) {
	l := NewLedger(100)
	l.ChargeReserve()
	l.ChargeReserve()
	_, reserve := l.Report()
	if reserve.Spent != 2 {
		t.Errorf("reserve line = %d, want 2", reserve.Spent)
	}
	if reserve.Cap != l.originalReserve() {
		t.Errorf("reserve cap = %d, want %d", reserve.Cap, l.originalReserve())
	}
}

// The shares must add up to exactly the spendable fraction: this is the bug that
// would let the working operators eat the reserve, and it is invisible until a
// run cannot replay its own findings.
func TestSharesSumToTheReserveAdjustedFraction(t *testing.T) {
	sum := 0.0
	for _, v := range Shares {
		sum += v
	}
	if !almost(sum, 1-reserveShare) {
		t.Errorf("shares sum to %.4f, want %.2f", sum, 1-reserveShare)
	}
}
