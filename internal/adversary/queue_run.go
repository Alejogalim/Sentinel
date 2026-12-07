package adversary

// The queue-driven run: what replaces the fixed pipeline.
//
// The old shape was seven stages in a row. It had one property that looked like
// a design and was actually a limitation: a stage could not send work back. When
// the exploit checks found an object route the crawler had missed, nothing could
// re-run the surface checks on it, and when an authz test needed a second
// identity the flow stage had already finished.
//
// This file turns each check into a lead. A lead is one hypothesis with an
// owner, a priority, a budget line and a terminal state, and any check can file
// one. The run then drains the queue: claim the best lead, do the work, close it
// with the reason a person will read. A follow-up lead created mid-run is just
// another row, which is the whole point.
//
// Three rules keep the queue honest:
//
//   - Operator-owned storage. State that belongs to a check lives in an
//     operatorState, and only that check's operator may write it, so an agent
//     cannot quietly widen the run's stored data outside its own pass.
//   - Dedupe by hypothesis. Two leads for the same route and parameter are one
//     row; a team of agents filing the same IDOR twice is one finding, not two.
//   - Every lead closes. Reported, ruled out, no issue, or exhausted: a run may
//     not end with a lead still open, because an open lead is a promise nobody
//     kept.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// checkRun is one unit the queue can dispatch. It is deliberately a plain
// function over the sim: the checks were already written that way, and wrapping
// them must not require rewriting them.
type checkRun struct {
	// Operator is the roster member who owns this work.
	Operator string
	// Class is the kind of hypothesis, used for dedupe and for routing a
	// follow-up back to an owner.
	Class string
	Title string
	// Priority: lower runs first. Authz and injection outrank presentation.
	Priority int
	// Depth is the shallowest mode that can run this check.
	Depth int
	// Run does the work. It must be safe to call once per run.
	Run func(ctx context.Context)
	// Why, when set, is asked before dispatch: a check that has nothing to do
	// answers false and the lead closes as "no issue" instead of being run.
	Why func() (bool, string)
}

// checkRoster is every check the engine can dispatch, in dispatch order. The
// order is a default, not a contract: the queue re-sorts by priority, and a
// follow-up can run an earlier check again.
func (s *sim) checkRoster() []checkRun {
	return []checkRun{
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 10,
			Title: "Exercise the input surface for injection",
			Run:   s.probe,
			Why: func() (bool, string) {
				if s.inputCount() == 0 {
					return false, "no input was found to exercise"
				}
				return true, ""
			},
		},
		{
			Operator: OpCartographer, Class: ClassAuthz, Priority: 8,
			Title: "Build the authorization matrix",
			Run:   s.cartographer,
			Why: func() (bool, string) {
				if len(s.identities) == 0 {
					return false, "no identity was available"
				}
				return true, ""
			},
		},
		{
			Operator: OpFlow, Class: ClassAuthz, Priority: 5,
			Title: "Discover a login and acquire identities",
			Run:   s.flow,
			Why: func() (bool, string) {
				if s.opts.Auth.Value != "" {
					return true, ""
				}
				if s.pageBodies == nil || len(s.pageBodies) == 0 {
					return false, "no page was crawled to look for a login"
				}
				return true, ""
			},
		},
		{
			Operator: OpProfiler, Class: ClassConfig, Priority: 20,
			Title: "Read the response surface (headers, cookies, banner, TLS)",
			Run:   s.surface,
		},
		// One lead per exploitation hypothesis, not one lead for the batch. A
		// single "run the exploitation checks" lead was both a lie to the report
		// (twelve probes, one credit) and the reason the last probes never ran:
		// the per-lead cap is a ceiling on one hypothesis, and a batch of twelve
		// is not one.
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 22, Depth: 1,
			Title: "Forced browsing for unlinked routes",
			Run:   s.leadForcedBrowsing,
		},
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 23, Depth: 1,
			Title: "Object enumeration across identifiers",
			Run:   s.leadObjectEnumeration,
		},
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 24, Depth: 1,
			Title: "Server-side request forgery via a user-supplied URL",
			Run:   s.leadSSRF,
		},
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 25, Depth: 1,
			Title: "Boolean blind SQL injection",
			Run:   s.leadBlindSQL,
		},
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 26, Depth: 1,
			Title: "Host header trust",
			Run:   s.leadHostHeader,
		},
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 27, Depth: 1,
			Title: "CRLF injection in a request line",
			Run:   s.leadCRLF,
		},
		{
			Operator: OpFlow, Class: ClassAuthz, Priority: 28, Depth: 1,
			Title: "JWT signing and claim handling",
			Run:   s.leadJWT,
		},
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 29, Depth: 1,
			Title: "GraphQL introspection and depth",
			Run:   s.leadGraphQL,
		},
		{
			Operator: OpBreaker, Class: ClassInjection, Priority: 30, Depth: 1,
			Title: "Anti-CSRF coverage on state-changing forms",
			Run:   s.leadCSRF,
		},
		{
			Operator: OpScout, Class: ClassSurface, Priority: 31, Depth: 1,
			Title: "API description documents (OpenAPI, Swagger)",
			Run:   s.leadOpenAPI,
		},
		{
			// Breaker has the largest share, the throttle probe is a handful of
			// requests, and a password-guessing finding is worth more than the
			// presentation checks that would otherwise spend the room.
			Operator: OpBreaker, Class: ClassInjection, Priority: 9,
			Title: "Throttle and lockout on the credential route",
			Run:   s.runThrottle,
			Why: func() (bool, string) {
				if len(s.throttleCandidates()) == 0 {
					return false, "no login or input route to probe"
				}
				return true, ""
			},
		},
	}
}

// leadCost is how many requests a lead expects to spend. A fixed list of paths is
// one number; the probe and object checks are bounded by what discovery found.
func (s *sim) leadCost(c checkRun) int {
	switch c.Title {
	case "Forced browsing for unlinked routes":
		return 40 // the full path list, plus the two signature probes
	case "Boolean blind SQL injection":
		return 30 // two exchanges per candidate, several candidates
	case "Object enumeration across identifiers":
		return 24
	}
	return 12
}

// inputCount is how many distinct parameters the probe stage could exercise. It
// is what lets the injection lead close as "no issue" on an app with no inputs
// instead of spending a request budget finding that out again.
func (s *sim) inputCount() int {
	n := 0
	for _, params := range s.endpoints {
		n += len(params)
	}
	return n
}

// leadOf converts a check into a store-shaped lead spec.
func (c checkRun) leadOf() LeadSpec {
	return LeadSpec{
		Class:    c.Class,
		Operator: c.Operator,
		Title:    c.Title,
		Priority: c.Priority,
	}
}

// queueRun drains the roster through a real queue.
//
// In-process it uses the in-memory queue (queueLocal) so the engine has no
// storage dependency; when run.go passes a persistent queue, the same loop
// writes to the store. The loop is identical either way, which is what makes the
// resume path testable without a database.
func (s *sim) queueRun(ctx context.Context, q leadQueue) {
	if q == nil {
		q = newLocalQueue(s.checkRoster())
	}
	s.queue = q

	// Discovery files the first wave. Each check becomes one lead, and a check
	// with nothing to do never enters the queue at all.
	for _, c := range s.checkRoster() {
		if c.Depth > s.depth {
			continue
		}
		q.File(c.leadOf())
	}

	s.step(OpScout, "The queue is open",
		fmt.Sprintf("%d lead(s) filed, each owned by one operator", q.Len()), 0)

	// The drain loop. It ends when the queue is empty, not after a fixed number of
	// rounds: a round count is a cap on the roster, and a roster that grows (or a
	// follow-up chain) would silently leave work unfiled. The request budget is
	// the real bound, and it closes a lead as exhausted rather than dropping it.
	for {
		if s.requests >= s.max {
			s.note("queue: the run's request budget is spent, so the remaining leads are reported as unfinished")
			break
		}
		if ctx.Err() != nil {
			s.note("queue: the run was stopped with leads still open: " + ctx.Err().Error())
			break
		}
		lead, ok := q.Claim()
		if !ok {
			break
		}
		check, ok := q.Lookup(lead.Class, lead.Title)
		if !ok {
			// A lead with no check is a bug in the roster, and it must be loud: a
			// silently dropped lead is work the report claims was done.
			q.Close(lead, LeadRuledOut, "no check is registered for this lead")
			s.note("queue: dropped a lead with no registered check: " + lead.Class + "/" + lead.Title)
			continue
		}
		if cErr := s.scopeAllows(ctx, check); cErr != nil {
			q.Close(lead, LeadRuledOut, cErr.Error())
			s.leadRows = append(s.leadRows, LeadRowOf(lead, LeadRuledOut, cErr.Error()))
			continue
		}
		// A check with nothing to look at says so now, when the earlier leads have
		// already produced what it needs. Asked any earlier, "no identity yet"
		// would rule out the authz matrix on every run.
		if check.Why != nil {
			if ok, why := check.Why(); !ok {
				q.Close(lead, LeadNoIssue, "nothing to do: "+why)
				s.leadRows = append(s.leadRows, LeadRowOf(lead, LeadNoIssue, "nothing to do: "+why))
				s.step(check.Operator, "Skipped: "+check.Title, "nothing to do: "+why, 0)
				continue
			}
		}
		// An operator with nothing left cannot do the work, and dispatching it
		// anyway spends the other operators' room on a check that will close as
		// "budget_exhausted" - which reads like the app defeated it. Close it as
		// unaffordable, and say whose budget ran out.
		if s.ledger != nil && s.ledger.RemainingFor(check.Operator) == 0 {
			q.Close(lead, LeadBudgetExhaust, fmt.Sprintf("%s had no budget left when this lead came up", check.Operator))
			s.leadRows = append(s.leadRows, LeadRowOf(lead, LeadBudgetExhaust, "not dispatched: its owner had no budget left"))
			continue
		}

		before := len(s.findings)
		// A lead declares what it will spend, and the ledger's per-lead guardrail
		// follows. A one-size cap is how forced browsing stopped at 12 of its 27
		// paths and reported a smaller surface than it tested.
		if s.ledger != nil && s.ledger.perLead != nil {
			s.ledger.perLead[lead.ID] = s.leadCost(check)
		}
		restore := s.runAs(check.Operator, lead.ID)
		started := time.Now()
		check.Run(ctx)
		restore()

		status := LeadReported
		reason := fmt.Sprintf("%d finding(s)", len(s.findings)-before)
		if reason == "0 finding(s)" {
			status = LeadNoIssue
			reason = "the check found nothing to report"
		}
		if s.budgetExhausted(check.Operator) {
			status = LeadBudgetExhaust
			reason = "the lead ran out of its operator's budget"
		}
		q.Close(lead, status, reason)
		s.leadRows = append(s.leadRows, LeadRowOf(lead, status, reason))
		s.step(check.Operator, "Closed: "+check.Title,
			fmt.Sprintf("%s in %s; %s", status, time.Since(started).Round(time.Millisecond), reason),
			len(s.findings)-before)
	}

	// A lead that never ran still belongs in the report: "unfinished" is an
	// honest state, and leaving it out is how a run looks complete when it is not.
	for _, lead := range q.Remaining() {
		s.leadRows = append(s.leadRows, LeadRowOf(lead, "unfinished", "the run ended before this lead was dispatched"))
	}

	open := q.Open()
	if open > 0 {
		s.note(fmt.Sprintf("queue: %d lead(s) did not finish; the report lists them as unfinished", open))
	}
	s.coverage = append(s.coverage, CoverageItem{
		Kind: "queue", State: "exercised",
		Detail: fmt.Sprintf("%d lead(s) drained", q.Done()),
	})
}

// scopeAllows re-checks the run's scope before a lead is dispatched, so a
// follow-up filed by one agent cannot reach further than the run was allowed to
// go.
func (s *sim) scopeAllows(ctx context.Context, c checkRun) error {
	if c.Depth > s.depth {
		return fmt.Errorf("this check needs deep mode and the run is standard")
	}
	return ctx.Err()
}

// budgetExhausted reports whether an operator has nothing left to spend, which
// is a different outcome from "found nothing".
func (s *sim) budgetExhausted(op string) bool {
	if s.ledger == nil {
		return s.requests >= s.max
	}
	return s.ledger.SpentBy(op) >= s.ledger.CapFor(op)
}

// LeadSpec is the store's lead shape, mirrored here so the engine can file work
// without importing the store. The wire fields are identical on purpose: the
// persistent queue writes them straight through.
type LeadSpec struct {
	Class    string
	Operator string
	Title    string
	Priority int
}

// QueuedLead is a lead as the queue holds it.
type QueuedLead struct {
	ID       int64
	Class    string
	Operator string
	Title    string
	Priority int
	Filed    int
}

// leadQueue is the seam between the engine and a real lead store.
type leadQueue interface {
	File(spec LeadSpec)
	Claim() (QueuedLead, bool)
	Close(lead QueuedLead, status, reason string)
	Lookup(class, title string) (checkRun, bool)
	Len() int
	Open() int
	Done() int
	// Remaining is what the queue still holds, for a report that must say so.
	Remaining() []QueuedLead
}

// localQueue is the in-memory implementation. It exists so the engine's control
// flow is testable without SQLite, and it is what a standard run uses by
// default; the persistent queue is the same interface over store.Store.
type localQueue struct {
	checks  map[string]checkRun
	pending []QueuedLead
	closed  map[int64]string
	next    int64
	filed   map[string]bool
}

func newLocalQueue(roster []checkRun) *localQueue {
	q := &localQueue{checks: map[string]checkRun{}, closed: map[int64]string{}, filed: map[string]bool{}}
	for _, c := range roster {
		q.checks[c.Class+"\x00"+c.Title] = c
	}
	return q
}

func (q *localQueue) File(spec LeadSpec) {
	key := spec.Class + "\x00" + spec.Title
	if q.filed[key] {
		return // dedupe by hypothesis
	}
	q.filed[key] = true
	q.next++
	q.pending = append(q.pending, QueuedLead{
		ID: q.next, Class: spec.Class, Operator: spec.Operator,
		Title: spec.Title, Priority: spec.Priority, Filed: len(q.pending),
	})
	sort.SliceStable(q.pending, func(i, j int) bool {
		if q.pending[i].Priority != q.pending[j].Priority {
			return q.pending[i].Priority < q.pending[j].Priority
		}
		return q.pending[i].Filed < q.pending[j].Filed
	})
}

func (q *localQueue) Claim() (QueuedLead, bool) {
	if len(q.pending) == 0 {
		return QueuedLead{}, false
	}
	lead := q.pending[0]
	q.pending = q.pending[1:]
	return lead, true
}

func (q *localQueue) Close(lead QueuedLead, status, reason string) {
	q.closed[lead.ID] = status + ": " + reason
}

func (q *localQueue) Lookup(class, title string) (checkRun, bool) {
	c, ok := q.checks[class+"\x00"+title]
	return c, ok
}

func (q *localQueue) Len() int  { return len(q.pending) }
func (q *localQueue) Open() int { return len(q.pending) }
func (q *localQueue) Done() int { return len(q.closed) }

// Remaining is what the queue still holds, for a report that must say so.
func (q *localQueue) Remaining() []QueuedLead {
	return append([]QueuedLead{}, q.pending...)
}

// The lead states the loop uses. They match the store's values exactly: the
// persistent queue writes these strings and the screen reads them.
const (
	LeadReported      = "reported"
	LeadNoIssue       = "no_issue"
	LeadRuledOut      = "ruled_out"
	LeadBudgetExhaust = "budget_exhausted"
)

// leadClasses names the hypothesis families, so the roster and the store agree
// on what a class is.
const (
	ClassInjection = "injection"
	ClassAuthz     = "authz"
	ClassConfig    = "config"
	ClassSurface   = "surface"
)

// titleOf trims a check title for a report line: the queue's reason column is
// narrow and the operator's name is already in the row.
func titleOf(c checkRun) string {
	if i := strings.Index(c.Title, " ("); i > 0 {
		return c.Title[:i]
	}
	return c.Title
}
