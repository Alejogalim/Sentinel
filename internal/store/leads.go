package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// The lead queue.
//
// A lead is one hypothesis worth spending requests on. Any agent creates one,
// exactly one agent claims it, and every lead ends in a terminal state or is
// named in the report as unfinished. That is what replaces the fixed pipeline:
// a stage could not go back, a lead can, because a later agent can create a
// follow-up lead with the context the earlier one lacked.
//
// Two properties matter more than the rest:
//
//   - A lead is unique per run by dedup_key, so forty copies of one hypothesis
//     are one row. Without it a swarm of agents files the same IDOR forty times.
//   - A claim is a lease with a deadline, not an in-process lock, so a run that
//     dies halfway resumes: the expired lease returns to the queue.

// Lead statuses. The four after "probing" are terminal; a run cannot finish while
// any lead is not.
const (
	LeadNew           = "new"
	LeadClaimed       = "claimed"
	LeadProbing       = "probing"
	LeadReported      = "reported"
	LeadRuledOut      = "ruled_out"
	LeadNoIssue       = "no_issue"
	LeadNeedsFollowUp = "needs_follow_up"
	LeadBudgetExhaust = "budget_exhausted"
)

// Lead is one unit of work on the queue.
type Lead struct {
	ID       int64  `json:"id"`
	AppID    int64  `json:"appId"`
	RunID    int64  `json:"runId"`
	Class    string `json:"class"`
	Operator string `json:"operator"`
	DedupKey string `json:"-"`
	Title    string `json:"title"`
	Target   string `json:"target,omitempty"`
	Method   string `json:"method,omitempty"`
	Param    string `json:"param,omitempty"`
	Identity string `json:"identity,omitempty"`
	Status   string `json:"status"`
	Priority int    `json:"priority"`
	Attempts int    `json:"attempts"`
	// LeaseUntil is when the claim expires and the lead returns to the queue.
	LeaseUntil *time.Time `json:"leaseUntil,omitempty"`
	Verdict    string     `json:"verdict,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	Created    time.Time  `json:"created"`
	Updated    time.Time  `json:"updated"`
}

// LeadSpec is what an agent hands over to create a lead. The dedup key is
// computed here, so two agents describing the same hypothesis the same way get
// one row and cannot disagree about how to spell it.
type LeadSpec struct {
	Class    string
	Operator string
	Title    string
	Target   string
	Method   string
	Param    string
	Identity string
	Priority int
	// Variant distinguishes two genuinely different probes of the same
	// class/route/param; empty is the default probe.
	Variant string
}

// DedupKey is the identity of a hypothesis: class, method, route, parameter,
// variant and identity. Two leads with the same key are the same work.
func (s LeadSpec) DedupKey() string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.ToLower(strings.TrimSpace(s.Class)),
		strings.ToUpper(strings.TrimSpace(s.Method)),
		strings.TrimSpace(s.Target),
		strings.TrimSpace(s.Param),
		strings.TrimSpace(s.Variant),
		strings.TrimSpace(s.Identity),
	}, "|")))
	return hex.EncodeToString(sum[:])
}

// IsTerminalLead reports whether a lead state is finished. A run cannot be done
// while any lead is not terminal, which is what makes "nothing found" a checkable
// claim instead of a hopeful one.
func IsTerminalLead(status string) bool {
	switch status {
	case LeadReported, LeadRuledOut, LeadNoIssue, LeadNeedsFollowUp, LeadBudgetExhaust:
		return true
	}
	return false
}

// AddLeads inserts specs, ignoring ones the run already has. It answers how many
// rows were actually new, which is what the coverage counter reports.
func (s *Store) AddLeads(ctx context.Context, appID, runID int64, specs []LeadSpec) (int, error) {
	if appID == 0 || runID == 0 {
		return 0, InvalidError("store: leads need an app and a run")
	}
	if len(specs) == 0 {
		return 0, nil
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: add leads: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	added := 0
	for _, sp := range specs {
		class := strings.TrimSpace(sp.Class)
		if class == "" {
			return 0, InvalidError("store: a lead needs a class")
		}
		op := strings.TrimSpace(sp.Operator)
		if op == "" {
			return 0, InvalidError("store: a lead needs an operator: an ownerless lead is a hole")
		}
		priority := sp.Priority
		if priority == 0 {
			priority = 50
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO leads (app_id, run_id, class, operator, dedup_key, title, target, method, param,
			                    identity, status, priority, created, updated)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (run_id, dedup_key) DO NOTHING`,
			appID, runID, class, op, sp.DedupKey(), strings.TrimSpace(sp.Title),
			strings.TrimSpace(sp.Target), strings.ToUpper(strings.TrimSpace(sp.Method)),
			strings.TrimSpace(sp.Param), strings.TrimSpace(sp.Identity), LeadNew, priority, now, now)
		if err != nil {
			return added, fmt.Errorf("store: add lead %q: %w", sp.Title, err)
		}
		if n, err := res.RowsAffected(); err == nil && n > 0 {
			added++
		}
	}
	if err := tx.Commit(); err != nil {
		return added, fmt.Errorf("store: add leads: %w", err)
	}
	return added, nil
}

// ClaimNext takes the best unclaimed lead for an operator and leases it. It
// answers ErrNotFound when the operator has nothing to do, which is how a worker
// loop ends.
//
// The claim is a single UPDATE ... RETURNING-style transaction: two agents
// polling at the same moment must not both walk away with the same lead.
func (s *Store) ClaimNext(ctx context.Context, runID int64, operator, class string, lease time.Duration) (Lead, error) {
	// Only an unset lease gets the default: a caller may legitimately ask for a
	// very short one, and a negative one is how a test (or a resumed run) says
	// "this claim is already stale".
	if lease == 0 {
		lease = 60 * time.Second
	}
	now := time.Now().UTC()
	nowText := formatTime(now)
	until := formatTime(now.Add(lease))

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Lead{}, fmt.Errorf("store: claim lead: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// A lead is claimable when it is new, or when it is a follow-up someone must
	// pick up, or when its lease expired (the agent that held it died). The
	// expiry comparison uses <= because timestamps are stored to the second: a
	// lease that ended this second is expired.
	q := `SELECT id FROM leads
	      WHERE run_id = ? AND operator = ?
	        AND (status IN (?, ?) OR (status IN (?, ?) AND lease_until IS NOT NULL AND lease_until <= ?))`
	args := []any{runID, operator, LeadNew, LeadNeedsFollowUp, LeadClaimed, LeadProbing, nowText}
	if class != "" {
		q += ` AND class = ?`
		args = append(args, class)
	}
	q += ` ORDER BY priority, id LIMIT 1`

	var id int64
	err = tx.QueryRowContext(ctx, q, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Lead{}, ErrNotFound
	}
	if err != nil {
		return Lead{}, fmt.Errorf("store: claim lead: %w", err)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE leads SET status = ?, lease_until = ?, attempts = attempts + 1, updated = ?
		 WHERE id = ?`,
		LeadProbing, until, nowText, id); err != nil {
		return Lead{}, fmt.Errorf("store: claim lead: %w", err)
	}
	lead, err := scanLead(tx.QueryRowContext(ctx, leadSelect+` WHERE id = ?`, id))
	if err != nil {
		return Lead{}, err
	}
	if err := tx.Commit(); err != nil {
		return Lead{}, fmt.Errorf("store: claim lead: %w", err)
	}
	return lead, nil
}

// CloseLead moves a lead to a terminal state and records why. A verdict of
// "reported" without a reason is refused: the report has to be able to say what
// was proved.
func (s *Store) CloseLead(ctx context.Context, id int64, status, verdict, reason string) error {
	if !IsTerminalLead(status) {
		return InvalidError("store: " + status + " is not a terminal lead state")
	}
	if status == LeadReported && strings.TrimSpace(verdict) == "" {
		return InvalidError("store: a reported lead needs a verdict saying what proved it")
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE leads SET status = ?, verdict = ?, reason = ?, lease_until = NULL, updated = ?
		 WHERE id = ?`,
		status, strings.TrimSpace(verdict), strings.TrimSpace(reason), formatTime(time.Now().UTC()), id)
	if err != nil {
		return fmt.Errorf("store: close lead: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: close lead: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ReleaseLead puts a claimed lead back as new, for a check that could not finish
// but is not out of budget (a flaky target, a transient failure).
func (s *Store) ReleaseLead(ctx context.Context, id int64) error {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE leads SET status = ?, lease_until = NULL, updated = ? WHERE id = ?`,
		LeadNew, formatTime(time.Now().UTC()), id); err != nil {
		return fmt.Errorf("store: release lead: %w", err)
	}
	return nil
}

// ListLeads returns a run's leads, optionally filtered by operator or status.
func (s *Store) ListLeads(ctx context.Context, runID int64, operator, status string) ([]Lead, error) {
	q := leadSelect + ` WHERE run_id = ?`
	args := []any{runID}
	if operator != "" {
		q += ` AND operator = ?`
		args = append(args, operator)
	}
	if status != "" {
		q += ` AND status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY priority, id`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list leads: %w", err)
	}
	defer rows.Close()
	out := []Lead{}
	for rows.Next() {
		l, err := scanLead(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list leads: %w", err)
	}
	return out, nil
}

// LeadCounts is the per-operator tally the team screen shows.
type LeadCounts struct {
	Operator string         `json:"operator"`
	Total    int            `json:"total"`
	ByStatus map[string]int `json:"byStatus"`
	Proven   int            `json:"proven"`
	Spent    int            `json:"requestsSpent"`
	HitRate  float64        `json:"hitRate"`
}

// CountLeadsByOperator is the one place those numbers come from. The screen may
// not compute them itself: a figure that does not match this query is a lie on a
// screen.
func (s *Store) CountLeadsByOperator(ctx context.Context, runID int64) ([]LeadCounts, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT operator, status, COUNT(*) FROM leads WHERE run_id = ? GROUP BY operator, status`, runID)
	if err != nil {
		return nil, fmt.Errorf("store: count leads: %w", err)
	}
	defer rows.Close()

	byOp := map[string]*LeadCounts{}
	for rows.Next() {
		var op, status string
		var n int
		if err := rows.Scan(&op, &status, &n); err != nil {
			return nil, fmt.Errorf("store: count leads: %w", err)
		}
		c, ok := byOp[op]
		if !ok {
			c = &LeadCounts{Operator: op, ByStatus: map[string]int{}}
			byOp[op] = c
		}
		c.ByStatus[status] += n
		c.Total += n
		if status == LeadReported {
			c.Proven += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: count leads: %w", err)
	}

	// Requests spent comes from the ledger in the engine, not from the queue: the
	// store cannot know it. The caller fills Spent and HitRate from the run's
	// budget report, and the UI test asserts the two agree.
	out := make([]LeadCounts, 0, len(byOp))
	for _, c := range byOp {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Operator < out[j].Operator })
	return out, nil
}

// OpenLeads counts the leads that keep a run from being finished.
func (s *Store) OpenLeads(ctx context.Context, runID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM leads WHERE run_id = ? AND status NOT IN (?, ?, ?, ?, ?)`,
		runID, LeadReported, LeadRuledOut, LeadNoIssue, LeadNeedsFollowUp, LeadBudgetExhaust).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: open leads: %w", err)
	}
	return n, nil
}

const leadSelect = `SELECT id, app_id, run_id, class, operator, dedup_key, title, COALESCE(target, ''),
	COALESCE(method, ''), COALESCE(param, ''), COALESCE(identity, ''), status, priority, attempts,
	lease_until, COALESCE(verdict, ''), COALESCE(reason, ''), created, updated FROM leads`

// scanLead reads one row from any scanner.
func scanLead(sc interface{ Scan(...any) error }) (Lead, error) {
	var (
		l              Lead
		lease          sql.NullString
		created, updat string
	)
	err := sc.Scan(&l.ID, &l.AppID, &l.RunID, &l.Class, &l.Operator, &l.DedupKey, &l.Title,
		&l.Target, &l.Method, &l.Param, &l.Identity, &l.Status, &l.Priority, &l.Attempts,
		&lease, &l.Verdict, &l.Reason, &created, &updat)
	if errors.Is(err, sql.ErrNoRows) {
		return Lead{}, ErrNotFound
	}
	if err != nil {
		return Lead{}, fmt.Errorf("store: scan lead: %w", err)
	}
	if l.Created, err = time.Parse(time.RFC3339, created); err != nil {
		return Lead{}, fmt.Errorf("store: parse lead %d created: %w", l.ID, err)
	}
	if l.Updated, err = time.Parse(time.RFC3339, updat); err != nil {
		return Lead{}, fmt.Errorf("store: parse lead %d updated: %w", l.ID, err)
	}
	if lease.Valid && lease.String != "" {
		at, err := time.Parse(time.RFC3339, lease.String)
		if err != nil {
			return Lead{}, fmt.Errorf("store: parse lead %d lease: %w", l.ID, err)
		}
		l.LeaseUntil = &at
	}
	return l, nil
}
