package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Evidence is what proved a finding: the two exchanges whose difference is the
// proof, and one command that reproduces them.
//
// It exists because "the scanner says so" is not a finding. A developer who
// reads a report needs to see the baseline beside the payload, and a Verifier
// needs something it can actually re-run. A finding without this row is
// tentative, and tentative never reaches the fix plan.
type Evidence struct {
	ID          int64  `json:"id"`
	AppID       int64  `json:"appId"`
	RunID       int64  `json:"runId"`
	LeadID      int64  `json:"leadId,omitempty"`
	Fingerprint string `json:"fingerprint"`
	// Baseline is the benign exchange: what the app does when nothing is probed.
	Baseline string `json:"baseline"`
	// Payload is the same request with the probe in it.
	Payload string `json:"payload"`
	// Delta is the attributable difference, in one sentence a person can check.
	Delta string `json:"delta"`
	// Replay is how to reproduce it: a curl line, or the engine's own call.
	Replay string `json:"replay,omitempty"`
	// Replayed is set only by the Verifier. An agent may claim; only a replay
	// proves.
	Replayed bool   `json:"replayed"`
	Verdict  string `json:"verdict,omitempty"` // proven | firm | tentative
	// VerifierNote is why the Verifier agreed, or what it could not reproduce.
	VerifierNote string    `json:"verifierNote,omitempty"`
	Created      time.Time `json:"created"`
}

// Confidence tiers. The tier gates everything downstream: only proven findings
// reach the fix plan, and only a replay upgrades a claim to proven.
const (
	TierProven    = "proven"
	TierFirm      = "firm"
	TierTentative = "tentative"
)

// SaveEvidence records the proof for one finding of a run.
func (s *Store) SaveEvidence(ctx context.Context, e Evidence) (int64, error) {
	if e.AppID == 0 || e.RunID == 0 {
		return 0, InvalidError("store: evidence needs an app and a run")
	}
	if strings.TrimSpace(e.Fingerprint) == "" {
		return 0, InvalidError("store: evidence needs a fingerprint")
	}
	if strings.TrimSpace(e.Delta) == "" {
		return 0, InvalidError("store: evidence needs a delta: two exchanges with no difference prove nothing")
	}
	if e.Verdict == "" {
		// A claim starts as firm at best: proven is earned by a replay.
		e.Verdict = TierFirm
	}
	switch e.Verdict {
	case TierProven, TierFirm, TierTentative:
	default:
		return 0, InvalidError("store: verdict must be proven, firm or tentative")
	}
	if e.Created.IsZero() {
		e.Created = time.Now().UTC()
	}
	var leadID any
	if e.LeadID > 0 {
		leadID = e.LeadID
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO evidence (app_id, run_id, lead_id, fingerprint, baseline, payload, delta, replay,
		                       replayed, verdict, verifier_note, created)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.AppID, e.RunID, leadID, e.Fingerprint, e.Baseline, e.Payload, e.Delta, e.Replay,
		boolInt(e.Replayed), e.Verdict, e.VerifierNote, formatTime(e.Created))
	if err != nil {
		return 0, fmt.Errorf("store: save evidence: %w", err)
	}
	return res.LastInsertId()
}

// EvidenceFor returns every evidence row of a run, worst-first is not a thing
// here: the caller decides. It is keyed by fingerprint so a report can join.
func (s *Store) EvidenceFor(ctx context.Context, runID int64) (map[string]Evidence, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, run_id, COALESCE(lead_id, 0), fingerprint, baseline, payload, delta, replay,
		        replayed, verdict, COALESCE(verifier_note, ''), created
		 FROM evidence WHERE run_id = ? ORDER BY id`, runID)
	if err != nil {
		return nil, fmt.Errorf("store: evidence: %w", err)
	}
	defer rows.Close()
	out := map[string]Evidence{}
	for rows.Next() {
		e, err := scanEvidence(rows)
		if err != nil {
			return nil, err
		}
		// The newest row per fingerprint wins: a re-probe after a fix replaces the
		// old proof rather than fighting it.
		out[e.Fingerprint] = e
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: evidence: %w", err)
	}
	return out, nil
}

// SetVerdict records the Verifier's answer for one fingerprint of a run.
func (s *Store) SetVerdict(ctx context.Context, runID int64, fingerprint, verdict, note string, replayed bool) error {
	switch verdict {
	case TierProven, TierFirm, TierTentative:
	default:
		return InvalidError("store: verdict must be proven, firm or tentative")
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE evidence SET verdict = ?, verifier_note = ?, replayed = ?
		 WHERE id = (SELECT id FROM evidence WHERE run_id = ? AND fingerprint = ? ORDER BY id DESC LIMIT 1)`,
		verdict, strings.TrimSpace(note), boolInt(replayed), runID, strings.TrimSpace(fingerprint))
	if err != nil {
		return fmt.Errorf("store: set verdict: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: set verdict: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanEvidence(sc interface{ Scan(...any) error }) (Evidence, error) {
	var (
		e        Evidence
		replayed int
		created  string
	)
	err := sc.Scan(&e.ID, &e.AppID, &e.RunID, &e.LeadID, &e.Fingerprint, &e.Baseline, &e.Payload,
		&e.Delta, &e.Replay, &replayed, &e.Verdict, &e.VerifierNote, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, ErrNotFound
	}
	if err != nil {
		return Evidence{}, fmt.Errorf("store: scan evidence: %w", err)
	}
	e.Replayed = replayed != 0
	if e.Created, err = time.Parse(time.RFC3339, created); err != nil {
		return Evidence{}, fmt.Errorf("store: parse evidence %d: %w", e.ID, err)
	}
	return e, nil
}

// Coverage is the ledger: what the run reached and what it did not. Without it
// "14 findings" is indistinguishable from "14 findings because 300 routes were
// never looked at".
type Coverage struct {
	Kind   string `json:"kind"`  // route | param | identity | page | script
	State  string `json:"state"` // discovered | reached | exercised | skipped | denied | unreachable
	Detail string `json:"detail,omitempty"`
	Count  int    `json:"count"`
}

// Coverage states.
const (
	CovDiscovered  = "discovered"
	CovReached     = "reached"
	CovExercised   = "exercised"
	CovSkipped     = "skipped"
	CovDenied      = "denied"
	CovUnreachable = "unreachable"
)

// AddCoverage records ledger entries for a run.
func (s *Store) AddCoverage(ctx context.Context, appID, runID int64, items []Coverage) error {
	if len(items) == 0 {
		return nil
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: add coverage: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, c := range items {
		if strings.TrimSpace(c.Kind) == "" || strings.TrimSpace(c.State) == "" {
			return InvalidError("store: a coverage entry needs a kind and a state")
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO coverage (app_id, run_id, kind, state, detail, created) VALUES (?, ?, ?, ?, ?, ?)`,
			appID, runID, c.Kind, c.State, strings.TrimSpace(c.Detail), now); err != nil {
			return fmt.Errorf("store: add coverage %s/%s: %w", c.Kind, c.State, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: add coverage: %w", err)
	}
	return nil
}

// CoverageFor tallies a run's ledger by kind and state, sorted so the report is
// stable between runs.
func (s *Store) CoverageFor(ctx context.Context, runID int64) ([]Coverage, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT kind, state, COUNT(*) FROM coverage WHERE run_id = ? GROUP BY kind, state`, runID)
	if err != nil {
		return nil, fmt.Errorf("store: coverage: %w", err)
	}
	defer rows.Close()
	out := []Coverage{}
	for rows.Next() {
		var c Coverage
		if err := rows.Scan(&c.Kind, &c.State, &c.Count); err != nil {
			return nil, fmt.Errorf("store: scan coverage: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: coverage: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].State < out[j].State
	})
	return out, nil
}
