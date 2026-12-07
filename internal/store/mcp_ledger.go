package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrAlreadyApplied reports that this diff is already in the ledger for this
// item. The fix is not applied twice; a caller asks for verification instead.
var ErrAlreadyApplied = errors.New("store: this fix was already applied")

// LedgerRow is one apply, or one verdict with no apply behind it (DiffHash "").
type LedgerRow struct {
	AppID       int64     `json:"appId"`
	ItemID      string    `json:"itemId"`
	DiffHash    string    `json:"diffHash"`
	Branch      string    `json:"branch"`
	Verdict     string    `json:"verdict"`
	AppliedAt   time.Time `json:"appliedAt"`
	VerifyCount int       `json:"verifyCount"`
}

// RecordApply writes the ledger row for an applied diff. A diff already recorded
// for this item returns ErrAlreadyApplied.
func (s *Store) RecordApply(ctx context.Context, appID int64, itemID, diffHash, branch string) error {
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO mcp_fix_ledger (app_id, item_id, diff_hash, branch, applied_at) VALUES (?, ?, ?, ?, ?)`,
		appID, itemID, diffHash, branch, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrAlreadyApplied
		}
		return fmt.Errorf("store: record apply: %w", err)
	}
	return nil
}

// LedgerFor lists the rows for one item, oldest first.
func (s *Store) LedgerFor(ctx context.Context, appID int64, itemID string) ([]LedgerRow, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT app_id, item_id, diff_hash, branch, applied_at, verdict, verify_count
		   FROM mcp_fix_ledger WHERE app_id = ? AND item_id = ? ORDER BY id`, appID, itemID)
	if err != nil {
		return nil, fmt.Errorf("store: read ledger: %w", err)
	}
	defer rows.Close()
	var out []LedgerRow
	for rows.Next() {
		r, err := scanLedger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LedgerForApp lists every row for one app, across items, oldest first.
func (s *Store) LedgerForApp(ctx context.Context, appID int64) ([]LedgerRow, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT app_id, item_id, diff_hash, branch, applied_at, verdict, verify_count
		   FROM mcp_fix_ledger WHERE app_id = ? ORDER BY id`, appID)
	if err != nil {
		return nil, fmt.Errorf("store: read app ledger: %w", err)
	}
	defer rows.Close()
	var out []LedgerRow
	for rows.Next() {
		r, err := scanLedger(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordVerdict stores a verification's answer on the newest row for the item
// and counts the attempt. With no row yet, it writes one with no diff hash.
func (s *Store) RecordVerdict(ctx context.Context, appID int64, itemID, verdict string) (LedgerRow, error) {
	if strings.TrimSpace(verdict) == "" {
		return LedgerRow{}, errors.New("store: verdict is required")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return LedgerRow{}, fmt.Errorf("store: begin verdict: %w", err)
	}
	defer tx.Rollback()

	var newest int64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM mcp_fix_ledger WHERE app_id = ? AND item_id = ? ORDER BY id DESC LIMIT 1`,
		appID, itemID).Scan(&newest)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx,
			`INSERT INTO mcp_fix_ledger (app_id, item_id, diff_hash, branch, applied_at, verdict, verify_count)
			 VALUES (?, ?, '', '', ?, ?, 1)`,
			appID, itemID, time.Now().UTC().Format(time.RFC3339), verdict)
	case err != nil:
		return LedgerRow{}, fmt.Errorf("store: read ledger: %w", err)
	default:
		_, err = tx.ExecContext(ctx,
			`UPDATE mcp_fix_ledger SET verdict = ?, verify_count = verify_count + 1 WHERE id = ?`,
			verdict, newest)
	}
	if err != nil {
		return LedgerRow{}, fmt.Errorf("store: record verdict: %w", err)
	}

	row, err := scanLedger(tx.QueryRowContext(ctx,
		`SELECT app_id, item_id, diff_hash, branch, applied_at, verdict, verify_count
		   FROM mcp_fix_ledger WHERE app_id = ? AND item_id = ? ORDER BY id DESC LIMIT 1`,
		appID, itemID))
	if err != nil {
		return LedgerRow{}, err
	}
	if err := tx.Commit(); err != nil {
		return LedgerRow{}, fmt.Errorf("store: commit verdict: %w", err)
	}
	return row, nil
}

// scanLedger reads one row in the column order every ledger query uses.
func scanLedger(sc interface{ Scan(...any) error }) (LedgerRow, error) {
	var (
		r         LedgerRow
		appliedAt string
	)
	if err := sc.Scan(&r.AppID, &r.ItemID, &r.DiffHash, &r.Branch, &appliedAt, &r.Verdict, &r.VerifyCount); err != nil {
		return LedgerRow{}, fmt.Errorf("store: scan ledger: %w", err)
	}
	t, err := time.Parse(time.RFC3339, appliedAt)
	if err != nil {
		return LedgerRow{}, fmt.Errorf("store: ledger time: %w", err)
	}
	r.AppliedAt = t
	return r, nil
}
