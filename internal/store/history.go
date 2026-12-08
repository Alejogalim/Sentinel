package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// ScanPoint is one stored Dragnet report reduced to the numbers the score trend
// shows. Score is the hardening number (100 = clean), as dragnet.Score computes it.
type ScanPoint struct {
	ScannedAt time.Time `json:"scannedAt"`
	Score     int       `json:"score"`
	Findings  int       `json:"findings"`
	Critical  int       `json:"critical"`
	High      int       `json:"high"`
	Medium    int       `json:"medium"`
	Low       int       `json:"low"`
}

const (
	defaultScanHistory = 30
	maxScanHistory     = 200
	// scanCollapseWindow is how close a report must be to the newest point, with
	// the same numbers, to count as the same scan (a verify rescan right after a
	// scan) rather than a new point on the trend.
	scanCollapseWindow = 2 * time.Second
)

// scanPointOf reduces a report to its history point. The score is recomputed from
// the findings, so the point cannot disagree with the report it came from.
func scanPointOf(rep dragnet.Report) ScanPoint {
	p := ScanPoint{ScannedAt: rep.ScannedAt, Score: dragnet.Score(rep.Findings), Findings: len(rep.Findings)}
	if p.ScannedAt.IsZero() {
		p.ScannedAt = time.Now()
	}
	for _, f := range rep.Findings {
		switch f.Severity {
		case dragnet.Critical:
			p.Critical++
		case dragnet.High:
			p.High++
		case dragnet.Medium:
			p.Medium++
		case dragnet.Low:
			p.Low++
		}
	}
	return p
}

// appendScan writes one history point for an app inside the caller's transaction,
// unless it repeats the newest point within scanCollapseWindow. It then keeps the
// newest maxScanHistory points for the app.
func appendScan(ctx context.Context, tx *sql.Tx, appID int64, p ScanPoint) error {
	var (
		last   ScanPoint
		lastAt string
	)
	err := tx.QueryRowContext(ctx,
		`SELECT scanned_at, score, findings, critical, high, medium, low
		   FROM dragnet_scans WHERE app_id = ? ORDER BY id DESC LIMIT 1`, appID).
		Scan(&lastAt, &last.Score, &last.Findings, &last.Critical, &last.High, &last.Medium, &last.Low)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return fmt.Errorf("store: read scan history: %w", err)
	default:
		at, err := time.Parse(time.RFC3339, lastAt)
		if err != nil {
			return fmt.Errorf("store: scan history time: %w", err)
		}
		if sameScanCounts(last, p) && absDuration(p.ScannedAt.Sub(at)) <= scanCollapseWindow {
			return nil
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO dragnet_scans (app_id, scanned_at, score, findings, critical, high, medium, low)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		appID, formatTime(p.ScannedAt), p.Score, p.Findings, p.Critical, p.High, p.Medium, p.Low); err != nil {
		return fmt.Errorf("store: record scan: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM dragnet_scans WHERE app_id = ? AND id NOT IN (
			SELECT id FROM dragnet_scans WHERE app_id = ? ORDER BY id DESC LIMIT ?)`,
		appID, appID, maxScanHistory); err != nil {
		return fmt.Errorf("store: trim scan history: %w", err)
	}
	return nil
}

// sameScanCounts reports whether two points carry the same score and finding counts.
func sameScanCounts(a, b ScanPoint) bool {
	return a.Score == b.Score && a.Findings == b.Findings && a.Critical == b.Critical &&
		a.High == b.High && a.Medium == b.Medium && a.Low == b.Low
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// ListScans returns an app's newest limit points, oldest first. A limit of 0 or
// less means the default (30); more than 200 is clamped to 200. The slice is
// empty, never nil.
func (s *Store) ListScans(ctx context.Context, appID int64, limit int) ([]ScanPoint, error) {
	switch {
	case limit <= 0:
		limit = defaultScanHistory
	case limit > maxScanHistory:
		limit = maxScanHistory
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, scanned_at, score, findings, critical, high, medium, low FROM (
			SELECT id, scanned_at, score, findings, critical, high, medium, low
			  FROM dragnet_scans WHERE app_id = ? ORDER BY id DESC LIMIT ?
		 ) ORDER BY id`, appID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list scans: %w", err)
	}
	defer rows.Close()

	out := []ScanPoint{}
	for rows.Next() {
		var (
			id     int64
			p      ScanPoint
			scanAt string
		)
		if err := rows.Scan(&id, &scanAt, &p.Score, &p.Findings, &p.Critical, &p.High, &p.Medium, &p.Low); err != nil {
			return nil, fmt.Errorf("store: scan history row: %w", err)
		}
		if p.ScannedAt, err = time.Parse(time.RFC3339, scanAt); err != nil {
			return nil, fmt.Errorf("store: scan history time: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
