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
// shows. Score is the hardening number (100 = clean, 0 when not measured) and
// Exposure the closable exposure (lower is better, nil when not measured). Model
// is the scoring model the point was taken with: 1 is the old count-based score
// (exposure nil, never backfilled), 2 the exposure model.
type ScanPoint struct {
	ScannedAt  time.Time `json:"scannedAt"`
	Model      int       `json:"model"`
	Score      int       `json:"score"`
	Exposure   *int      `json:"exposure"`
	Structural int       `json:"structural"`
	Rules      int       `json:"rules"`
	Files      int       `json:"files"`
	Findings   int       `json:"findings"`
	Critical   int       `json:"critical"`
	High       int       `json:"high"`
	Medium     int       `json:"medium"`
	Low        int       `json:"low"`
}

const (
	defaultScanHistory = 30
	maxScanHistory     = 200
	// scanCollapseWindow is how close a report must be to the newest point, with
	// the same numbers, to count as the same scan (a verify rescan right after a
	// scan) rather than a new point on the trend.
	scanCollapseWindow = 2 * time.Second
)

// scanPointOf reduces a report to its history point. The report is assessed first,
// so the point cannot disagree with the report it came from.
func scanPointOf(rep dragnet.Report) ScanPoint {
	rep = dragnet.Assess(rep)
	p := ScanPoint{
		ScannedAt:  rep.ScannedAt,
		Model:      rep.Model,
		Score:      rep.Score,
		Exposure:   rep.Exposure,
		Structural: rep.Structural,
		Rules:      rep.Coverage.Rules,
		Files:      rep.Coverage.Files,
		Findings:   len(rep.Findings),
	}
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

// scanRow is the scan target for a dragnet_scans row, in the column order the
// queries select it. Exposure is NULL for a point that measured nothing and for
// every model 1 point, so it is read through NullInt64 and set on the point.
type scanRow struct {
	at       string
	exposure sql.NullInt64
	p        ScanPoint
}

func (r *scanRow) dest() []any {
	return []any{&r.at, &r.p.Model, &r.p.Score, &r.exposure, &r.p.Structural, &r.p.Rules, &r.p.Files,
		&r.p.Findings, &r.p.Critical, &r.p.High, &r.p.Medium, &r.p.Low}
}

// point finishes a scanned row: the time is parsed and a NULL exposure stays nil.
func (r *scanRow) point() (ScanPoint, error) {
	p := r.p
	if r.exposure.Valid {
		v := int(r.exposure.Int64)
		p.Exposure = &v
	}
	t, err := time.Parse(time.RFC3339, r.at)
	if err != nil {
		return ScanPoint{}, fmt.Errorf("store: scan history time: %w", err)
	}
	p.ScannedAt = t
	return p, nil
}

// appendScan writes one history point for an app inside the caller's transaction,
// unless it repeats the newest point within scanCollapseWindow. It then keeps the
// newest maxScanHistory points for the app.
func appendScan(ctx context.Context, tx *sql.Tx, appID int64, p ScanPoint) error {
	var row scanRow
	err := tx.QueryRowContext(ctx,
		`SELECT scanned_at, model, score, exposure, structural, rules, files, findings, critical, high, medium, low
		   FROM dragnet_scans WHERE app_id = ? ORDER BY id DESC LIMIT 1`, appID).
		Scan(row.dest()...)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return fmt.Errorf("store: read scan history: %w", err)
	default:
		last, err := row.point()
		if err != nil {
			return err
		}
		if sameScanCounts(last, p) && absDuration(p.ScannedAt.Sub(last.ScannedAt)) <= scanCollapseWindow {
			return nil
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO dragnet_scans (app_id, scanned_at, model, score, exposure, structural, rules, files, findings, critical, high, medium, low)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		appID, formatTime(p.ScannedAt), p.Model, p.Score, nullIntPtr(p.Exposure), p.Structural, p.Rules, p.Files,
		p.Findings, p.Critical, p.High, p.Medium, p.Low); err != nil {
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

// sameScanCounts reports whether two points carry the same numbers.
func sameScanCounts(a, b ScanPoint) bool {
	return a.Model == b.Model && a.Score == b.Score && equalIntPtr(a.Exposure, b.Exposure) &&
		a.Structural == b.Structural && a.Rules == b.Rules && a.Files == b.Files &&
		a.Findings == b.Findings && a.Critical == b.Critical && a.High == b.High &&
		a.Medium == b.Medium && a.Low == b.Low
}

func equalIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func nullIntPtr(v *int) any {
	if v == nil {
		return nil
	}
	return *v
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
		`SELECT scanned_at, model, score, exposure, structural, rules, files, findings, critical, high, medium, low FROM (
			SELECT id, scanned_at, model, score, exposure, structural, rules, files, findings, critical, high, medium, low
			  FROM dragnet_scans WHERE app_id = ? ORDER BY id DESC LIMIT ?
		 ) ORDER BY id`, appID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list scans: %w", err)
	}
	defer rows.Close()

	out := []ScanPoint{}
	for rows.Next() {
		var row scanRow
		if err := rows.Scan(row.dest()...); err != nil {
			return nil, fmt.Errorf("store: scan history row: %w", err)
		}
		p, err := row.point()
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
