package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// LineupRecord is the row of a comparison: the summary the list needs, plus the
// report body. The body is stored verbatim, so the UI reads back exactly what
// the run produced and a change to the report shape needs no migration.
//
// The report's own id is the row id, so the stored JSON does not carry one; the
// loader fills it in.
type LineupRecord struct {
	AppID       int64
	SuspectURL  string
	SuspectRoot string
	Created     time.Time
	Similarity  float64
	Hits        int
	Body        []byte
}

// SaveLineupReport inserts rec and returns its id.
func (s *Store) SaveLineupReport(ctx context.Context, rec LineupRecord) (int64, error) {
	if rec.AppID == 0 {
		return 0, InvalidError("store: lineup report needs an app")
	}
	if len(rec.Body) == 0 {
		return 0, InvalidError("store: lineup report is empty")
	}
	if rec.Created.IsZero() {
		rec.Created = time.Now().UTC()
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO lineup_reports (app_id, suspect_url, suspect_root, created, similarity, hits, report)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.AppID, nullString(rec.SuspectURL), nullString(rec.SuspectRoot),
		formatTime(rec.Created), rec.Similarity, rec.Hits, string(rec.Body))
	if err != nil {
		return 0, fmt.Errorf("store: save lineup report: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: lineup report id: %w", err)
	}
	return id, nil
}

// LineupSummary is one row of the comparison list.
type LineupSummary struct {
	ID          int64
	AppID       int64
	SuspectURL  string
	SuspectRoot string
	Created     time.Time
	Similarity  float64
	Hits        int
}

// ListLineupReports returns an app's comparisons, newest first; the slice is
// empty, never nil.
func (s *Store) ListLineupReports(ctx context.Context, appID int64) ([]LineupSummary, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, COALESCE(suspect_url, ''), COALESCE(suspect_root, ''), created, similarity, hits
		 FROM lineup_reports WHERE app_id = ? ORDER BY created DESC, id DESC`, appID)
	if err != nil {
		return nil, fmt.Errorf("store: list lineup reports: %w", err)
	}
	defer rows.Close()

	out := []LineupSummary{}
	for rows.Next() {
		var (
			r       LineupSummary
			created string
		)
		if err := rows.Scan(&r.ID, &r.AppID, &r.SuspectURL, &r.SuspectRoot, &created, &r.Similarity, &r.Hits); err != nil {
			return nil, fmt.Errorf("store: scan lineup report: %w", err)
		}
		if r.Created, err = time.Parse(time.RFC3339, created); err != nil {
			return nil, fmt.Errorf("store: parse lineup report %d time: %w", r.ID, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list lineup reports: %w", err)
	}
	return out, nil
}

// LoadLineupReport returns one stored report body, or ErrNotFound.
func (s *Store) LoadLineupReport(ctx context.Context, id int64) ([]byte, error) {
	var body string
	err := s.DB.QueryRowContext(ctx, `SELECT report FROM lineup_reports WHERE id = ?`, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: load lineup report: %w", err)
	}
	return []byte(body), nil
}

// DeleteLineupReport removes one comparison. ErrNotFound means no such report.
func (s *Store) DeleteLineupReport(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM lineup_reports WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete lineup report: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete lineup report: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
