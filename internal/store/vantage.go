package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// VantageRecord is one stored attack simulation: the summary the run list needs
// plus the report body, which is stored verbatim.
type VantageRecord struct {
	ID       int64
	AppID    int64
	Target   string
	Kind     string
	Created  time.Time
	Score    int
	Findings int
	Body     []byte
}

// SaveVantageRun inserts rec and returns its id.
func (s *Store) SaveVantageRun(ctx context.Context, rec VantageRecord) (int64, error) {
	if rec.AppID == 0 {
		return 0, InvalidError("store: vantage run needs an app")
	}
	if len(rec.Body) == 0 {
		return 0, InvalidError("store: vantage run is empty")
	}
	if rec.Created.IsZero() {
		rec.Created = time.Now().UTC()
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO vantage_runs (app_id, target, kind, created, score, findings, report)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.AppID, rec.Target, rec.Kind, formatTime(rec.Created), rec.Score, rec.Findings, string(rec.Body))
	if err != nil {
		return 0, fmt.Errorf("store: save vantage run: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: vantage run id: %w", err)
	}
	return id, nil
}

// VantageSummary is one row of the run list; Body is omitted.
type VantageSummary struct {
	ID       int64     `json:"id"`
	AppID    int64     `json:"appId"`
	Target   string    `json:"target"`
	Kind     string    `json:"kind"`
	Created  time.Time `json:"created"`
	Score    int       `json:"score"`
	Findings int       `json:"findings"`
}

// ListVantageRuns returns an app's runs, newest first. limit <= 0 means 20; the
// slice is empty, never nil.
func (s *Store) ListVantageRuns(ctx context.Context, appID int64, limit int) ([]VantageSummary, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, target, kind, created, score, findings
		 FROM vantage_runs WHERE app_id = ? ORDER BY created DESC, id DESC LIMIT ?`,
		appID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list vantage runs: %w", err)
	}
	defer rows.Close()

	out := []VantageSummary{}
	for rows.Next() {
		var (
			r       VantageSummary
			created string
		)
		if err := rows.Scan(&r.ID, &r.AppID, &r.Target, &r.Kind, &created, &r.Score, &r.Findings); err != nil {
			return nil, fmt.Errorf("store: scan vantage run: %w", err)
		}
		if r.Created, err = time.Parse(time.RFC3339, created); err != nil {
			return nil, fmt.Errorf("store: parse vantage run %d time: %w", r.ID, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list vantage runs: %w", err)
	}
	return out, nil
}

// LoadVantageRun returns one stored run, or ErrNotFound.
func (s *Store) LoadVantageRun(ctx context.Context, id int64) (VantageRecord, error) {
	var (
		rec     VantageRecord
		created string
		body    string
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, app_id, target, kind, created, score, findings, report
		 FROM vantage_runs WHERE id = ?`, id).
		Scan(&rec.ID, &rec.AppID, &rec.Target, &rec.Kind, &created, &rec.Score, &rec.Findings, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return VantageRecord{}, ErrNotFound
	}
	if err != nil {
		return VantageRecord{}, fmt.Errorf("store: load vantage run: %w", err)
	}
	if rec.Created, err = time.Parse(time.RFC3339, created); err != nil {
		return VantageRecord{}, fmt.Errorf("store: parse vantage run %d time: %w", rec.ID, err)
	}
	rec.Body = []byte(body)
	return rec, nil
}
