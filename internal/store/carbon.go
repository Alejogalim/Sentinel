package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Carbon v2 storage. A plan, a measurement and a verification are stored as the
// JSON the HTTP layer returns, so this package never imports internal/carbon and
// a new field in a carbon type does not need a migration. The one value lifted
// out of the body is a measurement's commit: a verify compares against it, and
// the screen lays measurements out by it.
//
// carbon_plans is replaced on every scan (one plan per app); carbon_measurements
// and carbon_verifications append, so before and after sit next to each other.

// SaveCarbonPlan stores an app's hardening plan, replacing the previous one.
func (s *Store) SaveCarbonPlan(ctx context.Context, appID int64, plan []byte) error {
	if appID <= 0 {
		return InvalidError("store: carbon plan needs an app")
	}
	if len(plan) == 0 {
		return InvalidError("store: carbon plan is empty")
	}
	if _, err := s.DB.ExecContext(ctx,
		`INSERT INTO carbon_plans (app_id, plan, created) VALUES (?, ?, ?)
		 ON CONFLICT (app_id) DO UPDATE SET plan = excluded.plan, created = excluded.created`,
		appID, string(plan), formatTime(time.Now().UTC()),
	); err != nil {
		return fmt.Errorf("store: save carbon plan for app %d: %w", appID, err)
	}
	return nil
}

// CarbonPlan returns an app's stored plan, or ok=false when Scan has never run
// for it. A missing plan is not an error.
func (s *Store) CarbonPlan(ctx context.Context, appID int64) ([]byte, bool, error) {
	if appID <= 0 {
		return nil, false, InvalidError("store: carbon plan needs an app")
	}
	var body string
	err := s.DB.QueryRowContext(ctx,
		`SELECT plan FROM carbon_plans WHERE app_id = ?`, appID).Scan(&body)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("store: carbon plan for app %d: %w", appID, err)
	}
	return []byte(body), true, nil
}

// CarbonMeasurementRow is one stored measurement: the commit it was taken at
// and the body verbatim.
type CarbonMeasurementRow struct {
	ID      int64
	AppID   int64
	Commit  string
	Body    []byte
	Created time.Time
}

// SaveCarbonMeasurement appends one measurement and returns its id.
func (s *Store) SaveCarbonMeasurement(ctx context.Context, appID int64, commit string, body []byte) (int64, error) {
	if appID <= 0 {
		return 0, InvalidError("store: carbon measurement needs an app")
	}
	if len(body) == 0 {
		return 0, InvalidError("store: carbon measurement is empty")
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO carbon_measurements (app_id, commit_sha, body, created) VALUES (?, ?, ?, ?)`,
		appID, commit, string(body), formatTime(time.Now().UTC()))
	if err != nil {
		return 0, fmt.Errorf("store: save carbon measurement for app %d: %w", appID, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: carbon measurement id: %w", err)
	}
	return id, nil
}

// CarbonMeasurements returns an app's measurements, oldest first. limit <= 0
// means every row: a before/after pair must not be cut in half by a default.
func (s *Store) CarbonMeasurements(ctx context.Context, appID int64, limit int) ([]CarbonMeasurementRow, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, commit_sha, body, created
		 FROM carbon_measurements WHERE app_id = ? ORDER BY id ASC LIMIT ?`, appID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: carbon measurements for app %d: %w", appID, err)
	}
	defer rows.Close()

	out := []CarbonMeasurementRow{}
	for rows.Next() {
		var (
			row     CarbonMeasurementRow
			created string
		)
		if err := rows.Scan(&row.ID, &row.AppID, &row.Commit, &row.Body, &created); err != nil {
			return nil, fmt.Errorf("store: read carbon measurement: %w", err)
		}
		if t, perr := time.Parse(time.RFC3339, created); perr == nil {
			row.Created = t.UTC()
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: carbon measurements for app %d: %w", appID, err)
	}
	return out, nil
}

// SaveCarbonVerification appends one verification and returns its id. The
// previous runs stay: they are the record of what was already checked.
func (s *Store) SaveCarbonVerification(ctx context.Context, appID int64, body []byte) (int64, error) {
	if appID <= 0 {
		return 0, InvalidError("store: carbon verification needs an app")
	}
	if len(body) == 0 {
		return 0, InvalidError("store: carbon verification is empty")
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO carbon_verifications (app_id, body, created) VALUES (?, ?, ?)`,
		appID, string(body), formatTime(time.Now().UTC()))
	if err != nil {
		return 0, fmt.Errorf("store: save carbon verification for app %d: %w", appID, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: carbon verification id: %w", err)
	}
	return id, nil
}

// CarbonVerification returns the latest verification for an app, or ok=false
// when Verify has never run for it.
func (s *Store) CarbonVerification(ctx context.Context, appID int64) ([]byte, bool, error) {
	if appID <= 0 {
		return nil, false, InvalidError("store: carbon verification needs an app")
	}
	var body string
	err := s.DB.QueryRowContext(ctx,
		`SELECT body FROM carbon_verifications WHERE app_id = ? ORDER BY id DESC LIMIT 1`, appID).Scan(&body)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("store: carbon verification for app %d: %w", appID, err)
	}
	return []byte(body), true, nil
}
