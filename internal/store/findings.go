package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// SaveFindings replaces an app's findings with the ones from the latest scan.
// A scan is a snapshot of the app, so keeping older rows would mix a stale leak
// with a fresh report and make the score lie.
func (s *Store) SaveFindings(ctx context.Context, appID int64, findings []dragnet.Finding) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: save findings: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE app_id = ?`, appID); err != nil {
		return fmt.Errorf("store: clear findings for app %d: %w", appID, err)
	}
	now := formatTime(time.Now().UTC())
	for _, f := range findings {
		var url, file string
		if f.Location.URL != "" {
			url = f.Location.URL
		} else {
			file = f.Location.File
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO findings (id, app_id, severity, category, url, file, line, evidence, why, fix, autofix, created)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.ID, appID, string(f.Severity), string(f.Category),
			nullIfEmpty(url), nullIfEmpty(file), f.Location.Line,
			f.Evidence, f.Why, f.Fix, boolInt(f.Autofix), now,
		); err != nil {
			return fmt.Errorf("store: insert finding %s: %w", f.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit findings: %w", err)
	}
	return nil
}

// ListFindings returns an app's stored findings, worst first.
func (s *Store) ListFindings(ctx context.Context, appID int64) ([]dragnet.Finding, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, severity, category, url, file, line, evidence, why, fix, autofix
		 FROM findings WHERE app_id = ?
		 ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id`,
		appID)
	if err != nil {
		return nil, fmt.Errorf("store: list findings: %w", err)
	}
	defer rows.Close()

	out := []dragnet.Finding{}
	for rows.Next() {
		var (
			f        dragnet.Finding
			url, fil *string
			line     int
			autofix  int
		)
		if err := rows.Scan(&f.ID, &f.Severity, &f.Category, &url, &fil, &line, &f.Evidence, &f.Why, &f.Fix, &autofix); err != nil {
			return nil, fmt.Errorf("store: scan finding: %w", err)
		}
		f.Location.URL = deref(url)
		f.Location.File = deref(fil)
		f.Location.Line = line
		f.Autofix = autofix != 0
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeleteApp removes an app; findings, sessions, witness bundles and licences
// referencing it go with it (ON DELETE CASCADE).
func (s *Store) DeleteApp(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM apps WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete app: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete app: %w", err)
	}
	if n == 0 {
		return errors.New("store: app not found")
	}
	return nil
}

// UpdateApp changes an app's editable fields. Nil means "leave it alone", so a
// caller can correct one field without restating the others.
func (s *Store) UpdateApp(ctx context.Context, id int64, name, kind, root, url *string) (App, error) {
	app, err := s.getApp(ctx, id)
	if err != nil {
		return App{}, err
	}
	if name != nil {
		app.Name = *name
	}
	if kind != nil {
		app.Kind = *kind
	}
	if root != nil {
		app.Root = *root
	}
	if url != nil {
		app.URL = *url
	}
	app.Name = strings.TrimSpace(app.Name)
	if app.Name == "" {
		return App{}, errors.New("store: app name required")
	}
	if app.Kind != "web" && app.Kind != "desktop" {
		return App{}, fmt.Errorf("store: app kind must be web or desktop, got %q", app.Kind)
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE apps SET name = ?, kind = ?, root = ?, url = ? WHERE id = ?`,
		app.Name, app.Kind, app.Root, app.URL, id); err != nil {
		return App{}, fmt.Errorf("store: update app: %w", err)
	}
	return app, nil
}

func (s *Store) getApp(ctx context.Context, id int64) (App, error) {
	var (
		a       App
		created string
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, name, kind, COALESCE(root, ''), COALESCE(url, ''), created FROM apps WHERE id = ?`, id).
		Scan(&a.ID, &a.Name, &a.Kind, &a.Root, &a.URL, &created)
	if err != nil {
		return App{}, fmt.Errorf("store: get app %d: %w", id, err)
	}
	a.Created, _ = time.Parse(time.RFC3339, created)
	return a, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
