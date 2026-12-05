// Package store is the shared SQLite store: schema, migrations and queries.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationsDir is where the embedded migration files live.
const migrationsDir = "migrations"

// Store wraps the Sentinel SQLite database.
type Store struct{ DB *sql.DB }

// DefaultPath is $SENTINEL_DB if set, else $XDG_DATA_HOME/sentinel/sentinel.db (fallback ~/.local/share/sentinel/sentinel.db).
func DefaultPath() string {
	if p := os.Getenv("SENTINEL_DB"); p != "" {
		return p
	}
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return filepath.Join(".local", "share", "sentinel", "sentinel.db")
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "sentinel", "sentinel.db")
}

// Open creates parent dirs, opens the DB with WAL + foreign_keys + busy_timeout(5000), and applies pending migrations.
// path ":memory:" must work (tests).
func Open(path string) (*Store, error) {
	if path == "" {
		path = DefaultPath()
	}
	memory := path == ":memory:"
	if !memory {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("store: create data dir: %w", err)
		}
	}

	dsn := path + "?_busy_timeout=5000&_foreign_keys=on&_journal_mode=WAL"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	if memory {
		// A private in-memory database lives in one connection.
		db.SetMaxOpenConns(1)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{DB: db}, nil
}

// Close closes the underlying database.
func (s *Store) Close() error {
	return s.DB.Close()
}

// migrate applies embedded migrations in filename order, one transaction each,
// and records progress in PRAGMA user_version (the number of applied files).
func migrate(db *sql.DB) error {
	names, err := migrationNames()
	if err != nil {
		return err
	}

	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("store: read user_version: %w", err)
	}

	for i, name := range names {
		if i < version {
			continue
		}
		body, err := migrations.ReadFile(migrationsDir + "/" + name)
		if err != nil {
			return fmt.Errorf("store: read migration %s: %w", name, err)
		}
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("store: begin %s: %w", name, err)
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: apply %s: %w", name, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: record %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit %s: %w", name, err)
		}
	}
	return nil
}

// migrationNames lists the embedded .sql files in filename order.
func migrationNames() ([]string, error) {
	entries, err := fs.ReadDir(migrations, migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("store: list migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

// App is a protected app (web folder/URL or desktop build).
type App struct {
	ID      int64     `json:"id"`
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`           // "web" | "desktop"
	Root    string    `json:"root,omitempty"` // local folder
	URL     string    `json:"url,omitempty"`
	Created time.Time `json:"created"`
}

// CreateApp inserts a and returns it with ID and Created filled in; Name is required, Kind must be web|desktop.
func (s *Store) CreateApp(ctx context.Context, a App) (App, error) {
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" {
		return App{}, errors.New("store: app name required")
	}
	if a.Kind != "web" && a.Kind != "desktop" {
		return App{}, fmt.Errorf("store: app kind must be web or desktop, got %q", a.Kind)
	}
	a.Created = time.Now().UTC().Truncate(time.Second)

	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO apps (name, kind, root, url, created) VALUES (?, ?, ?, ?, ?)`,
		a.Name, a.Kind, a.Root, a.URL, formatTime(a.Created))
	if err != nil {
		return App{}, fmt.Errorf("store: create app: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return App{}, fmt.Errorf("store: create app id: %w", err)
	}
	a.ID = id
	return a, nil
}

// ListApps returns every app ordered by ID; the slice is empty, never nil.
func (s *Store) ListApps(ctx context.Context) ([]App, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, name, kind, COALESCE(root, ''), COALESCE(url, ''), created FROM apps ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: list apps: %w", err)
	}
	defer rows.Close()

	apps := []App{}
	for rows.Next() {
		var (
			a       App
			created string
		)
		if err := rows.Scan(&a.ID, &a.Name, &a.Kind, &a.Root, &a.URL, &created); err != nil {
			return nil, fmt.Errorf("store: scan app: %w", err)
		}
		if a.Created, err = time.Parse(time.RFC3339, created); err != nil {
			return nil, fmt.Errorf("store: parse app %d time: %w", a.ID, err)
		}
		apps = append(apps, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list apps: %w", err)
	}
	return apps, nil
}

// WitnessRecord is one stored witness bundle: what an app was, when, and the
// TSA/Rekor proof that it was that way at that time.
type WitnessRecord struct {
	ID      int64     `json:"id"`
	AppID   int64     `json:"appId"`
	Digest  string    `json:"digest"`
	Bundle  []byte    `json:"bundle"`
	Created time.Time `json:"created"`
}

// SaveWitness stores bundleJSON (the <app>.witness.json bytes) for appID and
// returns the new row id. The bundle is kept verbatim so it verifies later even
// if the in-memory struct changes shape.
func (s *Store) SaveWitness(ctx context.Context, appID int64, digest string, bundleJSON []byte) (int64, error) {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return 0, errors.New("store: witness digest required")
	}
	if len(bundleJSON) == 0 {
		return 0, errors.New("store: witness bundle required")
	}

	created := time.Now().UTC().Truncate(time.Second)
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO witness (app_id, digest, bundle, created) VALUES (?, ?, ?, ?)`,
		appID, digest, string(bundleJSON), formatTime(created))
	if err != nil {
		return 0, fmt.Errorf("store: save witness: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: save witness id: %w", err)
	}
	return id, nil
}

// ListWitness returns appID's bundles newest first; the slice is empty, never
// nil, so an app that was never witnessed is not an error.
func (s *Store) ListWitness(ctx context.Context, appID int64) ([]WitnessRecord, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, digest, bundle, created FROM witness WHERE app_id = ? ORDER BY created DESC, id DESC`,
		appID)
	if err != nil {
		return nil, fmt.Errorf("store: list witness: %w", err)
	}
	defer rows.Close()

	records := []WitnessRecord{}
	for rows.Next() {
		var (
			r       WitnessRecord
			created string
		)
		if err := rows.Scan(&r.ID, &r.AppID, &r.Digest, &r.Bundle, &created); err != nil {
			return nil, fmt.Errorf("store: scan witness: %w", err)
		}
		if r.Created, err = time.Parse(time.RFC3339, created); err != nil {
			return nil, fmt.Errorf("store: parse witness %d time: %w", r.ID, err)
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list witness: %w", err)
	}
	return records, nil
}

// formatTime renders t as RFC3339 UTC, the schema's timestamp form.
func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
