// Package store is the shared SQLite store: schema, migrations and queries.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/overclock"

	_ "modernc.org/sqlite"

	"github.com/Alejogalim/sentinel/internal/dragnet"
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
	if err := repairColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	if !memory {
		// The store holds file paths, canary values and evidence metadata. Keep
		// it private to the user even when the process umask would say otherwise.
		for _, p := range []string{path, path + "-wal", path + "-shm"} {
			if err := os.Chmod(p, 0o600); err != nil && !os.IsNotExist(err) {
				db.Close()
				return nil, fmt.Errorf("store: protect %s: %w", p, err)
			}
		}
	}
	return &Store{DB: db}, nil
}

// repairColumns adds columns that an already-applied migration should have
// created. 0031_lineup_cases.sql was edited in place after some databases had
// applied it, so those databases lack the columns below while fresh ones have
// them. Migrations run once per database, so they cannot fix this; the check
// here adds only what is missing. Never edit an applied migration again: add a
// new migration for schema changes, and list it here only if it must be
// reconciled the same way.
func repairColumns(db *sql.DB) error {
	repairs := []struct{ table, column, decl string }{
		{"lineup_cases", "suspect_commit", "TEXT"},
		{"lineup_cases", "suspect_path", "TEXT"},
	}
	for _, r := range repairs {
		// PRAGMA table_info returns no rows when the table does not exist.
		rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s)", r.table))
		if err != nil {
			return fmt.Errorf("store: inspect %s: %w", r.table, err)
		}
		var seen, present bool
		for rows.Next() {
			seen = true
			var cid, notnull, pk int
			var name, typ string
			var dflt sql.NullString
			if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
				rows.Close()
				return fmt.Errorf("store: inspect %s: %w", r.table, err)
			}
			if name == r.column {
				present = true
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return fmt.Errorf("store: inspect %s: %w", r.table, err)
		}
		if !seen || present {
			continue
		}
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", r.table, r.column, r.decl)); err != nil {
			return fmt.Errorf("store: add %s.%s: %w", r.table, r.column, err)
		}
	}
	return nil
}

// Close closes the underlying database.
func (s *Store) Close() error {
	return s.DB.Close()
}

// migrate applies embedded migrations in filename order, one transaction each,
// and records each applied file by name in schema_migrations.
func migrate(db *sql.DB) error {
	return migrateFS(db, migrations)
}

// migrateFS applies embedded migrations by name, in filename order.
//
// The original migrator tracked progress as a count (PRAGMA user_version).
// That works until two branches each add a file with the same number: the merged
// list shifts, an already-applied file lands at a new index, and it runs again —
// which is how "duplicate column name: tls" and "table perimeter_targets already
// exists" stopped this store from opening.
//
// Names are the identity, so a merged list is just a list. Existing databases
// that were created before the names existed are bootstrapped: the first pass
// tolerates "already applied" errors and records the name, so a shifted file is
// retired instead of re-run. A brand-new database gets no such tolerance: a
// broken migration must fail loudly on first install.
func migrateFS(db *sql.DB, fsys fs.FS) error {
	names, err := migrationNamesFS(fsys)
	if err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		name TEXT PRIMARY KEY,
		applied TEXT NOT NULL
	) STRICT`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	done, err := appliedMigrations(db)
	if err != nil {
		return err
	}
	var legacy int
	if err := db.QueryRow("PRAGMA user_version").Scan(&legacy); err != nil {
		return fmt.Errorf("store: read user_version: %w", err)
	}
	// An existing database with no recorded names predates this table.
	bootstrapping := len(done) == 0 && legacy > 0

	for _, name := range names {
		if done[name] {
			continue
		}
		body, err := fs.ReadFile(fsys, migrationsDir+"/"+name)
		if err != nil {
			return fmt.Errorf("store: read migration %s: %w", name, err)
		}
		if err := applyMigration(db, name, string(body), bootstrapping); err != nil {
			return err
		}
		done[name] = true
	}
	// Keep user_version meaningful for older builds that read it. It is no
	// longer the source of truth.
	_, _ = db.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(names)))
	return nil
}

func appliedMigrations(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query("SELECT name FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}
	defer rows.Close()
	done := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("store: scan schema_migrations: %w", err)
		}
		done[name] = true
	}
	return done, rows.Err()
}

// applyMigration applies one file on its own connection under BEGIN IMMEDIATE.
// The name is re-checked inside the write lock, so two processes starting
// together (the core and Nucleus) cannot both apply it.
func applyMigration(db *sql.DB, name, body string, tolerateApplied bool) error {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store: conn for %s: %w", name, err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("store: begin %s: %w", name, err)
	}
	rollback := func() { _, _ = conn.ExecContext(ctx, "ROLLBACK") }

	var exists int
	if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE name = ?", name).Scan(&exists); err != nil {
		rollback()
		return fmt.Errorf("store: check %s: %w", name, err)
	}
	if exists > 0 {
		rollback()
		return nil // another process applied it while this one waited
	}
	if _, err := conn.ExecContext(ctx, body); err != nil {
		if tolerateApplied && alreadyApplied(err) {
			// A pre-names database already has this file's effect.
			if _, insErr := conn.ExecContext(ctx,
				`INSERT OR IGNORE INTO schema_migrations (name, applied) VALUES (?, ?)`,
				name, time.Now().UTC().Format(time.RFC3339)); insErr != nil {
				rollback()
				return fmt.Errorf("store: record %s: %w", name, insErr)
			}
			if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
				rollback()
				return fmt.Errorf("store: commit %s: %w", name, err)
			}
			return nil
		}
		rollback()
		return fmt.Errorf("store: apply %s: %w", name, err)
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT OR IGNORE INTO schema_migrations (name, applied) VALUES (?, ?)`,
		name, time.Now().UTC().Format(time.RFC3339)); err != nil {
		rollback()
		return fmt.Errorf("store: record %s: %w", name, err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		rollback()
		return fmt.Errorf("store: commit %s: %w", name, err)
	}
	return nil
}

// alreadyApplied reports the errors SQLite returns when a migration's effect is
// already present: the bootstrap case, not a broken file.
func alreadyApplied(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate column name") ||
		strings.Contains(msg, "already exists")
}

// migrationNames lists the embedded .sql files in filename order.
func migrationNames() ([]string, error) {
	return migrationNamesFS(migrations)
}

func migrationNamesFS(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, migrationsDir)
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

// ErrNotFound reports that a row the caller named does not exist.
var ErrNotFound = errors.New("store: not found")

// InvalidError is a request the schema rejects: a required field missing or a
// value outside the allowed set. It is a type rather than a sentinel so the
// message stays specific while callers can still map it to a 400.
type InvalidError string

func (e InvalidError) Error() string { return string(e) }

// App is a protected app. Kind is "web" when the app has a live address and
// "desktop" when it is only a source folder; a web app may also carry a Root,
// which is what lets a finding be patched as well as proved.
type App struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`           // "web" | "desktop"
	Root string `json:"root,omitempty"` // local folder
	URL  string `json:"url,omitempty"`
	// OwnershipToken is what the app publishes to prove the operator may test a
	// public address. It is not a secret: the whole point is that it is public.
	OwnershipToken string `json:"ownershipToken,omitempty"`
	// License and Contact are what Maze's honest files (AGENTS.md, llms.txt) tell
	// agents: the terms of use and where to ask for permission. Empty means the
	// generated placeholder, which is honest about being a placeholder.
	License string    `json:"license,omitempty"`
	Contact string    `json:"contact,omitempty"`
	Created time.Time `json:"created"`
}

// normalizeKind fills in a kind the caller left out from the side the app has.
// An explicit kind always wins, because a web app that also keeps its source
// folder is still a web app.
func normalizeKind(a *App) {
	a.URL = strings.TrimSpace(a.URL)
	a.Root = strings.TrimSpace(a.Root)
	if a.Kind != "" {
		return
	}
	if a.URL != "" {
		a.Kind = "web"
	} else if a.Root != "" {
		a.Kind = "desktop"
	}
}

// AppPatch is a partial update: nil fields keep their current value, so the
// same struct serves PATCH bodies that only rename or only re-point an app.
type AppPatch struct {
	Name           *string `json:"name,omitempty"`
	Kind           *string `json:"kind,omitempty"`
	Root           *string `json:"root,omitempty"`
	URL            *string `json:"url,omitempty"`
	OwnershipToken *string `json:"ownershipToken,omitempty"`
	License        *string `json:"license,omitempty"`
	Contact        *string `json:"contact,omitempty"`
}

// CreateApp inserts a and returns it with ID and Created filled in; Name is required, Kind must be web|desktop.
func (s *Store) CreateApp(ctx context.Context, a App) (App, error) {
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" {
		return App{}, InvalidError("store: app name required")
	}
	if a.Kind != "web" && a.Kind != "desktop" {
		return App{}, InvalidError(fmt.Sprintf("store: app kind must be web or desktop, got %q", a.Kind))
	}
	normalizeKind(&a)
	a.Created = time.Now().UTC().Truncate(time.Second)

	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO apps (name, kind, root, url, license, contact, created) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.Name, a.Kind, a.Root, a.URL, strings.TrimSpace(a.License), strings.TrimSpace(a.Contact), formatTime(a.Created))
	if err != nil {
		return App{}, appWriteError("create app", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return App{}, fmt.Errorf("store: create app id: %w", err)
	}
	a.ID = id
	return a, nil
}

// GetApp returns one app, or ErrNotFound.
func (s *Store) GetApp(ctx context.Context, id int64) (App, error) {
	var (
		a       App
		created string
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, name, kind, COALESCE(root, ''), COALESCE(url, ''), COALESCE(ownership_token, ''),
		        COALESCE(license, ''), COALESCE(contact, ''), created
		 FROM apps WHERE id = ?`,
		id).Scan(&a.ID, &a.Name, &a.Kind, &a.Root, &a.URL, &a.OwnershipToken, &a.License, &a.Contact, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return App{}, ErrNotFound
	}
	if err != nil {
		return App{}, fmt.Errorf("store: get app: %w", err)
	}
	if a.Created, err = time.Parse(time.RFC3339, created); err != nil {
		return App{}, fmt.Errorf("store: parse app %d time: %w", a.ID, err)
	}
	return a, nil
}

// UpdateApp applies patch and returns the updated app. Validation matches
// CreateApp; ErrNotFound means no such app.
func (s *Store) UpdateApp(ctx context.Context, id int64, patch AppPatch) (App, error) {
	a, err := s.GetApp(ctx, id)
	if err != nil {
		return App{}, err
	}
	if patch.Name != nil {
		a.Name = strings.TrimSpace(*patch.Name)
		if a.Name == "" {
			return App{}, InvalidError("store: app name required")
		}
	}
	if patch.OwnershipToken != nil {
		a.OwnershipToken = strings.TrimSpace(*patch.OwnershipToken)
	}
	if patch.License != nil {
		a.License = strings.TrimSpace(*patch.License)
	}
	if patch.Contact != nil {
		a.Contact = strings.TrimSpace(*patch.Contact)
	}
	if patch.Kind != nil {
		if *patch.Kind != "web" && *patch.Kind != "desktop" {
			return App{}, InvalidError(fmt.Sprintf("store: app kind must be web or desktop, got %q", *patch.Kind))
		}
		a.Kind = *patch.Kind
	}
	// A report describes the target that was scanned. Re-pointing the app makes
	// it describe something else, so it goes with the change: a stale score for
	// a path nobody scanned is worse than no score.
	moved := false
	if patch.Root != nil && *patch.Root != a.Root {
		a.Root = *patch.Root
		moved = true
	}
	if patch.URL != nil && *patch.URL != a.URL {
		a.URL = *patch.URL
		moved = true
	}
	// The kind follows what the app now has, so a folder added to a URL app is
	// kept and reported as "web" rather than dropped by a stale "desktop".
	normalizeKind(&a)

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return App{}, fmt.Errorf("store: update app: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`UPDATE apps SET name = ?, kind = ?, root = ?, url = ?, ownership_token = ?,
		        license = ?, contact = ? WHERE id = ?`,
		a.Name, a.Kind, a.Root, a.URL, a.OwnershipToken, a.License, a.Contact, a.ID); err != nil {
		return App{}, appWriteError("update app", err)
	}
	if moved {
		// Same transaction as the update: no reader ever sees the new target
		// next to the old report.
		if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE app_id = ?`, a.ID); err != nil {
			return App{}, fmt.Errorf("store: clear findings: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM reports WHERE app_id = ?`, a.ID); err != nil {
			return App{}, fmt.Errorf("store: clear report: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return App{}, fmt.Errorf("store: update app: %w", err)
	}
	return a, nil
}

// DeleteApp removes an app and everything that hangs off it (findings, canaries,
// witness bundles, sessions). ErrNotFound means no such app.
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
		return ErrNotFound
	}
	return nil
}

// ListApps returns every app ordered by ID; the slice is empty, never nil.
func (s *Store) ListApps(ctx context.Context) ([]App, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, name, kind, COALESCE(root, ''), COALESCE(url, ''), COALESCE(ownership_token, ''),
		        COALESCE(license, ''), COALESCE(contact, ''), created
		 FROM apps ORDER BY id`)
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
		if err := rows.Scan(&a.ID, &a.Name, &a.Kind, &a.Root, &a.URL, &a.OwnershipToken, &a.License, &a.Contact, &created); err != nil {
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

// SaveLicense records the active licence: the token is the natural key, so the
// signature that was checked on activation travels with the row and LoadLicense
// never has to trust a hand-edited column.
//
// Saving replaces whatever was there: one licence per install. A second row for
// a new token would keep the old one findable, and the store would have to guess
// which one is real.
func (s *Store) SaveLicense(ctx context.Context, token string, c overclock.Claims) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("store: licence token required")
	}
	if !overclock.KnownPlan(c.Plan) {
		return fmt.Errorf("store: licence plan %q is not recognised", c.Plan)
	}

	// exp 0 means "never", which the schema expresses as NULL rather than as a
	// timestamp in 1970.
	var expires any
	if c.Exp != 0 {
		expires = formatTime(time.Unix(c.Exp, 0))
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: save licence: %w", err)
	}
	defer tx.Rollback() // no-op once the commit below succeeds

	if _, err := tx.ExecContext(ctx, `DELETE FROM licenses`); err != nil {
		return fmt.Errorf("store: clear old licence: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO licenses (key, tier, email, issued, expires, revoked) VALUES (?, ?, ?, ?, ?, 0)`,
		token, c.Plan, c.Email, formatTime(time.Now()), expires); err != nil {
		return fmt.Errorf("store: save licence: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: save licence: %w", err)
	}
	return nil
}

// LoadLicense returns the active token and the claims recorded with it. found is
// false when nothing was activated, which is not an error: a Free install is a
// normal install.
func (s *Store) LoadLicense(ctx context.Context) (token string, c overclock.Claims, found bool, err error) {
	var expires sql.NullString
	err = s.DB.QueryRowContext(ctx,
		`SELECT key, tier, COALESCE(email, ''), expires FROM licenses WHERE revoked = 0 ORDER BY issued DESC LIMIT 1`).
		Scan(&token, &c.Plan, &c.Email, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", overclock.Claims{}, false, nil
	}
	if err != nil {
		return "", overclock.Claims{}, false, fmt.Errorf("store: load licence: %w", err)
	}
	if expires.Valid && expires.String != "" {
		exp, perr := time.Parse(time.RFC3339, expires.String)
		if perr != nil {
			return "", overclock.Claims{}, false, fmt.Errorf("store: parse licence expiry: %w", perr)
		}
		c.Exp = exp.Unix()
	}
	return token, c, true, nil
}

// ClearLicense deactivates the install. It is idempotent: clearing twice is not
// an error, because deactivation is a destination, not a transition.
func (s *Store) ClearLicense(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM licenses`); err != nil {
		return fmt.Errorf("store: clear licence: %w", err)
	}
	return nil
}

// formatTime renders t as RFC3339 UTC, the schema's timestamp form.
func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// SaveReport stores a scan result for an app, replacing whatever report and
// findings it had, in one transaction: a scan is never half-visible.
//
// The findings table holds one row per leak; the report's own numbers (target,
// kind, file count, bytes, duration, notes) have no other home, so they live in
// reports, one row per app. Score is not stored: dragnet.Assess derives it, exposure
// included, from the findings and the coverage kept here, so recomputing it cannot
// drift from what the UI is shown. The report's point on the score trend is written
// in the same transaction.
func (s *Store) SaveReport(ctx context.Context, appID int64, rep dragnet.Report) error {
	notes, err := json.Marshal(rep.Notes)
	if err != nil {
		return fmt.Errorf("store: encode notes: %w", err)
	}
	coverage, err := json.Marshal(rep.Coverage)
	if err != nil {
		return fmt.Errorf("store: encode coverage: %w", err)
	}
	created := formatTime(rep.ScannedAt)

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: save report: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO reports (app_id, target, kind, scanned_at, files, bytes, duration_ns, notes, coverage)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (app_id) DO UPDATE SET
			target = excluded.target, kind = excluded.kind, scanned_at = excluded.scanned_at,
			files = excluded.files, bytes = excluded.bytes, duration_ns = excluded.duration_ns,
			notes = excluded.notes, coverage = excluded.coverage`,
		appID, rep.Target, rep.Kind, formatTime(rep.ScannedAt), rep.Files, rep.Bytes,
		rep.Duration.Nanoseconds(), string(notes), string(coverage)); err != nil {
		return fmt.Errorf("store: save report: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE app_id = ?`, appID); err != nil {
		return fmt.Errorf("store: clear findings: %w", err)
	}
	for _, f := range rep.Findings {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO findings (id, app_id, severity, category, url, file, line, evidence, why, fix, autofix, created, rule, atom)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.ID, appID, string(f.Severity), string(f.Category), nullString(f.Location.URL),
			nullString(f.Location.File), nullInt(f.Location.Line), f.Evidence, f.Why, f.Fix,
			f.Autofix, created, nullString(f.Rule), findingAtom(f)); err != nil {
			return fmt.Errorf("store: save finding %s: %w", f.ID, err)
		}
	}
	if err := appendScan(ctx, tx, appID, scanPointOf(rep)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: save report: %w", err)
	}
	return nil
}

// LoadReport returns the app's stored report. ok is false when the app has never
// been scanned, which is not an error: a scan that found nothing still counts.
func (s *Store) LoadReport(ctx context.Context, appID int64) (dragnet.Report, bool, error) {
	var (
		rep        dragnet.Report
		scannedAt  string
		durationNS int64
		notes      string
		coverage   string
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT target, kind, scanned_at, files, bytes, duration_ns, notes, coverage FROM reports WHERE app_id = ?`,
		appID).Scan(&rep.Target, &rep.Kind, &scannedAt, &rep.Files, &rep.Bytes, &durationNS, &notes, &coverage)
	if errors.Is(err, sql.ErrNoRows) {
		return dragnet.Report{}, false, nil
	}
	if err != nil {
		return dragnet.Report{}, false, fmt.Errorf("store: load report: %w", err)
	}
	if rep.ScannedAt, err = time.Parse(time.RFC3339, scannedAt); err != nil {
		return dragnet.Report{}, false, fmt.Errorf("store: parse report time: %w", err)
	}
	rep.Duration = time.Duration(durationNS)
	if coverage == "{}" {
		// A report stored before the exposure model has no coverage. Its file count
		// is the one the scan recorded, so the exposure can still be measured.
		rep.Coverage.Files = rep.Files
	} else if err := json.Unmarshal([]byte(coverage), &rep.Coverage); err != nil {
		return dragnet.Report{}, false, fmt.Errorf("store: decode coverage: %w", err)
	}
	if notes != "" && notes != "null" {
		if err := json.Unmarshal([]byte(notes), &rep.Notes); err != nil {
			return dragnet.Report{}, false, fmt.Errorf("store: decode notes: %w", err)
		}
	}

	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, severity, category, COALESCE(url, ''), COALESCE(file, ''), COALESCE(line, 0),
			evidence, why, fix, autofix, COALESCE(rule, '')
		 FROM findings WHERE app_id = ? ORDER BY id`, appID)
	if err != nil {
		return dragnet.Report{}, false, fmt.Errorf("store: load findings: %w", err)
	}
	defer rows.Close()

	rep.Findings = []dragnet.Finding{}
	for rows.Next() {
		var (
			f        dragnet.Finding
			severity string
			category string
		)
		if err := rows.Scan(&f.ID, &severity, &category, &f.Location.URL, &f.Location.File,
			&f.Location.Line, &f.Evidence, &f.Why, &f.Fix, &f.Autofix, &f.Rule); err != nil {
			return dragnet.Report{}, false, fmt.Errorf("store: scan finding: %w", err)
		}
		f.Severity = dragnet.Severity(severity)
		f.Category = dragnet.Category(category)
		rep.Findings = append(rep.Findings, f)
	}
	if err := rows.Err(); err != nil {
		return dragnet.Report{}, false, fmt.Errorf("store: load findings: %w", err)
	}
	if err := s.attachAtoms(ctx, appID, rep.Findings); err != nil {
		return dragnet.Report{}, false, err
	}
	dismissed, err := s.DismissedSet(ctx, appID)
	if err != nil {
		return dragnet.Report{}, false, err
	}
	// The findings table holds no score or verdict: ApplyDismissals assesses the
	// report again, so an expired accepted_risk is open here, not only after a scan.
	return dragnet.ApplyDismissals(rep, dismissed), true, nil
}

// appWriteError turns the one constraint an app insert can hit by itself into a
// caller error: a duplicate name. Anything else is ours and stays a 500.
func appWriteError(op string, err error) error {
	if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE CONSTRAINT FAILED: APPS.NAME") {
		return InvalidError("store: app name already in use")
	}
	return fmt.Errorf("store: %s: %w", op, err)
}

// nullString maps "" to SQL NULL: the schema keeps url and file mutually
// exclusive, and a finding carries one of them or neither.
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nullInt maps 0 to SQL NULL: line 0 means "unknown", not "line zero".
func nullInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}
