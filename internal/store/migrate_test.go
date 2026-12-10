package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func openRaw(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_busy_timeout=5000&_foreign_keys=on&_journal_mode=WAL")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func hasColumn(t *testing.T, db *sql.DB, table, column string) bool {
	t.Helper()
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid     int
			name    string
			typ     string
			notnull int
			dflt    any
			pk      int
		)
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if name == column {
			return true
		}
	}
	return false
}

// A fresh database applies every file once, in order.
func TestMigrateAppliesByName(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "a.db"))
	fsys := fstest.MapFS{
		"migrations/0001_a.sql": {Data: []byte("CREATE TABLE t (x INTEGER) STRICT;")},
		"migrations/0002_b.sql": {Data: []byte("ALTER TABLE t ADD COLUMN y TEXT;")},
	}
	if err := migrateFS(db, fsys); err != nil {
		t.Fatalf("migrateFS: %v", err)
	}
	if !hasColumn(t, db, "t", "y") {
		t.Fatal("second migration did not run")
	}
	// Running again is a no-op, not a duplicate-column failure.
	if err := migrateFS(db, fsys); err != nil {
		t.Fatalf("second migrateFS: %v", err)
	}
}

// Two branches both numbered a file 0025: merged, the list shifts and an
// already-applied file lands at a new index. On an existing database that must
// be retired, not re-run — this is the failure that stopped the store opening.
func TestLegacyDatabaseToleratesAShiftedMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db := openRaw(t, path)

	old := fstest.MapFS{
		"migrations/0001_a.sql": {Data: []byte("CREATE TABLE t (x INTEGER) STRICT;")},
		"migrations/0002_b.sql": {Data: []byte("ALTER TABLE t ADD COLUMN y TEXT;")},
	}
	if err := migrateFS(db, old); err != nil {
		t.Fatalf("old set: %v", err)
	}
	// Simulate a pre-names database: no table, user_version says two files ran.
	if _, err := db.Exec("DROP TABLE schema_migrations"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version = 2"); err != nil {
		t.Fatal(err)
	}

	merged := fstest.MapFS{
		"migrations/0001_a.sql":   {Data: []byte("CREATE TABLE t (x INTEGER) STRICT;")},
		"migrations/0002_0.sql":   {Data: []byte("ALTER TABLE t ADD COLUMN z TEXT;")}, // inserted
		"migrations/0002_b.sql":   {Data: []byte("ALTER TABLE t ADD COLUMN y TEXT;")}, // already applied
		"migrations/0003_new.sql": {Data: []byte("ALTER TABLE t ADD COLUMN w TEXT;")},
	}
	if err := migrateFS(db, merged); err != nil {
		t.Fatalf("merged set on a legacy database: %v", err)
	}
	for _, col := range []string{"z", "y", "w"} {
		if !hasColumn(t, db, "t", col) {
			t.Fatalf("column %s missing after the merge", col)
		}
	}
}

// A brand-new database must fail loudly on a broken migration: tolerance is for
// databases that already have the effect, not for mistakes.
func TestFreshDatabaseFailsLoudly(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "b.db"))
	fsys := fstest.MapFS{
		"migrations/0001_broken.sql": {Data: []byte("ALTER TABLE nope ADD COLUMN y TEXT;")},
	}
	if err := migrateFS(db, fsys); err == nil {
		t.Fatal("a broken migration on a fresh database was tolerated")
	}
}

var _ = context.Background
