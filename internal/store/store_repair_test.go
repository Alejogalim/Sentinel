package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRepairAddsLineupCaseColumnsToOldSchema builds a database whose 0031 was
// applied before its suspect_commit and suspect_path columns were added to the
// file. Opening it must add the missing columns so case queries work.
func TestRepairAddsLineupCaseColumnsToOldSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel.db")
	db, err := sql.Open("sqlite", path+"?_busy_timeout=5000&_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	names, err := migrationNames()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied TEXT NOT NULL) STRICT`); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		body, err := migrations.ReadFile(migrationsDir + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		sql := string(body)
		if name == "0031_lineup_cases.sql" {
			var kept []string
			for _, line := range strings.Split(sql, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "suspect_commit ") || strings.HasPrefix(trimmed, "suspect_path ") {
					continue
				}
				kept = append(kept, line)
			}
			sql = strings.Join(kept, "\n")
		}
		if err := applyMigration(db, name, sql, false); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `INSERT INTO apps (name, kind, created) VALUES ('shop', 'web', ?)`, formatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO lineup_cases (app_id, title, created, updated) VALUES (1, 'old', ?, ?)`, formatTime(time.Now().UTC()), formatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open old-schema db: %v", err)
	}
	defer s.Close()
	cases, err := s.ListLineupCases(ctx, 1)
	if err != nil {
		t.Fatalf("list cases after repair: %v", err)
	}
	if len(cases) != 1 {
		t.Fatalf("got %d cases, want 1", len(cases))
	}
	if _, err := s.DB.ExecContext(ctx, `SELECT suspect_commit, suspect_path FROM lineup_cases`); err != nil {
		t.Fatalf("columns missing after repair: %v", err)
	}
}

// TestOpenFreshDBTwice checks that repairs are a no-op when the columns exist.
func TestOpenFreshDBTwice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer s.Close()
}
