package store

import (
	"context"
	"path/filepath"
	"testing"
)

func userVersion(t *testing.T, s *Store) int {
	t.Helper()
	var v int
	if err := s.DB.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatalf("read user_version: %v", err)
	}
	return v
}

func TestOpenMemoryMigrations(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer s.Close()

	// The version is the number of embedded migrations, so adding one must not
	// require editing this test.
	want := len(mustMigrationNames(t))
	if v := userVersion(t, s); v != want {
		t.Fatalf("user_version = %d, want %d", v, want)
	}
}

func TestReopenFileDBIsNoOp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel.db")

	s, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if _, err := s.CreateApp(context.Background(), App{Name: "shop", Kind: "web"}); err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	if v, want := userVersion(t, s2), len(mustMigrationNames(t)); v != want {
		t.Fatalf("user_version after reopen = %d, want %d", v, want)
	}
	apps, err := s2.ListApps(context.Background())
	if err != nil {
		t.Fatalf("ListApps: %v", err)
	}
	if len(apps) != 1 || apps[0].Name != "shop" {
		t.Fatalf("apps after reopen = %+v, want one app named shop", apps)
	}
}

func TestCreateListApps(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	apps, err := s.ListApps(ctx)
	if err != nil {
		t.Fatalf("ListApps on empty DB: %v", err)
	}
	if apps == nil {
		t.Fatal("ListApps returned nil, want empty slice")
	}
	if len(apps) != 0 {
		t.Fatalf("apps = %+v, want none", apps)
	}

	web, err := s.CreateApp(ctx, App{Name: "shop", Kind: "web", Root: "/srv/shop"})
	if err != nil {
		t.Fatalf("CreateApp web: %v", err)
	}
	if web.ID == 0 {
		t.Fatal("CreateApp left ID zero")
	}
	if web.Created.IsZero() {
		t.Fatal("CreateApp left Created zero")
	}

	desk, err := s.CreateApp(ctx, App{Name: "tradequote", Kind: "desktop", URL: "https://example.test/app"})
	if err != nil {
		t.Fatalf("CreateApp desktop: %v", err)
	}

	apps, err = s.ListApps(ctx)
	if err != nil {
		t.Fatalf("ListApps: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("len(apps) = %d, want 2", len(apps))
	}
	got := apps[0]
	if got.ID != web.ID || got.Name != "shop" || got.Kind != "web" || got.Root != "/srv/shop" || got.URL != "" {
		t.Fatalf("first app = %+v, want %+v", got, web)
	}
	if !got.Created.Equal(web.Created) {
		t.Fatalf("first app Created = %v, want %v", got.Created, web.Created)
	}
	if apps[1].ID != desk.ID || apps[1].URL != "https://example.test/app" {
		t.Fatalf("second app = %+v, want %+v", apps[1], desk)
	}
}

func TestCreateAppDuplicateName(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	if _, err := s.CreateApp(ctx, App{Name: "dup", Kind: "web"}); err != nil {
		t.Fatalf("first CreateApp: %v", err)
	}
	if _, err := s.CreateApp(ctx, App{Name: "dup", Kind: "web"}); err == nil {
		t.Fatal("duplicate name accepted, want error")
	}
}

func TestCreateAppBadKind(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for _, kind := range []string{"", "mobile", "WEB"} {
		if _, err := s.CreateApp(context.Background(), App{Name: "k-" + kind, Kind: kind}); err == nil {
			t.Fatalf("kind %q accepted, want error", kind)
		}
	}
}

func TestDeleteAppCascadesFinding(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	app, err := s.CreateApp(ctx, App{Name: "cascade", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx,
		`INSERT INTO findings (id, app_id, severity, category, evidence, why, fix, created)
		 VALUES ('F-001', ?, 'high', 'secret', 'AKIA...', 'leaked key', 'rotate', '2026-01-01T00:00:00Z')`,
		app.ID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	if _, err := s.DB.ExecContext(ctx, `DELETE FROM apps WHERE id = ?`, app.ID); err != nil {
		t.Fatalf("delete app: %v", err)
	}

	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("findings after cascade = %d, want 0", n)
	}
}

func TestDefaultPathEnv(t *testing.T) {
	t.Setenv("SENTINEL_DB", "/tmp/x/sentinel.db")
	if got := DefaultPath(); got != "/tmp/x/sentinel.db" {
		t.Fatalf("DefaultPath = %q, want $SENTINEL_DB", got)
	}

	t.Setenv("SENTINEL_DB", "")
	t.Setenv("XDG_DATA_HOME", "/tmp/xdg")
	want := filepath.Join("/tmp/xdg", "sentinel", "sentinel.db")
	if got := DefaultPath(); got != want {
		t.Fatalf("DefaultPath = %q, want %q", got, want)
	}
}

// mustMigrationNames returns the embedded migration filenames in order.
func mustMigrationNames(t *testing.T) []string {
	t.Helper()
	names, err := migrationNames()
	if err != nil {
		t.Fatalf("migrationNames: %v", err)
	}
	return names
}
