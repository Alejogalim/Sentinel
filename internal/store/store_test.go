package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// mustMigrationNames lists the embedded migrations, so a version assertion never
// needs editing when one is added.
func mustMigrationNames(t *testing.T) []string {
	t.Helper()
	names, err := migrationNames()
	if err != nil {
		t.Fatalf("migrationNames: %v", err)
	}
	return names
}

func userVersion(t *testing.T, s *Store) int {
	t.Helper()
	var v int
	if err := s.DB.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatalf("read user_version: %v", err)
	}
	return v
}

// wantVersion is the number of embedded migrations, i.e. the user_version a
// freshly opened database must report.
func wantVersion(t *testing.T) int {
	t.Helper()
	names, err := migrationNames()
	if err != nil {
		t.Fatalf("migrationNames: %v", err)
	}
	return len(names)
}

func TestOpenMemoryMigrations(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer s.Close()

	if v := userVersion(t, s); v != wantVersion(t) {
		t.Fatalf("user_version = %d, want %d", v, wantVersion(t))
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

	if v := userVersion(t, s2); v != wantVersion(t) {
		t.Fatalf("user_version after reopen = %d, want %d", v, wantVersion(t))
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
	_, err = s.CreateApp(ctx, App{Name: "dup", Kind: "web"})
	var invalid InvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("duplicate name error = %v, want InvalidError", err)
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
	if err := s.SaveReport(ctx, app.ID, dragnet.Report{
		Target: "https://example.test", Kind: "url", ScannedAt: time.Unix(1, 0).UTC(),
		Findings: []dragnet.Finding{{
			ID: "F-001", Severity: dragnet.High, Category: dragnet.CatSecret,
			Location: dragnet.Location{URL: "https://example.test/app.js", Line: 3},
			Evidence: "AKIA...", Why: "leaked key", Fix: "rotate",
		}},
	}); err != nil {
		t.Fatalf("SaveReport: %v", err)
	}

	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}

	for _, table := range []string{"findings", "reports"} {
		var n int
		if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s after cascade = %d, want 0", table, n)
		}
	}
}

func TestDeleteAppUnknown(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.DeleteApp(context.Background(), 42); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteApp(42) = %v, want ErrNotFound", err)
	}
}

func TestUpdateApp(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	app, err := s.CreateApp(ctx, App{Name: "studyforge", Kind: "web", URL: "http://127.0.0.1:5174"})
	if err != nil {
		t.Fatal(err)
	}

	kind := "desktop"
	root := "/srv/studyforge"
	got, err := s.UpdateApp(ctx, app.ID, AppPatch{Kind: &kind, Root: &root})
	if err != nil {
		t.Fatalf("UpdateApp: %v", err)
	}
	if got.Kind != "desktop" || got.Root != root || got.URL != app.URL || got.Name != app.Name {
		t.Fatalf("updated app = %+v, want kind/root changed and the rest kept", got)
	}
	if !got.Created.Equal(app.Created) {
		t.Fatalf("Created = %v, want %v", got.Created, app.Created)
	}

	name := "StudyForge"
	if got, err = s.UpdateApp(ctx, app.ID, AppPatch{Name: &name}); err != nil {
		t.Fatalf("UpdateApp name: %v", err)
	}
	if got.Name != "StudyForge" {
		t.Fatalf("Name = %q, want StudyForge", got.Name)
	}

	bad := "mobile"
	var invalid InvalidError
	if _, err := s.UpdateApp(ctx, app.ID, AppPatch{Kind: &bad}); !errors.As(err, &invalid) {
		t.Fatalf("UpdateApp kind mobile error = %v, want InvalidError", err)
	}
	empty := "   "
	if _, err := s.UpdateApp(ctx, app.ID, AppPatch{Name: &empty}); err == nil {
		t.Fatal("UpdateApp accepted a blank name, want error")
	}
	if _, err := s.UpdateApp(ctx, 404, AppPatch{Name: &name}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateApp(404) = %v, want ErrNotFound", err)
	}
}

// A report describes the target it was made against. Re-pointing the app
// invalidates it, so the update has to drop the report in the same transaction;
// a rename or a kind change must not.
func TestUpdateAppClearsReportWhenTargetMoves(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	app, err := s.CreateApp(ctx, App{Name: "shop", Kind: "desktop", Root: "/srv/shop"})
	if err != nil {
		t.Fatal(err)
	}
	rep := dragnet.Report{
		Target: "/srv/shop", Kind: "folder", ScannedAt: time.Unix(7, 0).UTC(), Files: 2,
		Findings: []dragnet.Finding{{
			ID: "F-001", Severity: dragnet.High, Category: dragnet.CatSecret,
			Location: dragnet.Location{File: "src/a.ts", Line: 3},
			Evidence: "key", Why: "w", Fix: "f",
		}},
	}
	if err := s.SaveReport(ctx, app.ID, rep); err != nil {
		t.Fatal(err)
	}

	// A rename keeps the report: same target, same scan.
	name := "Shop"
	if _, err := s.UpdateApp(ctx, app.ID, AppPatch{Name: &name}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, ok, err := s.LoadReport(ctx, app.ID); err != nil || !ok {
		t.Fatalf("rename dropped the report (ok=%v err=%v)", ok, err)
	}

	// Repeating the same root is not a move either.
	same := app.Root
	if _, err := s.UpdateApp(ctx, app.ID, AppPatch{Root: &same}); err != nil {
		t.Fatalf("same root: %v", err)
	}
	if _, ok, err := s.LoadReport(ctx, app.ID); err != nil || !ok {
		t.Fatalf("an unchanged root dropped the report (ok=%v err=%v)", ok, err)
	}

	// A new root invalidates it, findings included.
	moved := "/srv/shop-v2"
	if _, err := s.UpdateApp(ctx, app.ID, AppPatch{Root: &moved}); err != nil {
		t.Fatalf("move: %v", err)
	}
	if _, ok, err := s.LoadReport(ctx, app.ID); err != nil || ok {
		t.Fatalf("moved app still has a report (ok=%v err=%v)", ok, err)
	}
	var findings int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM findings WHERE app_id = ?`, app.ID).Scan(&findings); err != nil {
		t.Fatal(err)
	}
	if findings != 0 {
		t.Fatalf("moved app kept %d finding(s)", findings)
	}

	// The same rule covers url apps: a new url is a different target.
	web, err := s.CreateApp(ctx, App{Name: "site", Kind: "web", URL: "http://127.0.0.1:5174"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(ctx, web.ID, dragnet.Report{Target: web.URL, Kind: "url", ScannedAt: time.Unix(8, 0).UTC(), Findings: rep.Findings}); err != nil {
		t.Fatal(err)
	}
	other := "http://127.0.0.1:5175"
	if _, err := s.UpdateApp(ctx, web.ID, AppPatch{URL: &other}); err != nil {
		t.Fatalf("move url: %v", err)
	}
	if _, ok, err := s.LoadReport(ctx, web.ID); err != nil || ok {
		t.Fatalf("moved url app still has a report (ok=%v err=%v)", ok, err)
	}
}

// twoAppsSameFindingID is the whole reason for migration 0002: every scan
// numbers from F-001, so two apps must both be able to hold F-001.
func TestSaveReportFindingsPerApp(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	a, err := s.CreateApp(ctx, App{Name: "studyforge", Kind: "web", URL: "http://127.0.0.1:5174"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateApp(ctx, App{Name: "tradequote", Kind: "desktop", Root: "/srv/tradequote"})
	if err != nil {
		t.Fatal(err)
	}

	finding := dragnet.Finding{
		ID: "F-001", Severity: dragnet.Critical, Category: dragnet.CatSecret,
		Location: dragnet.Location{File: "src/config.ts", Line: 12},
		Evidence: "sk-proj-...", Why: "the key ships", Fix: "move it to the server", Autofix: true,
	}
	repA := dragnet.Report{
		Target: "http://127.0.0.1:5174", Kind: "url", ScannedAt: time.Unix(100, 0).UTC(),
		Files: 2, Bytes: 512, Duration: 1500 * time.Millisecond,
		Notes:    []string{"stack: Vite"},
		Findings: []dragnet.Finding{finding},
	}
	repB := dragnet.Report{
		Target: "/srv/tradequote", Kind: "folder", ScannedAt: time.Unix(200, 0).UTC(),
		Files: 9, Bytes: 4096, Duration: 2 * time.Second,
		Findings: []dragnet.Finding{finding},
	}
	for _, c := range []struct {
		id  int64
		rep dragnet.Report
	}{{a.ID, repA}, {b.ID, repB}} {
		if err := s.SaveReport(ctx, c.id, c.rep); err != nil {
			t.Fatalf("SaveReport(%d): %v", c.id, err)
		}
	}

	for _, c := range []struct {
		id   int64
		want dragnet.Report
	}{{a.ID, repA}, {b.ID, repB}} {
		got, ok, err := s.LoadReport(ctx, c.id)
		if err != nil {
			t.Fatalf("LoadReport(%d): %v", c.id, err)
		}
		if !ok {
			t.Fatalf("LoadReport(%d) found nothing", c.id)
		}
		if got.Target != c.want.Target || got.Kind != c.want.Kind || got.Files != c.want.Files ||
			got.Bytes != c.want.Bytes || got.Duration != c.want.Duration ||
			!got.ScannedAt.Equal(c.want.ScannedAt) {
			t.Fatalf("report(%d) = %+v, want %+v", c.id, got, c.want)
		}
		if len(got.Notes) != len(c.want.Notes) {
			t.Fatalf("notes(%d) = %v, want %v", c.id, got.Notes, c.want.Notes)
		}
		if len(got.Findings) != 1 || got.Findings[0].ID != "F-001" {
			t.Fatalf("findings(%d) = %+v, want the one F-001", c.id, got.Findings)
		}
		// Score, exposure and the findings' class come from Assess, never from the
		// stored row, so the loaded report must match an assessed copy of what was saved.
		want := dragnet.Assess(c.want)
		gotF, wantF := got.Findings[0], want.Findings[0]
		gotF.Atoms, wantF.Atoms = nil, nil
		if !reflect.DeepEqual(gotF, wantF) {
			t.Fatalf("finding(%d) = %+v, want %+v", c.id, gotF, wantF)
		}
		if got.Score != want.Score || !equalIntPtr(got.Exposure, want.Exposure) {
			t.Fatalf("score/exposure(%d) = %d/%v, want %d/%v", c.id, got.Score, got.Exposure, want.Score, want.Exposure)
		}
	}
}

func TestSaveReportReplacesPrevious(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	app, err := s.CreateApp(ctx, App{Name: "rescan", Kind: "desktop", Root: "/srv/rescan"})
	if err != nil {
		t.Fatal(err)
	}

	two := dragnet.Report{
		Target: "/srv/rescan", Kind: "folder", ScannedAt: time.Unix(10, 0).UTC(), Files: 1,
		Findings: []dragnet.Finding{
			{ID: "F-001", Severity: dragnet.High, Category: dragnet.CatSourcemap, Evidence: "a", Why: "b", Fix: "c"},
			{ID: "F-002", Severity: dragnet.Low, Category: dragnet.CatDebug, Evidence: "d", Why: "e", Fix: "f"},
		},
	}
	if err := s.SaveReport(ctx, app.ID, two); err != nil {
		t.Fatalf("SaveReport: %v", err)
	}

	// A second scan replaces the first: fixing a leak must not leave its finding
	// behind, or "scan again to verify" would still show it.
	clean := dragnet.Report{
		Target: "/srv/rescan", Kind: "folder", ScannedAt: time.Unix(20, 0).UTC(), Files: 2,
		Coverage: dragnet.Coverage{Files: 2, Rules: 1}, Findings: []dragnet.Finding{},
	}
	if err := s.SaveReport(ctx, app.ID, clean); err != nil {
		t.Fatalf("SaveReport clean: %v", err)
	}

	got, ok, err := s.LoadReport(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("LoadReport = (%+v, %v, %v)", got, ok, err)
	}
	if len(got.Findings) != 0 {
		t.Fatalf("findings after rescan = %+v, want none", got.Findings)
	}
	if got.Score != 100 || got.Files != 2 || !got.ScannedAt.Equal(time.Unix(20, 0).UTC()) {
		t.Fatalf("report after rescan = %+v, want the clean one", got)
	}
}

func TestLoadReportNeverScanned(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	rep, ok, err := s.LoadReport(context.Background(), 1)
	if err != nil {
		t.Fatalf("LoadReport: %v", err)
	}
	if ok {
		t.Fatalf("LoadReport ok = true with report %+v, want false", rep)
	}
}

// A database that applied the old numbering reports user_version = 3 and has no
// reports table: reports was inserted as 0003 ahead of the old 0003_settings
// (now 0004), so the runner treats the new file at index 2 as already applied
// and skips it forever. On such an install SaveReport, LoadReport and UpdateApp
// all fail with "no such table: reports". 0010_reports_repair is the heal.
//
// The fixture builds the old schema rather than applying every migration and
// then dropping reports, because 0005..0009 are non-idempotent ALTERs: a
// fully-migrated database rewound to user_version 3 cannot be migrated again
// (it dies on a duplicate column) and would never reach 0010. A real old
// install genuinely stopped at 3, which is the state built here.
func TestMigrateRepairsMissingReports(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old-v3.db")
	ctx := context.Background()
	names := mustMigrationNames(t)
	if len(names) < 4 {
		t.Fatalf("migrations = %v, want at least 0001..0004 plus the repair", names)
	}

	db, err := sql.Open("sqlite", path+"?_foreign_keys=on&_journal_mode=WAL")
	if err != nil {
		t.Fatalf("open old db: %v", err)
	}
	// 0001 and 0002 kept their numbers, so an old install has exactly these.
	for i, name := range names[:2] {
		body, err := migrations.ReadFile(migrationsDir + "/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := db.Exec(string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := db.Exec("PRAGMA user_version = " + strconv.Itoa(i+1)); err != nil {
			t.Fatalf("record %s: %v", name, err)
		}
	}
	// The old 0003 was settings; the same DDL now lives in 0004_settings.sql.
	// Applying it as the third file is what an old install recorded.
	settings, err := migrations.ReadFile(migrationsDir + "/0004_settings.sql")
	if err != nil {
		t.Fatalf("read 0004_settings.sql: %v", err)
	}
	if _, err := db.Exec(string(settings)); err != nil {
		t.Fatalf("apply old 0003 settings: %v", err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatalf("record old version 3: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO apps (id, name, kind, root, created)
		VALUES (1, 'legacy', 'desktop', '/srv/legacy', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert legacy app: %v", err)
	}
	// The broken state: user_version says 3 files are in, and reports is not one
	// of the tables they made.
	if _, err := db.Exec(`SELECT 1 FROM reports LIMIT 1`); err == nil {
		t.Fatal("fixture has a reports table; it does not reproduce the renumbering bug")
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close old db: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open after old numbering: %v", err)
	}
	defer s.Close()

	if v := userVersion(t, s); v != wantVersion(t) {
		t.Fatalf("user_version = %d, want %d", v, wantVersion(t))
	}
	var exists int
	if err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'reports'`).Scan(&exists); err != nil {
		t.Fatalf("look for reports: %v", err)
	}
	if exists != 1 {
		t.Fatal("reports table was not repaired by 0010")
	}

	app, err := s.CreateApp(ctx, App{Name: "healed", Kind: "desktop", Root: "/srv/healed"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	want := dragnet.Report{
		Target: "/srv/healed", Kind: "folder", ScannedAt: time.Unix(30, 0).UTC(),
		Files: 3, Bytes: 2048, Duration: 900 * time.Millisecond,
		Notes: []string{"stack: Go"},
		Findings: []dragnet.Finding{{
			ID: "F-001", Severity: dragnet.High, Category: dragnet.CatSecret,
			Location: dragnet.Location{File: "src/a.go", Line: 9},
			Evidence: "sk-...", Why: "ships", Fix: "move it",
		}},
	}
	if err := s.SaveReport(ctx, app.ID, want); err != nil {
		t.Fatalf("SaveReport after repair: %v", err)
	}
	got, ok, err := s.LoadReport(ctx, app.ID)
	if err != nil {
		t.Fatalf("LoadReport after repair: %v", err)
	}
	if !ok {
		t.Fatal("LoadReport found nothing after repair")
	}
	if got.Target != want.Target || got.Kind != want.Kind || got.Files != want.Files ||
		got.Bytes != want.Bytes || got.Duration != want.Duration || !got.ScannedAt.Equal(want.ScannedAt) {
		t.Fatalf("report after repair = %+v, want %+v", got, want)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("findings after repair = %+v, want the one finding", got.Findings)
	}
	wantAssessed := dragnet.Assess(want)
	gotF, wantF := got.Findings[0], wantAssessed.Findings[0]
	gotF.Atoms, wantF.Atoms = nil, nil
	if !reflect.DeepEqual(gotF, wantF) {
		t.Fatalf("findings after repair = %+v, want %+v", got.Findings, wantAssessed.Findings)
	}

	// UpdateApp touches reports when the target moves; the healed install must
	// survive that too.
	moved := "/srv/healed-v2"
	if _, err := s.UpdateApp(ctx, app.ID, AppPatch{Root: &moved}); err != nil {
		t.Fatalf("UpdateApp after repair: %v", err)
	}
	if _, ok, err := s.LoadReport(ctx, app.ID); err != nil || ok {
		t.Fatalf("moved app after repair: ok=%v err=%v", ok, err)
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

// A database created before migration 0002 (user_version 1, single-column
// findings id) must keep its rows when the rebuild runs, which is the upgrade
// every existing install goes through.
func TestMigrateFromV1KeepsFindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")

	// Build a v1 database by hand: 0001 only, then stop.
	db, err := sql.Open("sqlite", path+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	body, err := migrations.ReadFile(migrationsDir + "/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(body)); err != nil {
		t.Fatalf("apply 0001: %v", err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO apps (id, name, kind, created) VALUES (7, 'old', 'web', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO findings (id, app_id, severity, category, file, line, evidence, why, fix, created)
		 VALUES ('F-001', 7, 'high', 'secret', 'src/a.ts', 4, 'sk-...', 'ships', 'move', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open after v1: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	if v := userVersion(t, s); v != wantVersion(t) {
		t.Fatalf("user_version = %d, want %d", v, wantVersion(t))
	}
	rep, ok, err := s.LoadReport(ctx, 7)
	if err != nil {
		t.Fatalf("LoadReport: %v", err)
	}
	// The v1 row was written by an older build with no reports row, so the
	// findings are readable but the report itself is unknown.
	if ok {
		t.Fatalf("LoadReport ok = true (%+v), want false for a pre-0003 row", rep)
	}

	var (
		evidence string
		line     int
	)
	if err := s.DB.QueryRowContext(ctx,
		`SELECT evidence, line FROM findings WHERE app_id = 7 AND id = 'F-001'`).Scan(&evidence, &line); err != nil {
		t.Fatalf("finding did not survive the rebuild: %v", err)
	}
	if evidence != "sk-..." || line != 4 {
		t.Fatalf("finding = (%q, %d), want the v1 row unchanged", evidence, line)
	}

	// And the new key is in force: app 8 may hold its own F-001.
	if _, err := s.CreateApp(ctx, App{Name: "new", Kind: "web"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx,
		`INSERT INTO findings (id, app_id, severity, category, evidence, why, fix, created)
		 VALUES ('F-001', 8, 'low', 'debug_artifact', 'console.log', 'noise', 'strip', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("second app cannot hold F-001: %v", err)
	}
}

func TestOpenProtectsTheDatabaseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := st.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode = %o, want 600", got)
	}
}
