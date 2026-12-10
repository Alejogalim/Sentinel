package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// TestMigrationBackfillsCasesFromReports builds a database at the schema just
// before 0031, writes reports that predate cases, then opens it through the
// normal migration path. Every distinct (app, suspect) must become one case and
// every report must be attached to it.
func TestMigrationBackfillsCasesFromReports(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel.db")
	db, err := sql.Open("sqlite", path+"?_busy_timeout=5000&_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	names, err := migrationNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) < 31 || names[len(names)-1] != "0031_lineup_cases.sql" {
		t.Fatalf("migration list ends at %v, want 0031_lineup_cases.sql", names)
	}
	if _, err := db.Exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied TEXT NOT NULL) STRICT`); err != nil {
		t.Fatal(err)
	}
	for _, name := range names[:len(names)-1] {
		body, err := migrations.ReadFile(migrationsDir + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := applyMigration(db, name, string(body), false); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	ctx := context.Background()
	res, err := db.ExecContext(ctx, `INSERT INTO apps (name, kind, created) VALUES ('shop', 'web', ?)`, formatTime(time.Now().UTC()))
	if err != nil {
		t.Fatal(err)
	}
	appID, _ := res.LastInsertId()
	insert := func(url, root, created string) {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO lineup_reports (app_id, suspect_url, suspect_root, created, similarity, hits, report)
			 VALUES (?, ?, ?, ?, 0.4, 0, '{}')`, appID, nullString(url), nullString(root), created); err != nil {
			t.Fatal(err)
		}
	}
	insert("https://copy.example", "", "2026-12-01T10:00:00Z")
	insert("https://copy.example", "", "2026-12-02T10:00:00Z")
	insert("", "/tmp/other", "2026-12-03T10:00:00Z")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated database: %v", err)
	}
	defer st.Close()

	cases, err := st.ListLineupCases(ctx, appID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 2 {
		t.Fatalf("cases = %+v, want one per distinct suspect (2)", cases)
	}
	byURL := map[string]LineupCase{}
	for _, c := range cases {
		byURL[c.SuspectURL+c.SuspectRoot] = c
		if c.SuspectURL == "https://copy.example" && c.Title != "https://copy.example" {
			t.Errorf("case title = %q, want the suspect", c.Title)
		}
	}
	if c, ok := byURL["https://copy.example"]; !ok || c.Source != CaseSourceManual || c.Status != CaseOpen {
		t.Errorf("url case = %+v", c)
	}
	rows, err := st.ListLineupReports(ctx, appID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("reports = %d, want 3", len(rows))
	}
	for _, r := range rows {
		if r.CaseID == 0 {
			t.Errorf("report %d was not attached to a case", r.ID)
		}
	}
}

// TestLineupCaseLifecycle covers the API the routes call: create, find, update,
// notices, profile, notes and the cascading delete.
func TestLineupCaseLifecycle(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	app, err := s.CreateApp(ctx, App{Name: "shop", Kind: "web", URL: "https://shop.example"})
	if err != nil {
		t.Fatal(err)
	}

	c, err := s.CreateLineupCase(ctx, LineupCase{
		AppID: app.ID, SuspectURL: "https://copy.example", Source: CaseSourceNightscope, SourceRef: "gh:acme/shop",
		Commit: "abc1234", Path: "src/app.ts",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Title != "https://copy.example" || c.Status != CaseOpen {
		t.Errorf("created case = %+v", c)
	}
	if c.Commit != "abc1234" || c.Path != "src/app.ts" {
		t.Errorf("created case revision = %q/%q, want the hit's", c.Commit, c.Path)
	}
	found, err := s.FindLineupCase(ctx, app.ID, "https://copy.example", "", "")
	if err != nil || found.ID != c.ID || found.Commit != "abc1234" || found.Path != "src/app.ts" {
		t.Fatalf("find = %+v, %v; want case %d with its revision", found, err, c.ID)
	}
	if _, err := s.FindLineupCase(ctx, app.ID, "https://other.example", "", ""); err != ErrNotFound {
		t.Errorf("find of a new suspect = %v, want ErrNotFound", err)
	}
	if _, err := s.FindLineupCase(ctx, app.ID, "", "", ""); err != ErrNotFound {
		t.Errorf("find with no identifier = %v, want ErrNotFound", err)
	}

	strength := string("proof")
	host := "vercel"
	status := CaseNoticeReady
	c, err = s.UpdateLineupCase(ctx, c.ID, LineupCasePatch{Strength: &strength, Host: &host, Status: &status})
	if err != nil {
		t.Fatal(err)
	}
	if c.Strength != "proof" || c.Host != "vercel" || c.Status != CaseNoticeReady {
		t.Errorf("updated case = %+v", c)
	}
	commit, path := "def5678", "src/other.ts"
	c, err = s.UpdateLineupCase(ctx, c.ID, LineupCasePatch{Commit: &commit, Path: &path})
	if err != nil {
		t.Fatal(err)
	}
	if c.Commit != "def5678" || c.Path != "src/other.ts" {
		t.Errorf("patched case revision = %q/%q", c.Commit, c.Path)
	}
	bad := "nonsense"
	if _, err := s.UpdateLineupCase(ctx, c.ID, LineupCasePatch{Status: &bad}); err == nil {
		t.Error("an unknown status was accepted")
	}

	reportID, err := s.SaveLineupReport(ctx, LineupRecord{
		AppID: app.ID, CaseID: c.ID, Strength: "proof", SuspectURL: "https://copy.example", Body: []byte(`{"v":2}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	nid, err := s.SaveLineupNotice(ctx, LineupNotice{
		CaseID: c.ID, ReportID: reportID, Channel: "vercel", Recipient: "abuse@vercel.com",
		Subject: "DMCA notice", Body: "Please remove the copy.",
	})
	if err != nil {
		t.Fatal(err)
	}
	notices, err := s.ListLineupNotices(ctx, c.ID)
	if err != nil || len(notices) != 1 || notices[0].SentAt != nil {
		t.Fatalf("notices = %+v, err %v", notices, err)
	}
	gotCase, err := s.MarkLineupNoticeSent(ctx, nid, time.Now().UTC())
	if err != nil || gotCase != c.ID {
		t.Fatalf("mark sent = case %d, %v; want %d", gotCase, err, c.ID)
	}
	if got, _ := s.GetLineupCase(ctx, c.ID); got.Status != CaseNoticeSent {
		t.Errorf("case status = %q, want notice_sent", got.Status)
	}

	if err := s.SaveLineupProfile(ctx, LineupProfile{Name: "Ada", Email: "ada@example.com"}); err != nil {
		t.Fatal(err)
	}
	p, err := s.GetLineupProfile(ctx)
	if err != nil || p.Name != "Ada" || p.Email != "ada@example.com" {
		t.Fatalf("profile = %+v, err %v", p, err)
	}

	note, err := s.AddLineupCaseNote(ctx, LineupCaseNote{CaseID: c.ID, Author: NoteAuthorAgent, Text: "pages 13-25 carry your rows"})
	if err != nil {
		t.Fatal(err)
	}
	if note.ID == 0 || note.Author != NoteAuthorAgent {
		t.Errorf("note = %+v", note)
	}
	notes, err := s.ListLineupCaseNotes(ctx, c.ID)
	if err != nil || len(notes) != 1 || notes[0].Text != "pages 13-25 carry your rows" {
		t.Fatalf("notes = %+v, err %v", notes, err)
	}

	ids, err := s.DeleteLineupCase(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != reportID {
		t.Errorf("deleted report ids = %v, want [%d]", ids, reportID)
	}
	if _, err := s.GetLineupCase(ctx, c.ID); err != ErrNotFound {
		t.Errorf("case survived delete: %v", err)
	}
	if rows, _ := s.ListLineupReports(ctx, app.ID); len(rows) != 0 {
		t.Errorf("reports survived delete: %+v", rows)
	}
	if notices, _ := s.ListLineupNotices(ctx, c.ID); len(notices) != 0 {
		t.Errorf("notices survived delete: %+v", notices)
	}
	if notes, _ := s.ListLineupCaseNotes(ctx, c.ID); len(notes) != 0 {
		t.Errorf("notes survived delete: %+v", notes)
	}
}
