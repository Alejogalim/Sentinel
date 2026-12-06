package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveListLoadLineupReport(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	app, err := s.CreateApp(ctx, App{Name: "lineup", Kind: "web", URL: "http://127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateApp(ctx, App{Name: "other", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}

	first, err := s.SaveLineupReport(ctx, LineupRecord{
		AppID: app.ID, SuspectURL: "http://127.0.0.1:8090",
		Created:    time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC),
		Similarity: 0.81, Hits: 3, Body: []byte(`{"verdict":{"copied":true}}`),
	})
	if err != nil {
		t.Fatalf("SaveLineupReport first: %v", err)
	}
	second, err := s.SaveLineupReport(ctx, LineupRecord{
		AppID: app.ID, SuspectRoot: "/tmp/clone",
		Created:    time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC),
		Similarity: 0.2, Hits: 0, Body: []byte(`{"verdict":{"copied":false}}`),
	})
	if err != nil {
		t.Fatalf("SaveLineupReport second: %v", err)
	}
	if _, err := s.SaveLineupReport(ctx, LineupRecord{
		AppID: other.ID, SuspectURL: "http://127.0.0.1:9999",
		Body: []byte(`{}`),
	}); err != nil {
		t.Fatalf("SaveLineupReport other app: %v", err)
	}
	if first == 0 || second == 0 || first == second {
		t.Fatalf("ids = %d, %d, want distinct non-zero ids", first, second)
	}

	// Newest first, and only this app's rows.
	rows, err := s.ListLineupReports(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("len(rows) = %d, want 2", len(rows))
	}
	if rows[0].ID != second || rows[1].ID != first {
		t.Fatalf("order = [%d %d], want [%d %d] (newest first)", rows[0].ID, rows[1].ID, second, first)
	}
	if rows[0].SuspectRoot != "/tmp/clone" || rows[0].SuspectURL != "" {
		t.Errorf("a folder suspect read back as %+v", rows[0])
	}
	if rows[1].SuspectURL != "http://127.0.0.1:8090" || rows[1].Similarity != 0.81 || rows[1].Hits != 3 {
		t.Errorf("summary lost its values: %+v", rows[1])
	}
	if !rows[0].Created.Equal(time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)) {
		t.Errorf("created = %v", rows[0].Created)
	}

	body, err := s.LoadLineupReport(ctx, first)
	if err != nil {
		t.Fatalf("LoadLineupReport: %v", err)
	}
	if string(body) != `{"verdict":{"copied":true}}` {
		t.Errorf("body = %s, want it stored verbatim", body)
	}

	if _, err := s.LoadLineupReport(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing report error = %v, want ErrNotFound", err)
	}

	// An app's reports go when the app does.
	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadLineupReport(ctx, first); !errors.Is(err, ErrNotFound) {
		t.Errorf("after DeleteApp the report is still there: %v", err)
	}
}

func TestSaveLineupReportValidates(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	if _, err := s.SaveLineupReport(ctx, LineupRecord{Body: []byte(`{}`)}); err == nil {
		t.Error("a report with no app was accepted")
	}
	app, err := s.CreateApp(ctx, App{Name: "x", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveLineupReport(ctx, LineupRecord{AppID: app.ID}); err == nil {
		t.Error("a report with no body was accepted")
	}
	// A zero Created is filled in rather than stored as 1970.
	id, err := s.SaveLineupReport(ctx, LineupRecord{AppID: app.ID, Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListLineupReports(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != id || rows[0].Created.Year() < 2020 {
		t.Errorf("rows = %+v", rows)
	}
}

func TestDeleteLineupReport(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	app, err := s.CreateApp(ctx, App{Name: "del", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.SaveLineupReport(ctx, LineupRecord{AppID: app.ID, Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteLineupReport(ctx, id); err != nil {
		t.Fatalf("DeleteLineupReport: %v", err)
	}
	if err := s.DeleteLineupReport(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete = %v, want ErrNotFound", err)
	}
}
