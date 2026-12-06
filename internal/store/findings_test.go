package store

import (
	"context"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// newTestStore opens a fresh in-memory store with every migration applied.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func sampleFindings() []dragnet.Finding {
	return []dragnet.Finding{
		{
			ID: "F-001", Severity: dragnet.Critical, Category: dragnet.CatSecret,
			Location: dragnet.Location{File: "src/config.ts", Line: 5},
			Evidence: "[API_KEY_1]", Why: "readable by every visitor", Fix: "move it server-side",
		},
		{
			ID: "F-002", Severity: dragnet.Medium, Category: dragnet.CatEndpoints,
			Location: dragnet.Location{URL: "http://localhost:8000/app.js", Line: 9},
			Evidence: "/api/materials", Why: "route map", Fix: "coarse endpoints",
		},
	}
}

func TestSaveFindingsReplacesPerApp(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	a, err := s.CreateApp(ctx, App{Name: "one", Kind: "web", URL: "http://localhost:8000"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateApp(ctx, App{Name: "two", Kind: "desktop", Root: "/tmp/two"})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.SaveFindings(ctx, a.ID, sampleFindings()); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Both apps number findings from F-001: the schema must allow that, which is
	// the whole reason for the per-app primary key.
	if err := s.SaveFindings(ctx, b.ID, sampleFindings()); err != nil {
		t.Fatalf("second app with the same finding ids: %v", err)
	}

	got, err := s.ListFindings(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	if got[0].ID != "F-001" || got[0].Severity != dragnet.Critical {
		t.Errorf("worst first: got %q %q", got[0].ID, got[0].Severity)
	}
	if got[0].Location.File != "src/config.ts" || got[0].Location.Line != 5 {
		t.Errorf("file location lost: %+v", got[0].Location)
	}
	if got[1].Location.URL == "" {
		t.Errorf("url location lost: %+v", got[1].Location)
	}

	// A second scan replaces rather than accumulating: an old leak must not
	// survive into the new report.
	if err := s.SaveFindings(ctx, a.ID, sampleFindings()[:1]); err != nil {
		t.Fatal(err)
	}
	got, _ = s.ListFindings(ctx, a.ID)
	if len(got) != 1 {
		t.Fatalf("after replace: %d findings, want 1", len(got))
	}
	// The other app is untouched.
	if other, _ := s.ListFindings(ctx, b.ID); len(other) != 2 {
		t.Fatalf("other app lost findings: %d", len(other))
	}
}

func TestDeleteAndUpdateApp(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	app, err := s.CreateApp(ctx, App{Name: "typo", Kind: "web", URL: "http://localhost:9000"})
	if err != nil {
		t.Fatal(err)
	}
	name := "fixed"
	url := "http://localhost:8000"
	updated, err := s.UpdateApp(ctx, app.ID, AppPatch{Name: &name, URL: &url})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Name != "fixed" || updated.URL != url || updated.Kind != "web" {
		t.Fatalf("update result = %+v", updated)
	}

	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	apps, _ := s.ListApps(ctx)
	if len(apps) != 0 {
		t.Fatalf("app still listed after delete: %+v", apps)
	}
	if err := s.DeleteApp(ctx, app.ID); err == nil {
		t.Fatal("deleting a missing app should error")
	}
}
