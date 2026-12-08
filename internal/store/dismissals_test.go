package store

import (
	"context"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

func dismissApp(t *testing.T, s *Store, name string) App {
	t.Helper()
	app, err := s.CreateApp(context.Background(), App{Name: name, Kind: "desktop", Root: "/tmp/" + name})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

// TestDismissalsListNewestFirstAndUpsert: a re-dismissed fingerprint is updated in
// place, so the list has one row per finding and the newest dismissal leads.
func TestDismissalsListNewestFirstAndUpsert(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "trade")
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	older := Dismissal{Fingerprint: "aaaaaaaaaaaa", Category: dragnet.CatDebug, File: "src/cli.ts", Line: 4, Evidence: "console.log", Created: base}
	newer := Dismissal{Fingerprint: "bbbbbbbbbbbb", Category: dragnet.CatSecret, URL: "https://x.test/a.js", Evidence: "AKIA…", Reason: "fixture", Created: base.Add(time.Hour)}
	for _, d := range []Dismissal{older, newer} {
		if err := s.DismissFinding(ctx, app.ID, d); err != nil {
			t.Fatal(err)
		}
	}
	older.Reason = "terminal tool"
	older.Created = base.Add(2 * time.Hour)
	if err := s.DismissFinding(ctx, app.ID, older); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListDismissals(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d dismissals, want 2 (upsert must not duplicate)", len(got))
	}
	if got[0].Fingerprint != "aaaaaaaaaaaa" || got[0].Reason != "terminal tool" || got[0].Line != 4 || got[0].File != "src/cli.ts" {
		t.Fatalf("newest first / upsert wrong: %+v", got[0])
	}
	if got[1].Fingerprint != "bbbbbbbbbbbb" || got[1].URL != "https://x.test/a.js" || got[1].Line != 0 || got[1].File != "" {
		t.Fatalf("second row wrong: %+v", got[1])
	}
	if !got[0].Created.Equal(base.Add(2 * time.Hour)) {
		t.Fatalf("created = %v, want %v", got[0].Created, base.Add(2*time.Hour))
	}
}

func TestRestoreDismissal(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "trade")
	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "aaaaaaaaaaaa", Category: dragnet.CatDebug, Evidence: "e"}); err != nil {
		t.Fatal(err)
	}

	if ok, err := s.RestoreDismissal(ctx, app.ID, "aaaaaaaaaaaa"); err != nil || !ok {
		t.Fatalf("restore present = %v, %v; want true, nil", ok, err)
	}
	if ok, err := s.RestoreDismissal(ctx, app.ID, "aaaaaaaaaaaa"); err != nil || ok {
		t.Fatalf("restore again = %v, %v; want false, nil", ok, err)
	}
	set, err := s.DismissedSet(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if set == nil || len(set) != 0 {
		t.Fatalf("set after restore = %v, want empty non-nil", set)
	}
}

// TestDismissalsArePerApp: a dismissal names one app's finding; another app that
// has the same fingerprint is unaffected.
func TestDismissalsArePerApp(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a := dismissApp(t, s, "a")
	b := dismissApp(t, s, "b")
	if err := s.DismissFinding(ctx, a.ID, Dismissal{Fingerprint: "aaaaaaaaaaaa", Category: dragnet.CatDebug, Evidence: "e"}); err != nil {
		t.Fatal(err)
	}

	setB, err := s.DismissedSet(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if setB["aaaaaaaaaaaa"] {
		t.Fatal("app b sees app a's dismissal")
	}
	if list, err := s.ListDismissals(ctx, b.ID); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("list for b = %v, %v; want empty non-nil", list, err)
	}
	if ok, err := s.RestoreDismissal(ctx, b.ID, "aaaaaaaaaaaa"); err != nil || ok {
		t.Fatalf("restore on b = %v, %v; want false, nil", ok, err)
	}
}

// TestDeleteAppDropsDismissals: deleting an app takes its dismissals with it.
func TestDeleteAppDropsDismissals(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "trade")
	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "aaaaaaaaaaaa", Category: dragnet.CatDebug, Evidence: "e"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM dragnet_dismissals`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d dismissals survive the app's deletion", n)
	}
}

// TestDismissalSourceIsStoredAndNewestWins: the source comes back as written, an
// empty source is a user dismissal, a re-dismissal takes the newer source, and
// anything else is refused.
func TestDismissalSourceIsStoredAndNewestWins(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "trade")
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "aaaaaaaaaaaa", Category: dragnet.CatDebug, Created: base}); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "bbbbbbbbbbbb", Category: dragnet.CatDebug, Source: DismissedByAgent, Reason: "tooling only", Created: base.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "aaaaaaaaaaaa", Category: dragnet.CatDebug, Source: DismissedByAgent, Created: base.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "cccccccccccc", Category: dragnet.CatDebug, Source: "robot", Created: base}); err == nil {
		t.Fatal("unknown source was accepted")
	}

	got, err := s.ListDismissals(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, d := range got {
		sources[d.Fingerprint] = d.Source
	}
	want := map[string]string{"aaaaaaaaaaaa": DismissedByAgent, "bbbbbbbbbbbb": DismissedByAgent}
	if len(sources) != len(want) || sources["aaaaaaaaaaaa"] != want["aaaaaaaaaaaa"] || sources["bbbbbbbbbbbb"] != want["bbbbbbbbbbbb"] {
		t.Errorf("sources = %v, want %v", sources, want)
	}
}
