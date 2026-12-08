package store

import (
	"context"
	"errors"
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
	if _, ok := setB["aaaaaaaaaaaa"]; ok {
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

// TestDismissKindsAndExpiry: a kind is stored as written; accepted_risk needs an
// expiry and an unknown kind is refused; an expired dismissal leaves the active
// set but stays in the list, and a structural one never expires.
func TestDismissKindsAndExpiry(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "kinds")
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	past := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	future := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	var invalid InvalidError
	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "aaaaaaaaaaaa", Kind: DismissKindAcceptedRisk, Created: base}); !errors.As(err, &invalid) {
		t.Fatalf("accepted_risk without an expiry: err = %v, want InvalidError", err)
	}
	if err := s.DismissFinding(ctx, app.ID, Dismissal{Fingerprint: "aaaaaaaaaaaa", Kind: "maybe", Created: base}); !errors.As(err, &invalid) {
		t.Fatalf("unknown kind: err = %v, want InvalidError", err)
	}
	for _, d := range []Dismissal{
		{Fingerprint: "bbbbbbbbbbbb", Kind: DismissKindStructural, Created: base},
		{Fingerprint: "cccccccccccc", Kind: DismissKindAcceptedRisk, Expires: &past, Reason: "old", Created: base},
		{Fingerprint: "dddddddddddd", Kind: DismissKindAcceptedRisk, Expires: &future, Reason: "kept", Created: base},
	} {
		if err := s.DismissFinding(ctx, app.ID, d); err != nil {
			t.Fatal(err)
		}
	}

	active, err := s.DismissedSet(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := active["cccccccccccc"]; ok {
		t.Fatal("expired accepted_risk is still in the active set")
	}
	if d := active["bbbbbbbbbbbb"]; d.Kind != DismissKindStructural || !d.Expires.IsZero() {
		t.Fatalf("structural = %+v, want kind structural and no expiry", d)
	}
	if d := active["dddddddddddd"]; d.Kind != DismissKindAcceptedRisk || !d.Expires.Equal(future) {
		t.Fatalf("accepted = %+v, want kind accepted_risk expiring %v", d, future)
	}
	list, err := s.ListDismissals(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("list = %d rows, want 3: expired dismissals stay listed", len(list))
	}
}

// TestLoadReportAppliesDismissals: a stored report reloads with its dismissals
// applied: a false positive is gone, an active accepted_risk is flagged, an
// expired one reopens its finding, and the rule and coverage come back.
func TestLoadReportAppliesDismissals(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "reload")
	future := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

	accepted := dragnet.Finding{ID: "F-1", Severity: dragnet.High, Category: dragnet.CatDebug,
		Location: dragnet.Location{File: "a.ts", Line: 1}, Evidence: "console.log(a)", Rule: "entropy"}
	falsePos := dragnet.Finding{ID: "F-2", Severity: dragnet.Low, Category: dragnet.CatDebug,
		Location: dragnet.Location{File: "b.ts", Line: 2}, Evidence: "console.log(b)"}
	expired := dragnet.Finding{ID: "F-3", Severity: dragnet.Medium, Category: dragnet.CatDebug,
		Location: dragnet.Location{File: "c.ts", Line: 3}, Evidence: "console.log(c)"}
	rep := dragnet.Report{Target: "reload", Kind: "folder", ScannedAt: historyT0, Files: 3,
		Coverage: dragnet.Coverage{Files: 3, Rules: 9}, Findings: []dragnet.Finding{accepted, falsePos, expired}}
	if err := s.SaveReport(ctx, app.ID, rep); err != nil {
		t.Fatal(err)
	}
	for _, d := range []Dismissal{
		{Fingerprint: dragnet.Fingerprint(accepted), Kind: DismissKindAcceptedRisk, Expires: &future, Created: historyT0},
		{Fingerprint: dragnet.Fingerprint(falsePos), Kind: DismissKindFalsePositive, Created: historyT0},
		{Fingerprint: dragnet.Fingerprint(expired), Kind: DismissKindAcceptedRisk, Expires: &past, Created: historyT0},
	} {
		if err := s.DismissFinding(ctx, app.ID, d); err != nil {
			t.Fatal(err)
		}
	}

	got, ok, err := s.LoadReport(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("LoadReport = ok %v, err %v", ok, err)
	}
	byID := map[string]dragnet.Finding{}
	for _, f := range got.Findings {
		byID[f.ID] = f
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: the false positive is removed", len(got.Findings))
	}
	if f := byID["F-1"]; !f.Accepted || f.Rule != "entropy" {
		t.Fatalf("accepted finding = %+v, want accepted with rule entropy", f)
	}
	if f := byID["F-3"]; f.Accepted {
		t.Fatalf("expired acceptance = %+v, want the finding open again", f)
	}
	if got.Coverage.Rules != 9 || got.Exposure == nil {
		t.Fatalf("coverage rules = %d, exposure = %v; want 9 and measured", got.Coverage.Rules, got.Exposure)
	}

	// A row written before coverage was stored has coverage '{}': the report
	// still counts as measured, from its file count.
	if _, err := s.DB.ExecContext(ctx, `UPDATE reports SET coverage = '{}' WHERE app_id = ?`, app.ID); err != nil {
		t.Fatal(err)
	}
	legacy, _, err := s.LoadReport(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Exposure == nil || legacy.Coverage.Files != 3 {
		t.Fatalf("legacy report: exposure = %v, coverage files = %d; want measured with 3 files", legacy.Exposure, legacy.Coverage.Files)
	}
}
