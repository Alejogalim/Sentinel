package store

import (
	"context"
	"testing"
	"time"
)

// TestPerimeterTargetLifecycle covers the row the setup card writes and every
// later step: a pending target, the address it is given, the background probe's
// answer, the ledger offset, and removal.
func TestPerimeterTargetLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "quotes", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	pending, err := s.CreatePerimeterTarget(ctx, PerimeterTarget{AppID: app.ID, Kind: "remote"})
	if err != nil {
		t.Fatalf("CreatePerimeterTarget: %v", err)
	}
	if pending.ID == 0 || pending.CreatedAt.IsZero() {
		t.Fatalf("created target = %+v", pending)
	}

	if got, ok, err := s.PerimeterTargetForApp(ctx, app.ID); err != nil || !ok || got.ID != pending.ID {
		t.Fatalf("PerimeterTargetForApp = %+v ok=%v err=%v", got, ok, err)
	}

	if err := s.UpdatePerimeterTargetEndpoints(ctx, pending.ID, "https://perimeter.example.com:7701", "https://quotes.example.com"); err != nil {
		t.Fatalf("UpdatePerimeterTargetEndpoints: %v", err)
	}
	got, ok, err := s.PerimeterTargetByID(ctx, pending.ID)
	if err != nil || !ok {
		t.Fatalf("PerimeterTargetByID: ok=%v err=%v", ok, err)
	}
	if got.AdminURL != "https://perimeter.example.com:7701" || got.PublicURL != "https://quotes.example.com" {
		t.Fatalf("endpoints = %q %q", got.AdminURL, got.PublicURL)
	}
	if got.LastOKAt.IsZero() == false {
		t.Fatalf("a fresh target calls itself connected: %+v", got)
	}

	okAt := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	if err := s.MarkPerimeterTarget(ctx, pending.ID, okAt, ""); err != nil {
		t.Fatalf("MarkPerimeterTarget: %v", err)
	}
	got, _, _ = s.PerimeterTargetByID(ctx, pending.ID)
	if !got.LastOKAt.Equal(okAt) || got.LastError != "" {
		t.Fatalf("after a successful probe = %+v", got)
	}
	if err := s.MarkPerimeterTarget(ctx, pending.ID, time.Time{}, "cannot reach perimeter.example.com:7701"); err != nil {
		t.Fatalf("MarkPerimeterTarget failure: %v", err)
	}
	got, _, _ = s.PerimeterTargetByID(ctx, pending.ID)
	if got.LastError == "" || !got.LastOKAt.Equal(okAt) {
		t.Fatalf("a failed probe must keep the last good time: %+v", got)
	}

	if err := s.SetPerimeterTargetLedgerOffset(ctx, pending.ID, 42); err != nil {
		t.Fatalf("SetPerimeterTargetLedgerOffset: %v", err)
	}
	got, _, _ = s.PerimeterTargetByID(ctx, pending.ID)
	if got.LedgerOffset != 42 {
		t.Fatalf("ledger offset = %d", got.LedgerOffset)
	}

	if err := s.DeletePerimeterTarget(ctx, pending.ID); err != nil {
		t.Fatalf("DeletePerimeterTarget: %v", err)
	}
	if _, ok, _ := s.PerimeterTargetByID(ctx, pending.ID); ok {
		t.Fatal("a deleted target is still there")
	}
	if err := s.DeletePerimeterTarget(ctx, pending.ID); err != ErrNotFound {
		t.Fatalf("deleting twice = %v, want ErrNotFound", err)
	}
}

// TestPerimeterTargetRejectsStoredLocal: the local gateway is implicit and must
// never become a row with a token.
func TestPerimeterTargetRejectsStoredLocal(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "quotes", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePerimeterTarget(ctx, PerimeterTarget{AppID: app.ID, Kind: "local"}); err == nil {
		t.Fatal("a local target was stored")
	}
	if _, err := s.CreatePerimeterTarget(ctx, PerimeterTarget{Kind: "remote"}); err == nil {
		t.Fatal("a target without an app was stored")
	}
}

// TestPerimeterAlertSettingsRoundTrip: a fresh install has the four outcome types
// on, and a save replaces them.
func TestPerimeterAlertSettingsRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	set, err := s.PerimeterAlertSettings(ctx)
	if err != nil {
		t.Fatalf("PerimeterAlertSettings: %v", err)
	}
	if !set.Desktop || !set.Types["stopped"] || !set.Types["mark"] || !set.Types["attack"] || !set.Types["gateway_down"] {
		t.Fatalf("defaults = %+v", set)
	}

	want := PerimeterAlertSettings{
		Desktop:    false,
		Types:      map[string]bool{"stopped": true},
		QuietStart: "22:30",
		QuietEnd:   "07:00",
	}
	if err := s.SavePerimeterAlertSettings(ctx, want); err != nil {
		t.Fatalf("SavePerimeterAlertSettings: %v", err)
	}
	got, err := s.PerimeterAlertSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Desktop != want.Desktop || got.QuietStart != want.QuietStart || got.QuietEnd != want.QuietEnd {
		t.Fatalf("saved = %+v", got)
	}
	if !got.Types["stopped"] || got.Types["mark"] || got.Types["attack"] {
		t.Fatalf("types = %+v", got.Types)
	}
}

// TestPerimeterSelftestRoundTrip: the last answer is replaced, not appended, and
// deleting the app drops it.
func TestPerimeterSelftestRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "quotes", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)
	if err := s.SavePerimeterSelftest(ctx, app.ID, []byte(`{"pass":false,"bypass":true}`), at); err != nil {
		t.Fatalf("SavePerimeterSelftest: %v", err)
	}
	if err := s.SavePerimeterSelftest(ctx, app.ID, []byte(`{"pass":true}`), at.Add(time.Minute)); err != nil {
		t.Fatalf("second save: %v", err)
	}
	body, gotAt, found, err := s.PerimeterSelftest(ctx, app.ID)
	if err != nil || !found {
		t.Fatalf("PerimeterSelftest: found=%v err=%v", found, err)
	}
	if string(body) != `{"pass":true}` || !gotAt.Equal(at.Add(time.Minute)) {
		t.Fatalf("stored self-test = %s at %v", body, gotAt)
	}
	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}
	if _, _, found, _ := s.PerimeterSelftest(ctx, app.ID); found {
		t.Fatal("the self-test outlived its app")
	}
}
