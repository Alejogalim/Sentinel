package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"
)

// TestFortifySettingsRoundTrip covers the ordinary path: a row is absent until
// saved, what was saved comes back, and a second save replaces it.
func TestFortifySettingsRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "fortify", Kind: "web", Root: "/tmp/fortify"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	if _, ok, err := s.FortifySettings(ctx, app.ID); err != nil || ok {
		t.Fatalf("empty FortifySettings: ok=%v err=%v, want false/nil", ok, err)
	}

	want := FortifySettingsRow{
		CanonicalURL: "https://quotes.example.com/",
		Contact:      "owner@quotes.example.com",
		License:      "All rights reserved.",
		TrapPrefix:   "/legacy-export",
	}
	if err := s.SaveFortifySettings(ctx, app.ID, want); err != nil {
		t.Fatalf("SaveFortifySettings: %v", err)
	}
	got, ok, err := s.FortifySettings(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("FortifySettings after save: ok=%v err=%v", ok, err)
	}
	if got.CanonicalURL != want.CanonicalURL || got.Contact != want.Contact ||
		got.License != want.License || got.TrapPrefix != want.TrapPrefix {
		t.Fatalf("FortifySettings = %+v, want %+v", got, want)
	}
	if got.Updated.IsZero() {
		t.Fatal("FortifySettings returned a zero Updated")
	}

	next := FortifySettingsRow{CanonicalURL: "https://other.example.com/", TrapPrefix: "/archive-v1"}
	if err := s.SaveFortifySettings(ctx, app.ID, next); err != nil {
		t.Fatalf("SaveFortifySettings second: %v", err)
	}
	got, _, err = s.FortifySettings(ctx, app.ID)
	if err != nil {
		t.Fatalf("FortifySettings second: %v", err)
	}
	if got.CanonicalURL != next.CanonicalURL || got.TrapPrefix != next.TrapPrefix {
		t.Fatalf("second save = %+v, want %+v", got, next)
	}
	if got.Contact != "" || got.License != "" {
		t.Fatalf("second save kept %q/%q, want them replaced with empty", got.Contact, got.License)
	}
}

// TestFortifySettingsKeepsTrapPrefix is the one field with a constraint of its
// own: an empty value in a save must not move a prefix that is already deployed.
func TestFortifySettingsKeepsTrapPrefix(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "prefix", Kind: "web", Root: "/tmp/prefix"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	if err := s.SaveFortifySettings(ctx, app.ID, FortifySettingsRow{TrapPrefix: "/legacy-export"}); err != nil {
		t.Fatalf("SaveFortifySettings: %v", err)
	}
	if err := s.SaveFortifySettings(ctx, app.ID, FortifySettingsRow{Contact: "a@b.example"}); err != nil {
		t.Fatalf("SaveFortifySettings second: %v", err)
	}
	got, _, err := s.FortifySettings(ctx, app.ID)
	if err != nil {
		t.Fatalf("FortifySettings: %v", err)
	}
	if got.TrapPrefix != "/legacy-export" {
		t.Fatalf("TrapPrefix = %q, want it kept", got.TrapPrefix)
	}
	if got.Contact != "a@b.example" {
		t.Fatalf("Contact = %q, want the new value", got.Contact)
	}
}

// TestFortifySettingsPerApp checks the row is keyed by app: saving one app must
// not show up on another.
func TestFortifySettingsPerApp(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	one, err := s.CreateApp(ctx, App{Name: "one", Kind: "web", Root: "/tmp/one"})
	if err != nil {
		t.Fatalf("CreateApp one: %v", err)
	}
	two, err := s.CreateApp(ctx, App{Name: "two", Kind: "web", Root: "/tmp/two"})
	if err != nil {
		t.Fatalf("CreateApp two: %v", err)
	}
	if err := s.SaveFortifySettings(ctx, one.ID, FortifySettingsRow{TrapPrefix: "/legacy-export"}); err != nil {
		t.Fatalf("SaveFortifySettings one: %v", err)
	}
	if _, ok, err := s.FortifySettings(ctx, two.ID); err != nil || ok {
		t.Fatalf("app two sees a row: ok=%v err=%v", ok, err)
	}
}

// TestFortifySettingsRequiresApp rejects the one input the schema cannot: a
// missing app id.
func TestFortifySettingsRequiresApp(t *testing.T) {
	s := newTestStore(t)
	err := s.SaveFortifySettings(context.Background(), 0, FortifySettingsRow{Contact: "a@b.example"})
	if err == nil {
		t.Fatal("SaveFortifySettings(0) = nil, want an error")
	}
	var invalid InvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("error = %T, want InvalidError", err)
	}
}

// TestFortifySettingsCascade checks deleting an app removes its settings, so a
// new app that reuses the id cannot inherit a trap prefix.
func TestFortifySettingsCascade(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	app, err := s.CreateApp(ctx, App{Name: "gone", Kind: "web", Root: "/tmp/gone"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	if err := s.SaveFortifySettings(ctx, app.ID, FortifySettingsRow{TrapPrefix: "/legacy-export"}); err != nil {
		t.Fatalf("SaveFortifySettings: %v", err)
	}
	if err := s.DeleteApp(ctx, app.ID); err != nil {
		t.Fatalf("DeleteApp: %v", err)
	}
	var n int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM fortify_settings`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("fortify_settings rows after delete = %d, want 0", n)
	}
}

// TestFortifySettingsRowShape pins the JSON the core sends: the UI reads these
// names, so a rename here is a broken plan screen.
func TestFortifySettingsRowShape(t *testing.T) {
	row := FortifySettingsRow{CanonicalURL: "u", Contact: "c", License: "l", TrapPrefix: "p"}
	want := []string{"canonicalUrl", "contact", "license", "trapPrefix", "updated"}
	raw, jerr := json.Marshal(row)
	if jerr != nil {
		t.Fatalf("marshal: %v", jerr)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got := make([]string, 0, len(m))
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %v, want %v", got, want)
	}
}
