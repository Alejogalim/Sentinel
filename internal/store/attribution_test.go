package store

import (
	"context"
	"testing"
	"time"
)

// openTest is the store the other attribution tests share: in-memory, migrated,
// closed by the test.
func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestSaveAttributionUpsertsAndKeepsFirstSeen(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	first := time.Date(2026, 12, 8, 11, 45, 0, 0, time.UTC)

	rec := Attribution{
		ID: "s_abc", FirstSeen: first, LastSeen: first, Requests: 1,
		Risk: 0.99, Level: 2, UA: "opencode/latest/2.4.5/cli", IP: "127.0.0.1",
		Reason: "cookie-less request flood from this address", Signals: []string{"cookieless_flood"},
	}
	if err := st.SaveAttribution(ctx, rec); err != nil {
		t.Fatalf("SaveAttribution: %v", err)
	}

	// A later write moves last_seen and the counters, never first_seen: the
	// first time a client was seen is what an evidence pack cites.
	later := rec
	later.LastSeen = first.Add(2 * time.Minute)
	later.Requests = 9
	later.Level = 3
	later.Signals = []string{"cookieless_flood", "budget"}
	if err := st.SaveAttribution(ctx, later); err != nil {
		t.Fatalf("SaveAttribution (upsert): %v", err)
	}

	got, err := st.AttributionByID(ctx, []string{"s_abc"})
	if err != nil {
		t.Fatalf("AttributionByID: %v", err)
	}
	a, ok := got["s_abc"]
	if !ok {
		t.Fatal("session not stored")
	}
	if !a.FirstSeen.Equal(first) {
		t.Fatalf("first_seen = %v, want %v", a.FirstSeen, first)
	}
	if a.Requests != 9 || a.Level != 3 {
		t.Fatalf("row = %+v, want the newer requests and level", a)
	}
	if len(a.Signals) != 2 {
		t.Fatalf("signals = %v, want both", a.Signals)
	}
}

func TestAttributionByIDDoesNotInventMissingSessions(t *testing.T) {
	st := openTest(t)
	got, err := st.AttributionByID(context.Background(), []string{"s_missing"})
	if err != nil {
		t.Fatalf("AttributionByID: %v", err)
	}
	if _, ok := got["s_missing"]; ok {
		t.Fatal("a session that was never stored came back as a row; missing must stay missing")
	}
}

func TestSaveAttributionRequiresAnIdentity(t *testing.T) {
	st := openTest(t)
	err := st.SaveAttribution(context.Background(), Attribution{ID: "s_abc", FirstSeen: time.Now()})
	if err == nil {
		t.Fatal("stored a session with neither address nor user agent")
	}
}

func TestSaveAttributionEventRejectsUnknownKinds(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	if err := st.SaveAttributionEvent(ctx, time.Now(), "s_abc", "c_1", "decoy_hit", "/api/x", "r", 1, 2); err != nil {
		t.Fatalf("decoy_hit: %v", err)
	}
	if err := st.SaveAttributionEvent(ctx, time.Now(), "s_abc", "c_1", "made_up", "/api/x", "", 0, 0); err == nil {
		t.Fatal("an unknown event kind was stored")
	}
}

func TestRetentionSweepRemovesTheAddressAndKeepsTheHash(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	now := time.Now()
	old := Attribution{
		ID: "s_old", FirstSeen: now.Add(-40 * 24 * time.Hour), LastSeen: now.Add(-31 * 24 * time.Hour),
		Requests: 12, Risk: 1, Level: 3, UA: "opencode/1", IP: "203.0.113.7", IPHash: "h1",
	}
	fresh := Attribution{
		ID: "s_fresh", FirstSeen: now, LastSeen: now,
		Requests: 1, Risk: 1, Level: 2, UA: "opencode/1", IP: "203.0.113.8", IPHash: "h2",
	}
	for _, a := range []Attribution{old, fresh} {
		if err := st.SaveAttribution(ctx, a); err != nil {
			t.Fatal(err)
		}
	}

	n, err := st.RetentionSweep(ctx, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("RetentionSweep: %v", err)
	}
	if n != 1 {
		t.Fatalf("swept %d rows, want 1", n)
	}

	rows, err := st.AttributionByID(ctx, []string{"s_old", "s_fresh"})
	if err != nil {
		t.Fatal(err)
	}
	if rows["s_old"].IP != "" {
		t.Fatalf("old address kept: %q", rows["s_old"].IP)
	}
	if rows["s_old"].IPHash != "h1" {
		t.Fatalf("old hash lost: %q — recognition would stop working", rows["s_old"].IPHash)
	}
	if rows["s_old"].Level != 3 {
		t.Fatalf("old level = %d, want the judgement kept", rows["s_old"].Level)
	}
	if rows["s_fresh"].IP != "203.0.113.8" {
		t.Fatalf("recent address removed: %q", rows["s_fresh"].IP)
	}
}

func TestClearAttributionUnflagsWithoutDeletingTheRow(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	now := time.Now()
	rec := Attribution{
		ID: "s_flag", FirstSeen: now, LastSeen: now, Requests: 5, Risk: 1, Level: 3,
		UA: "opencode/1", IP: "203.0.113.7", IPHash: "h1", Signals: []string{"reputation"},
	}
	if err := st.SaveAttribution(ctx, rec); err != nil {
		t.Fatal(err)
	}
	n, err := st.ClearAttribution(ctx, "203.0.113.7", "")
	if err != nil {
		t.Fatalf("ClearAttribution: %v", err)
	}
	if n != 1 {
		t.Fatalf("cleared %d rows, want 1", n)
	}
	got, err := st.AttributionByID(ctx, []string{"s_flag"})
	if err != nil {
		t.Fatal(err)
	}
	a := got["s_flag"]
	if a.Level != 0 || a.Risk != 0 || len(a.Signals) != 0 {
		t.Fatalf("row still flagged: %+v", a)
	}
	if a.UA != "opencode/1" || a.IP != "203.0.113.7" {
		t.Fatal("clearing removed the evidence, not just the judgement")
	}

	// Clearing by hash is the only way once retention has removed the address.
	if _, err := st.ClearAttribution(ctx, "", "h1"); err != nil {
		t.Fatalf("ClearAttribution by hash: %v", err)
	}
}

func TestAppLicenseAndContactRoundTrip(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	app, err := st.CreateApp(ctx, App{Name: "Tradequote", Kind: "web", URL: "https://example.org", License: "All rights reserved.", Contact: "legal@example.org"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	got, err := st.GetApp(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.License != "All rights reserved." || got.Contact != "legal@example.org" {
		t.Fatalf("app = %+v, want the terms stored", got)
	}
	// A patch changes only what it names.
	newLicense := "MIT"
	updated, err := st.UpdateApp(ctx, app.ID, AppPatch{License: &newLicense})
	if err != nil {
		t.Fatalf("UpdateApp: %v", err)
	}
	if updated.License != "MIT" || updated.Contact != "legal@example.org" {
		t.Fatalf("patched app = %+v, want licence changed and contact kept", updated)
	}
}

// The warm-start query must return exactly what scanAttribution reads. It did
// not: it was missing `tls`, so every restart silently began with an empty
// reputation ("expected 13 destination arguments in Scan, not 14").
func TestRecentAttributionReturnsEveryColumn(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	now := time.Now()
	rec := Attribution{
		ID: "s_recent", FirstSeen: now.Add(-time.Hour), LastSeen: now,
		Requests: 4, Risk: 0.5, Level: 2, UA: "opencode/1", IP: "203.0.113.7",
		IPHash: "h1", TLSFP: "fp123", Records: 12, Reason: "bulk read",
		Signals: []string{"bulk"},
	}
	if err := st.SaveAttribution(ctx, rec); err != nil {
		t.Fatal(err)
	}
	rows, err := st.RecentAttribution(ctx, now.Add(-2*time.Hour), 10)
	if err != nil {
		t.Fatalf("RecentAttribution: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	got := rows[0]
	if got.TLSFP != "fp123" || got.IPHash != "h1" || got.Records != 12 || got.Reason != "bulk read" {
		t.Fatalf("row = %+v, want every column the scan reads", got)
	}
}
