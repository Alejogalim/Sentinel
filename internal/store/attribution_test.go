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
	if err := st.SaveAttributionEvent(ctx, time.Now(), "s_abc", "decoy_hit", "/api/x", "r", 1, 2); err != nil {
		t.Fatalf("decoy_hit: %v", err)
	}
	if err := st.SaveAttributionEvent(ctx, time.Now(), "s_abc", "made_up", "/api/x", "", 0, 0); err == nil {
		t.Fatal("an unknown event kind was stored")
	}
}
