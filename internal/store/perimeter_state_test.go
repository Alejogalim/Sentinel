package store

import (
	"context"
	"testing"
	"time"
)

// openStateStore opens a private in-memory store with every migration applied.
func openStateStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestPerimeterStateRoundTrip(t *testing.T) {
	st := openStateStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	pin := now.Add(23 * time.Hour)

	if err := st.SavePerimeterSession(ctx, PerimeterSessionState{
		Session: "s_1", Client: "c_1", IPHash: "h_1", UA: "python-httpx",
		Level: 3, Hard: true, Records: 610, PinUntil: pin,
		FirstSeen: now.Add(-time.Minute), LastSeen: now,
	}); err != nil {
		t.Fatalf("SavePerimeterSession: %v", err)
	}
	if err := st.SavePerimeterClient(ctx, PerimeterClientState{
		Client: "c_1", IPHash: "h_1", UA: "python-httpx", Level: 2, Hard: true,
		Records: 610, Marks: 10, Attacks: 2, Sessions: 3, Stopped: true,
		Signals: []string{"budget", "ip_budget"}, FirstSeen: now.Add(-time.Minute), LastSeen: now,
	}); err != nil {
		t.Fatalf("SavePerimeterClient: %v", err)
	}
	if err := st.SavePerimeterAddress(ctx, PerimeterAddressState{
		IPHash: "h_1", Records: 700, RecordsSince: now.Add(-time.Hour), PinUntil: pin, LastSeen: now,
	}); err != nil {
		t.Fatalf("SavePerimeterAddress: %v", err)
	}

	state, err := st.LoadPerimeterState(ctx, now.Add(-7*24*time.Hour))
	if err != nil {
		t.Fatalf("LoadPerimeterState: %v", err)
	}
	if len(state.Sessions) != 1 || len(state.Clients) != 1 || len(state.Addresses) != 1 {
		t.Fatalf("state: %d sessions, %d clients, %d addresses", len(state.Sessions), len(state.Clients), len(state.Addresses))
	}
	s := state.Sessions[0]
	if s.Session != "s_1" || s.Client != "c_1" || s.Level != 3 || !s.Hard || s.Records != 610 {
		t.Fatalf("session: %+v", s)
	}
	if !s.PinUntil.Equal(pin) {
		t.Fatalf("pin until %v, want %v", s.PinUntil, pin)
	}
	c := state.Clients[0]
	if c.Client != "c_1" || c.Level != 2 || !c.Hard || !c.Stopped || c.Marks != 10 || c.Attacks != 2 || c.Sessions != 3 {
		t.Fatalf("client: %+v", c)
	}
	if len(c.Signals) != 2 || c.Signals[0] != "budget" {
		t.Fatalf("client signals: %v", c.Signals)
	}
	a := state.Addresses[0]
	if a.Records != 700 || !a.PinUntil.Equal(pin) || !a.RecordsSince.Equal(now.Add(-time.Hour)) {
		t.Fatalf("address: %+v", a)
	}

	// A forget deletes the three rows, so a restart has nothing to restore.
	n, err := st.ForgetPerimeterState(ctx, []string{"s_1"}, []string{"c_1"}, []string{"h_1"})
	if err != nil {
		t.Fatalf("ForgetPerimeterState: %v", err)
	}
	if n != 3 {
		t.Fatalf("forget removed %d rows, want 3", n)
	}
	state, err = st.LoadPerimeterState(ctx, now.Add(-7*24*time.Hour))
	if err != nil {
		t.Fatalf("LoadPerimeterState after forget: %v", err)
	}
	if len(state.Sessions)+len(state.Clients)+len(state.Addresses) != 0 {
		t.Fatalf("forget left state behind: %+v", state)
	}
}

func TestPerimeterClientCountersNeverRegress(t *testing.T) {
	st := openStateStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	save := func(records, marks, sessions int, level int) {
		t.Helper()
		if err := st.SavePerimeterClient(ctx, PerimeterClientState{
			Client: "c_1", IPHash: "h_1", UA: "curl", Level: level,
			Records: records, Marks: marks, Sessions: sessions,
			FirstSeen: now.Add(-time.Minute), LastSeen: now,
		}); err != nil {
			t.Fatalf("SavePerimeterClient: %v", err)
		}
	}
	save(600, 10, 3, 3)
	save(10, 0, 1, 0)

	state, err := st.LoadPerimeterState(ctx, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("LoadPerimeterState: %v", err)
	}
	c := state.Clients[0]
	if c.Records != 600 || c.Marks != 10 || c.Sessions != 3 {
		t.Fatalf("counters regressed: %+v", c)
	}
	if c.Level != 0 {
		t.Fatalf("the newest level must win (a reset sticks): %+v", c)
	}
}

func TestForgetAttributionKeepsOtherClientsAtTheAddress(t *testing.T) {
	st := openStateStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, a := range []Attribution{
		{ID: "s_a", FirstSeen: now, LastSeen: now, Level: 3, IPHash: "h_1", UA: "python-httpx", Records: 500},
		{ID: "s_b", FirstSeen: now, LastSeen: now, Level: 2, IPHash: "h_1", UA: "curl", Records: 200},
	} {
		if err := st.SaveAttribution(ctx, a); err != nil {
			t.Fatalf("SaveAttribution: %v", err)
		}
	}
	if err := st.SaveAttributionEvent(ctx, now, "s_a", "c_1", "stopped", "/api/x", "budget", 1, 3); err != nil {
		t.Fatalf("SaveAttributionEvent: %v", err)
	}
	var client string
	if err := st.DB.QueryRow(`SELECT client FROM events WHERE session = 's_a'`).Scan(&client); err != nil {
		t.Fatalf("read event client: %v", err)
	}
	if client != "c_1" {
		t.Fatalf("event client %q, want c_1", client)
	}

	if _, err := st.ForgetAttribution(ctx, []string{"s_a"}, "h_1", "python-httpx"); err != nil {
		t.Fatalf("ForgetAttribution: %v", err)
	}
	rows, err := st.AttributionByID(ctx, []string{"s_a", "s_b"})
	if err != nil {
		t.Fatalf("AttributionByID: %v", err)
	}
	if got := rows["s_a"]; got.Level != 0 || got.Records != 0 || len(got.Signals) != 0 {
		t.Fatalf("forgotten session still judged: %+v", got)
	}
	if got := rows["s_b"]; got.Level != 2 || got.Records != 200 {
		t.Fatalf("another client at the address was cleared: %+v", got)
	}
}
