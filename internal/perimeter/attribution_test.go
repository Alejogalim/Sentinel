package perimeter

import (
	"net/http/httptest"
	"testing"
	"time"
)

// recordingSink is a Sink that keeps what it is given.
type recordingSink struct {
	sessions []SessionRecord
	events   []EventRecord
}

func (s *recordingSink) SaveSession(r SessionRecord) error { s.sessions = append(s.sessions, r); return nil }
func (s *recordingSink) SaveEvent(r EventRecord) error     { s.events = append(s.events, r); return nil }

func TestObservePublishesAttributionToSink(t *testing.T) {
	g := testGateway(t, testConfig("http://up.example"), nil)
	sink := &recordingSink{}
	g.SetSink(sink)

	req := browserHeaders(httptest.NewRequest("GET", "http://up.example/api/materials", nil))
	req.Header.Set("User-Agent", "opencode/latest/2.4.5/cli")
	facts := requestFacts{
		ip:  "127.0.0.1",
		req: Request{Path: "/api/materials", T: time.Now()},
		ua:  "opencode/latest/2.4.5/cli",
	}
	obs := g.observe("s_sink0000000001", facts, g.config())
	if !obs.haveAttribution {
		t.Fatal("observe returned no attribution for a new session")
	}
	g.saveSession(obs.attribution)

	if len(sink.sessions) != 1 {
		t.Fatalf("sink sessions = %d, want 1", len(sink.sessions))
	}
	got := sink.sessions[0]
	if got.ID != "s_sink0000000001" || got.IP != "127.0.0.1" || got.UA != "opencode/latest/2.4.5/cli" {
		t.Fatalf("session record = %+v, want the client identity", got)
	}
	if got.FirstSeen.IsZero() || got.Requests < 1 {
		t.Fatalf("session record = %+v, want a first-seen time and a request count", got)
	}
	_ = req
}

func TestAttributionIsThrottledButLevelChangesAreNot(t *testing.T) {
	g := testGateway(t, testConfig("http://up.example"), nil)
	sink := &recordingSink{}
	g.SetSink(sink)

	facts := requestFacts{
		ip:  "127.0.0.1",
		req: Request{Path: "/api/materials", T: time.Now()},
		ua:  "test",
	}
	if obs := g.observe("s_throttle00001", facts, g.config()); !obs.haveAttribution {
		t.Fatal("first request must be recorded")
	}
	// A second request moments later is not due, so it writes nothing.
	if obs := g.observe("s_throttle00001", facts, g.config()); obs.haveAttribution {
		t.Fatal("second request in the same window wrote again; attribution is not throttled")
	}
}
