package perimeter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

// alertSink is a webhook that records what it receives.
type alertSink struct {
	mu    sync.Mutex
	posts []alertPayload
	ch    chan alertPayload
	srv   *httptest.Server
}

func newAlertSink(t *testing.T) *alertSink {
	t.Helper()
	s := &alertSink{ch: make(chan alertPayload, 32)}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("webhook method = %s, want POST", r.Method)
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("webhook Content-Type = %q", ct)
		}
		var p alertPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("webhook body: %v", err)
			http.Error(w, "body", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.posts = append(s.posts, p)
		s.mu.Unlock()
		s.ch <- p
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// next waits for one post and returns it.
func (s *alertSink) next(t *testing.T) alertPayload {
	t.Helper()
	select {
	case p := <-s.ch:
		return p
	case <-time.After(2 * time.Second):
		t.Fatal("no webhook post arrived")
		return alertPayload{}
	}
}

// none asserts that no post arrives within a short grace period.
func (s *alertSink) none(t *testing.T) {
	t.Helper()
	select {
	case p := <-s.ch:
		t.Fatalf("unexpected webhook post: %+v", p)
	case <-time.After(100 * time.Millisecond):
	}
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }
func fakeClientLookup(state, ua string) func(string) (Client, bool) {
	return func(id string) (Client, bool) {
		return Client{ID: id, UALabel: ua, State: state}, true
	}
}

func testAlerter(t *testing.T, sink *alertSink, client func(string) (Client, bool)) (*Alerter, *fakeClock) {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	a := newAlerter(nil, Alerts{WebhookURL: sink.srv.URL, MinIntervalMinutes: 60}, "Tradequote")
	a.now = clock.now
	a.logf = t.Logf
	a.client = client
	return a, clock
}

func TestAlerterStoppedDedupAndGrouping(t *testing.T) {
	sink := newAlertSink(t)
	a, clock := testAlerter(t, sink, fakeClientLookup(ClientWatching, "python-httpx"))

	stopped := events.Event{Kind: events.KindStopped, Client: "c1", Path: "/api/items"}
	a.handle(stopped)
	p := sink.next(t)
	if p.Type != AlertStopped || p.Client != "c1" || p.UALabel != "python-httpx" || p.App != "Tradequote" {
		t.Fatalf("payload = %+v", p)
	}
	if !strings.Contains(p.Summary, "python-httpx was stopped after hitting the records budget (/api/items)") {
		t.Fatalf("summary = %q", p.Summary)
	}
	if !strings.Contains(p.Text, "Sentinel Perimeter — Tradequote:") || p.Content != p.Text {
		t.Fatalf("text/content = %q / %q", p.Text, p.Content)
	}
	if !p.At.Equal(clock.now()) {
		t.Fatalf("at = %v, want the clock %v", p.At, clock.now())
	}

	// Inside the interval the same client is folded, not sent.
	a.handle(stopped)
	a.handle(stopped)
	sink.none(t)

	clock.advance(61 * time.Minute)
	a.handle(stopped)
	p = sink.next(t)
	if !strings.Contains(p.Summary, "(+2 more)") {
		t.Fatalf("summary = %q, want the suppressed hits folded in", p.Summary)
	}
}

func TestAlerterSkipsAllowedAndSelftestClients(t *testing.T) {
	for _, state := range []string{ClientAllowed, ClientSelftest} {
		t.Run(state, func(t *testing.T) {
			sink := newAlertSink(t)
			a, _ := testAlerter(t, sink, fakeClientLookup(state, "curl"))
			a.handle(events.Event{Kind: events.KindStopped, Client: "c1"})
			a.handle(events.Event{Kind: events.KindCanaryServed, Client: "c1"})
			for range alertAttackBurst {
				a.handle(events.Event{Kind: events.KindAttack, Client: "c1"})
			}
			sink.none(t)
			sink.mu.Lock()
			n := len(sink.posts)
			sink.mu.Unlock()
			if n != 0 {
				t.Fatalf("%d posts for a %s client, want none", n, state)
			}
		})
	}
}

func TestAlerterAttackBurst(t *testing.T) {
	sink := newAlertSink(t)
	a, _ := testAlerter(t, sink, fakeClientLookup(ClientWatching, "opencode/2.4.6"))
	for range alertAttackBurst - 1 {
		a.handle(events.Event{Kind: events.KindAttack, Client: "c1"})
	}
	sink.none(t)
	a.handle(events.Event{Kind: events.KindAttack, Client: "c1"})
	p := sink.next(t)
	if p.Type != AlertAttack || !strings.Contains(p.Summary, "5 refused attack requests from opencode/2.4.6 in a minute") {
		t.Fatalf("payload = %+v", p)
	}
}

func TestAlerterFirstCanaryOnly(t *testing.T) {
	sink := newAlertSink(t)
	a, clock := testAlerter(t, sink, fakeClientLookup(ClientWatching, "python-httpx"))
	canary := events.Event{Kind: events.KindCanaryServed, Client: "c1", Path: "/api/items"}
	a.handle(canary)
	p := sink.next(t)
	if p.Type != AlertCanary || !strings.Contains(p.Summary, "canary mark was served to python-httpx") {
		t.Fatalf("payload = %+v", p)
	}

	// A first mark is a one-time fact: no later mark from the same client re-alerts,
	// not even after the dedup interval.
	clock.advance(3 * time.Hour)
	a.handle(canary)
	a.handle(events.Event{Kind: events.KindCanaryServed, Client: "c1"})
	sink.none(t)
}

func TestAlerterUpstreamDownOnce(t *testing.T) {
	sink := newAlertSink(t)
	a, clock := testAlerter(t, sink, nil)
	a.handle(events.Event{Kind: events.KindUpstreamDown, Client: ""})
	p := sink.next(t)
	if p.Type != AlertUpstreamDown || p.Client != "" || p.Summary != "The app behind Perimeter is unreachable" {
		t.Fatalf("payload = %+v", p)
	}
	a.handle(events.Event{Kind: events.KindUpstreamDown})
	sink.none(t)

	clock.advance(61 * time.Minute)
	a.handle(events.Event{Kind: events.KindUpstreamDown})
	if p = sink.next(t); p.Type != AlertUpstreamDown {
		t.Fatalf("payload after the interval = %+v", p)
	}
}

func TestAlerterIgnoresOtherEvents(t *testing.T) {
	sink := newAlertSink(t)
	a, _ := testAlerter(t, sink, fakeClientLookup(ClientWatching, "curl"))
	a.handle(events.Event{Kind: events.KindRequest, Client: "c1"})
	a.handle(events.Event{Kind: events.KindUpstreamUp})
	a.handle(events.Event{Kind: events.KindAllowed, Client: "c1"})
	sink.none(t)
}

func TestAlerterRunSubscribesToBus(t *testing.T) {
	sink := newAlertSink(t)
	bus := events.NewBus()
	a := newAlerter(bus, Alerts{WebhookURL: sink.srv.URL, MinIntervalMinutes: 60}, "Tradequote")
	a.client = fakeClientLookup(ClientWatching, "curl")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)

	ev := events.Event{Kind: events.KindStopped, Client: "c1"}
	deadline := time.Now().Add(2 * time.Second)
	for {
		bus.Publish(ev) // the subscription may not be live yet: retry until it is
		select {
		case p := <-sink.ch:
			if p.Type != AlertStopped || p.Client != "c1" {
				t.Fatalf("payload = %+v", p)
			}
			return
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("alerter never received the bus event")
		}
	}
}
