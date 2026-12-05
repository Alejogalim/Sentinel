package events

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBusFanOut(t *testing.T) {
	b := NewBus()
	c1, cancel1 := b.Subscribe()
	defer cancel1()
	c2, cancel2 := b.Subscribe()
	defer cancel2()

	want := Event{TS: time.Now().UTC(), Session: "s_ab12", Kind: KindDecoyHit, Path: "/admin", Risk: 0.9, Level: 2, Reason: "decoy"}
	b.Publish(want)

	for i, c := range []<-chan Event{c1, c2} {
		select {
		case got := <-c:
			if got != want {
				t.Fatalf("subscriber %d: got %+v, want %+v", i, got, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("subscriber %d: no event", i)
		}
	}
}

func TestCancelClosesChannel(t *testing.T) {
	b := NewBus()
	ch, cancel := b.Subscribe()

	cancel()
	cancel() // idempotent

	if _, ok := <-ch; ok {
		t.Fatal("channel not closed after cancel")
	}
	// Publishing after cancel must not panic or block.
	b.Publish(Event{Kind: KindTarpit})
}

func TestFullSubscriberDoesNotBlockPublish(t *testing.T) {
	b := NewBus()
	stuck, cancelStuck := b.Subscribe() // never drained
	defer cancelStuck()
	live, cancelLive := b.Subscribe()
	defer cancelLive()

	done := make(chan struct{})
	go func() {
		for i := range subBuffer * 2 {
			b.Publish(Event{Level: i})
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Publish blocked on a full subscriber")
	}

	var got Event
	select {
	case got = <-live:
	case <-time.After(time.Second):
		t.Fatal("live subscriber received nothing")
	}
	if got.Level != 0 {
		t.Fatalf("live subscriber got level %d, want 0", got.Level)
	}
	if len(stuck) != subBuffer {
		t.Fatalf("stuck buffer len = %d, want %d", len(stuck), subBuffer)
	}
}

func TestServeSSE(t *testing.T) {
	b := NewBus()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ServeSSE(w, r, b)
	}))
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("Cache-Control = %q", cc)
	}

	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(line) != ": ok" {
		t.Fatalf("first line = %q, want %q", line, ": ok")
	}
	if _, err := br.ReadString('\n'); err != nil { // blank line after ": ok"
		t.Fatal(err)
	}

	want := Event{TS: time.Now().UTC().Truncate(time.Second), Session: "s_ab12", Kind: KindRequest, Path: "/.env", Risk: 0.75, Level: 1, Reason: "secret probe"}

	// Subscribe happens before ": ok" is written, so a single publish after that line arrives must be seen.
	b.Publish(want)

	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		for {
			s, err := br.ReadString('\n')
			if err != nil {
				return
			}
			lines <- s
		}
	}()

	deadline := time.After(3 * time.Second)
	for {
		select {
		case s, ok := <-lines:
			if !ok {
				t.Fatal("stream ended before a data line")
			}
			if !strings.HasPrefix(s, "data: ") {
				continue
			}
			var got Event
			if err := json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(s), "data: ")), &got); err != nil {
				t.Fatalf("bad data line %q: %v", s, err)
			}
			if !got.TS.Equal(want.TS) || got.Session != want.Session || got.Kind != want.Kind ||
				got.Path != want.Path || got.Risk != want.Risk || got.Level != want.Level || got.Reason != want.Reason {
				t.Fatalf("got %+v, want %+v", got, want)
			}
			return
		case <-deadline:
			t.Fatal("no data line received")
		}
	}
}
