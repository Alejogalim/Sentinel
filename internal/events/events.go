// Package events is the shared event types and pub/sub bus feeding the Vantage UI.
package events

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Kind is the type of a Perimeter event.
type Kind string

const (
	KindRequest      Kind = "request"
	KindScore        Kind = "score"
	KindLadder       Kind = "ladder"
	KindDecoyHit     Kind = "decoy_hit"
	KindCanaryServed Kind = "canary_served"
	KindTarpit       Kind = "tarpit"
	KindAttack       Kind = "attack"
	// KindStopped: a client or session hit a records budget and was refused or
	// tarpitted; published once per crossing.
	KindStopped      Kind = "stopped"
	KindAllowed      Kind = "allowed"
	KindForgotten    Kind = "forgotten"
	KindUpstreamDown Kind = "upstream_down"
	KindUpstreamUp   Kind = "upstream_up"
)

// Event is one Perimeter event, as streamed over SSE (docs/archive/WORKFLOW.md contract).
// Client is the grouped client id (ip hash + user agent) when known.
type Event struct {
	TS      time.Time `json:"ts"`
	Session string    `json:"session"`
	Client  string    `json:"client,omitempty"`
	Kind    Kind      `json:"kind"`
	Path    string    `json:"path,omitempty"`
	Risk    float64   `json:"risk"`
	Level   int       `json:"level"`
	Reason  string    `json:"reason,omitempty"`
}

// subBuffer is how many events a subscriber may fall behind before it misses events.
const subBuffer = 64

// pingInterval is how often ServeSSE sends a keep-alive comment.
const pingInterval = 15 * time.Second

// Bus is an in-process fan-out pub/sub. Safe for concurrent use. Zero value NOT usable; use NewBus.
type Bus struct {
	mu   sync.Mutex
	subs map[int]chan Event
	next int
}

// NewBus returns an empty bus.
func NewBus() *Bus {
	return &Bus{subs: make(map[int]chan Event)}
}

// Publish delivers e to every subscriber without blocking; a subscriber whose buffer (64) is full misses e.
func (b *Bus) Publish(e Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

// Subscribe returns a channel of events and a cancel func that unsubscribes and closes the channel. cancel is idempotent.
func (b *Bus) Subscribe() (<-chan Event, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()

	id := b.next
	b.next++
	ch := make(chan Event, subBuffer)
	b.subs[id] = ch

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if c, ok := b.subs[id]; ok {
				delete(b.subs, id)
				close(c)
			}
		})
	}
	return ch, cancel
}

// ServeSSE streams bus events to w as Server-Sent Events until the request context ends.
// Headers: Content-Type text/event-stream, Cache-Control no-cache, X-Accel-Buffering no.
// Writes ": ok\n\n" immediately and flushes; each event as "data: <json>\n\n"; ": ping\n\n" every 15s.
// Returns 500 if w is not an http.Flusher.
func ServeSSE(w http.ResponseWriter, r *http.Request, b *Bus) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	ch, cancel := b.Subscribe()
	defer cancel()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": ok\n\n")
	fl.Flush()

	ping := time.NewTicker(pingInterval)
	defer ping.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(e)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "data: %s\n\n", data)
			fl.Flush()
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}
