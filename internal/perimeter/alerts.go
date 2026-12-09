package perimeter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

// Alert types, as they appear in the webhook body and in the desktop's
// notification settings.
const (
	AlertStopped      = "stopped"       // a client hit a records budget and was refused
	AlertCanary       = "canary"        // the first mark served to a client
	AlertAttack       = "attack"        // a burst of refused attack requests from one client
	AlertUpstreamDown = "upstream_down" // the app behind the gateway is unreachable
)

const (
	alertTimeout      = 5 * time.Second
	alertAttackWindow = 60 * time.Second
	alertAttackBurst  = 5
)

// alertPayload is the webhook body. text speaks Slack, content speaks Discord,
// and the rest is what the desktop shows as a notification.
type alertPayload struct {
	Text    string    `json:"text"`
	Content string    `json:"content"`
	App     string    `json:"app"`
	Type    string    `json:"type"`
	Client  string    `json:"client,omitempty"`
	UALabel string    `json:"uaLabel,omitempty"`
	Summary string    `json:"summary"`
	At      time.Time `json:"at"`
}

// alertKey groups dedup state: one interval per (type, client).
type alertKey struct {
	typ    string
	client string
}

// Alerter posts the gateway's own alerts to a webhook, so they fire while the
// desktop is closed. It subscribes to the event bus and speaks only for the
// outcomes a person must act on: a client stopped at a budget, a first canary
// mark, an attack burst, and the upstream going down. Selftest and allowed
// clients never alert, repeats inside Alerts.MinIntervalMinutes are folded into
// the next message ("+3 more"), and the POST is fire-and-forget: a webhook that
// is down is logged and never slows the gateway.
type Alerter struct {
	bus    *events.Bus
	alerts Alerts
	app    string
	client func(id string) (Client, bool) // gateway state per client; nil = no filtering
	now    func() time.Time
	http   *http.Client
	logf   func(format string, args ...any)

	mu       sync.Mutex
	sent     map[alertKey]time.Time // last message per (type, client)
	pending  map[alertKey]int       // hits suppressed while that key cooled down
	attacks  map[string][]time.Time // attack times per client inside the burst window
	canaried map[string]bool        // clients already told about a first mark
}

// NewAlerter builds the webhook alerter for gw's client states and cfg's
// webhook settings.
func NewAlerter(gw *Gateway, bus *events.Bus, cfg Config) *Alerter {
	a := newAlerter(bus, cfg.Alerts, cfg.App)
	if gw != nil {
		a.client = gw.ClientInfo
	}
	return a
}

// newAlerter is the seam tests use: no gateway, injected clock and client.
func newAlerter(bus *events.Bus, alerts Alerts, app string) *Alerter {
	return &Alerter{
		bus:      bus,
		alerts:   alerts,
		app:      app,
		now:      time.Now,
		http:     &http.Client{Timeout: alertTimeout},
		logf:     log.Printf,
		sent:     make(map[alertKey]time.Time),
		pending:  make(map[alertKey]int),
		attacks:  make(map[string][]time.Time),
		canaried: make(map[string]bool),
	}
}

// Run handles events until ctx ends or the bus closes.
func (a *Alerter) Run(ctx context.Context) {
	if a.bus == nil || a.alerts.WebhookURL == "" {
		return
	}
	ch, cancel := a.bus.Subscribe()
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			a.handle(e)
		}
	}
}

// handle reacts to the one event kind it was given.
func (a *Alerter) handle(e events.Event) {
	if a.alerts.WebhookURL == "" {
		return
	}
	switch e.Kind {
	case events.KindStopped, events.KindCanaryServed, events.KindAttack, events.KindUpstreamDown:
	default:
		return
	}
	// Selftest and allowed clients are the operator's own traffic: neither is
	// a copier and neither should wake anyone.
	if a.ownClient(e.Client) {
		return
	}
	switch e.Kind {
	case events.KindStopped:
		a.notify(AlertStopped, e, func(label string) string {
			return fmt.Sprintf("%s was stopped after hitting the records budget%s", label, pathNote(e.Path))
		})
	case events.KindCanaryServed:
		if !a.firstCanary(e.Client) {
			return
		}
		a.notify(AlertCanary, e, func(label string) string {
			return fmt.Sprintf("A canary mark was served to %s%s", label, pathNote(e.Path))
		})
	case events.KindAttack:
		if !a.attackBurst(e.Client) {
			return
		}
		a.notify(AlertAttack, e, func(label string) string {
			return fmt.Sprintf("%d refused attack requests from %s in a minute", alertAttackBurst, label)
		})
	case events.KindUpstreamDown:
		a.notify(AlertUpstreamDown, e, func(string) string {
			return "The app behind Perimeter is unreachable"
		})
	}
}

// ownClient reports whether id is a selftest or allowed client.
func (a *Alerter) ownClient(id string) bool {
	if id == "" || a.client == nil {
		return false
	}
	c, ok := a.client(id)
	if !ok {
		return false
	}
	return c.State == ClientSelftest || c.State == ClientAllowed
}

// firstCanary reports whether this is the first mark this client received.
func (a *Alerter) firstCanary(id string) bool {
	if id == "" {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.canaried[id] {
		return false
	}
	a.canaried[id] = true
	return true
}

// attackBurst counts refused attacks from one client in a one-minute window and
// reports true once the burst threshold is crossed, then starts a fresh window
// so a long campaign is not one endless alert.
func (a *Alerter) attackBurst(id string) bool {
	if id == "" {
		return false
	}
	now := a.now()
	cut := now.Add(-alertAttackWindow)
	a.mu.Lock()
	defer a.mu.Unlock()
	ts := a.attacks[id]
	i := 0
	for i < len(ts) && ts[i].Before(cut) {
		i++
	}
	ts = append(ts[:0], ts[i:]...)
	ts = append(ts, now)
	if len(ts) >= alertAttackBurst {
		a.attacks[id] = nil
		return true
	}
	a.attacks[id] = ts
	return false
}

// notify posts one message unless the same (type, client) spoke recently; a
// suppressed hit is remembered and reported as "+N more" with the next message.
func (a *Alerter) notify(typ string, e events.Event, summary func(label string) string) {
	key := alertKey{typ: typ, client: e.Client}
	now := a.now()
	a.mu.Lock()
	if last, ok := a.sent[key]; ok && now.Sub(last) < a.interval() {
		a.pending[key]++
		a.mu.Unlock()
		return
	}
	extra := a.pending[key]
	delete(a.pending, key)
	a.sent[key] = now
	a.mu.Unlock()

	label := a.label(e.Client)
	text := summary(label)
	if extra > 0 {
		text += fmt.Sprintf(" (+%d more)", extra)
	}
	line := fmt.Sprintf("Sentinel Perimeter — %s: %s", a.appName(), text)
	a.post(alertPayload{
		Text:    line,
		Content: line,
		App:     a.appName(),
		Type:    typ,
		Client:  e.Client,
		UALabel: label,
		Summary: text,
		At:      now,
	})
}

// label names a client in plain words: the gateway's UA label when it knows
// one, else the short id.
func (a *Alerter) label(id string) string {
	if a.client != nil && id != "" {
		if c, ok := a.client(id); ok && c.UALabel != "" {
			return c.UALabel
		}
	}
	if id == "" {
		return "a visitor"
	}
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// appName is the display name the message is signed with.
func (a *Alerter) appName() string {
	if a.app != "" {
		return a.app
	}
	return "Perimeter"
}

// interval is the per-client quiet period, with the documented default.
func (a *Alerter) interval() time.Duration {
	m := a.alerts.MinIntervalMinutes
	if m <= 0 {
		m = 60
	}
	return time.Duration(m) * time.Minute
}

// pathNote renders " (GET /api/x)" for a message, or nothing.
func pathNote(path string) string {
	if path == "" {
		return ""
	}
	return " (" + path + ")"
}

// post sends the payload to the webhook. Failures are logged and dropped: the
// gateway's job is protecting the app, not retrying notifications. The URL may
// carry a secret token, so the log names the host only: a transport error's text
// embeds the URL it dialed, and is unwrapped before logging.
func (a *Alerter) post(p alertPayload) {
	body, err := json.Marshal(p)
	if err != nil {
		a.logf("perimeter: alert %s: %v", p.Type, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), alertTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.alerts.WebhookURL, bytes.NewReader(body))
	if err != nil {
		a.logf("perimeter: alert %s: bad webhook URL for %s", p.Type, a.host())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		if ue, ok := err.(*url.Error); ok {
			err = ue.Err
		}
		a.logf("perimeter: alert %s: %s: %v", p.Type, a.host(), err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		a.logf("perimeter: alert %s: %s answered %s", p.Type, a.host(), resp.Status)
	}
}

// host is the webhook's host for logs; the URL itself may carry a secret.
func (a *Alerter) host() string {
	u, err := url.Parse(a.alerts.WebhookURL)
	if err != nil || u.Host == "" {
		return "webhook"
	}
	return u.Host
}
