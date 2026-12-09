package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// The bridge is the desktop half of Perimeter: it reads each connected gateway's
// admin API, relays its events to the screen, syncs its watermark ledger and
// turns outcomes into desktop notifications. It owns no gateway logic; every
// number it shows comes from the gateway's own /status.
type perimeterBridge struct {
	st  *store.Store
	bus *events.Bus

	mu          sync.Mutex
	statuses    map[int64]perimeterStatus
	statusAt    map[int64]time.Time
	streams     map[int64]map[int]chan perimeterStreamEvent
	nextSub     int
	workers     map[string]perimeterWorker
	alerted     map[string]time.Time
	alertGroups map[string]time.Time
	alertCount  map[string]int
	attackHits  map[string][]time.Time
	localOK     time.Time
	localErr    string
	connDown    map[int64]time.Time

	// clients is one pinned client per target signature. A poll or a route call
	// reuses its pooled connections instead of opening a new one each time.
	clients map[string]*perimeterClient

	// The local gateway's /status probe is cached for a few seconds: every
	// route asks for the local target, and none of them needs a fresh handshake.
	localProbeAt time.Time
	localProbeEp store.PerimeterTarget
	localProbeOK bool

	// notifyQ feeds a small worker pool so a burst of outcome events never
	// blocks the gateway's event reader on an HTTP lookup.
	notifyQ    chan perimeterNotifyJob
	notifyOnce sync.Once

	// notify sends a desktop notification. Tests replace it, so no test ever
	// pops a banner.
	notify func(title, body string) error
	now    func() time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// perimeterNotifyJob is one outcome waiting for the gateway's client record
// before it becomes a desktop notification.
type perimeterNotifyJob struct {
	ep       store.PerimeterTarget
	client   *perimeterClient
	typ      string
	clientID string
}

// perimeterWorker is one running target: the cancel that stops it and the
// endpoint signature it was started with, so a saved address or token change
// restarts it instead of leaving the old one talking.
type perimeterWorker struct {
	cancel context.CancelFunc
	sig    string
}

// perimeterStreamEvent is one non-request gateway event with the app it belongs
// to, which is what the screen's stream route fans out.
type perimeterStreamEvent struct {
	AppID int64 `json:"appId"`
	events.Event
}

// newPerimeterBridge builds an idle bridge. start() begins the background work;
// a handler built for a test never starts it.
func newPerimeterBridge(st *store.Store, bus *events.Bus) *perimeterBridge {
	b := &perimeterBridge{
		st:           st,
		bus:          bus,
		statuses:     map[int64]perimeterStatus{},
		statusAt:     map[int64]time.Time{},
		streams:      map[int64]map[int]chan perimeterStreamEvent{},
		workers:      map[string]perimeterWorker{},
		alerted:      map[string]time.Time{},
		alertGroups:  map[string]time.Time{},
		alertCount:   map[string]int{},
		attackHits:   map[string][]time.Time{},
		connDown:     map[int64]time.Time{},
		clients:      map[string]*perimeterClient{},
		localProbeOK: false,
		notifyQ:      make(chan perimeterNotifyJob, 64),
		notify:       desktopNotify,
		now:          time.Now,
	}
	return b
}

// ensureNotifyWorkers starts the two outcome workers once, whether the bridge is
// supervised or a test handler calls onEvent directly.
func (b *perimeterBridge) ensureNotifyWorkers() {
	b.notifyOnce.Do(func() {
		for range 2 {
			go b.runNotifyWorker()
		}
	})
}

// runNotifyWorker is the bounded half of notifyOutcome: two lookups at a time,
// a queue of 64, and a slow or dead gateway costs nothing to the event reader.
func (b *perimeterBridge) runNotifyWorker() {
	for job := range b.notifyQ {
		b.notifyOutcome(job.ep, job.client, job.typ, job.clientID)
	}
}

// start runs the supervisor until stop. One goroutine per connected target
// (SSE with backoff, plus the 30 s ledger sync); the supervisor re-reads the
// target table every 20 s so a new package or a removed target takes effect
// without restarting the core.
func (b *perimeterBridge) start() {
	if b == nil || b.st == nil {
		return
	}
	b.ctx, b.cancel = context.WithCancel(context.Background())
	b.ensureNotifyWorkers()
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.supervise()
	}()
}

// stop cancels every worker and waits for it.
func (b *perimeterBridge) stop() {
	if b == nil || b.cancel == nil {
		return
	}
	b.cancel()
	b.wg.Wait()
}

// supervise reconciles once, then every 20 s.
func (b *perimeterBridge) supervise() {
	b.reconcile()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-b.ctx.Done():
			b.cancelWorkers()
			return
		case <-ticker.C:
			b.reconcile()
		}
	}
}

// reconcile starts, restarts and stops target workers to match the store. A
// remote target with no admin address is pending setup: nothing to connect to.
func (b *perimeterBridge) reconcile() {
	desired := map[string]store.PerimeterTarget{}

	targets, err := b.st.PerimeterTargets(b.ctx)
	if err != nil {
		log.Printf("vantage: perimeter targets: %v", err)
		return
	}
	for _, t := range targets {
		if t.AppID <= 0 || strings.TrimSpace(t.AdminURL) == "" {
			continue
		}
		desired["target:"+strconv.FormatInt(t.ID, 10)] = t
	}
	if local, ok := b.localTarget(); ok {
		desired["local"] = local
	}

	b.mu.Lock()
	stop := map[string]perimeterWorker{}
	keep := map[string]bool{}
	for _, ep := range desired {
		keep[perimeterSignature(ep)] = true
	}
	// Routes build the local client from the bare endpoint (no app id, no
	// status), which is a different signature from the probed target.
	keep[perimeterSignature(localPerimeterEndpoint())] = true
	for key, w := range b.workers {
		ep, want := desired[key]
		if !want || w.sig != perimeterSignature(ep) {
			stop[key] = w
			delete(b.workers, key)
		}
	}
	for sig := range b.clients {
		if !keep[sig] {
			delete(b.clients, sig)
		}
	}
	b.pruneAlertStateLocked(b.now())
	b.mu.Unlock()
	for _, w := range stop {
		w.cancel()
	}

	for key, ep := range desired {
		b.mu.Lock()
		_, running := b.workers[key]
		b.mu.Unlock()
		if running {
			continue
		}
		ctx, cancel := context.WithCancel(b.ctx)
		b.mu.Lock()
		b.workers[key] = perimeterWorker{cancel: cancel, sig: perimeterSignature(ep)}
		b.mu.Unlock()
		b.wg.Add(1)
		go func(ep store.PerimeterTarget) {
			defer b.wg.Done()
			b.runTarget(ctx, ep)
		}(ep)
	}
}

// cancelWorkers stops every worker; stop() waits for them through wg.
func (b *perimeterBridge) cancelWorkers() {
	b.mu.Lock()
	for _, w := range b.workers {
		w.cancel()
	}
	b.workers = map[string]perimeterWorker{}
	b.mu.Unlock()
}

// perimeterSignature names everything that changes what a worker talks to.
func perimeterSignature(ep store.PerimeterTarget) string {
	return strings.Join([]string{
		strconv.FormatInt(ep.ID, 10), strconv.FormatInt(ep.AppID, 10), ep.Kind,
		ep.AdminURL, ep.PublicURL, ep.Token, ep.CertSHA256,
	}, "\x00")
}

// clientFor returns the pinned client for a target, building it once per
// signature. The transport is shared from then on, so polling reuses its
// connections instead of leaving a handshake and two goroutines per call.
func (b *perimeterBridge) clientFor(t store.PerimeterTarget) (*perimeterClient, error) {
	sig := perimeterSignature(t)
	b.mu.Lock()
	cached := b.clients[sig]
	b.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	c, err := newPerimeterClient(t)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	if existing := b.clients[sig]; existing != nil {
		c = existing
	} else {
		b.clients[sig] = c
	}
	b.mu.Unlock()
	return c, nil
}

// localProbeTTL is how long the local gateway's /status answer is reused. Every
// route resolves the local target; a few seconds keeps a screen polling every
// five seconds from probing on every request.
const localProbeTTL = 3 * time.Second

// localTarget is the implicit gateway on 127.0.0.1:7701 (or
// $SENTINEL_PERIMETER_ADMIN): no row, no token, and it belongs to the app whose
// name equals its /status.app. With no app in the store there is nothing to
// attach it to, and nothing is probed. The answer is cached for localProbeTTL.
func (b *perimeterBridge) localTarget() (store.PerimeterTarget, bool) {
	now := b.now()
	b.mu.Lock()
	if !b.localProbeAt.IsZero() && now.Sub(b.localProbeAt) < localProbeTTL {
		ep, ok := b.localProbeEp, b.localProbeOK
		b.mu.Unlock()
		return ep, ok
	}
	b.mu.Unlock()

	ep, ok := b.probeLocalTarget()
	b.mu.Lock()
	b.localProbeAt = b.now()
	b.localProbeEp = ep
	b.localProbeOK = ok
	b.mu.Unlock()
	return ep, ok
}

// probeLocalTarget asks the local gateway which app it fronts and caches its
// /status. A failure is remembered as a local error for the targets list.
func (b *perimeterBridge) probeLocalTarget() (store.PerimeterTarget, bool) {
	apps, err := b.st.ListApps(b.context())
	if err != nil || len(apps) == 0 {
		return store.PerimeterTarget{}, false
	}
	ep := localPerimeterEndpoint()
	client, err := b.clientFor(ep)
	if err != nil {
		b.setLocal("", err)
		return store.PerimeterTarget{}, false
	}
	ctx, cancel := context.WithTimeout(b.context(), perimeterAdminTimeout)
	defer cancel()
	var status perimeterStatus
	if err := client.jsonCall(ctx, "GET", "/status", nil, &status); err != nil {
		b.setLocal("", err)
		return store.PerimeterTarget{}, false
	}
	app, ok := appNamed(apps, status.App)
	if !ok {
		b.setLocal("", nil)
		return store.PerimeterTarget{}, false
	}
	b.setLocal("", nil)
	ep.AppID = app.ID
	if strings.TrimSpace(ep.PublicURL) == "" {
		ep.PublicURL = status.PublicURL
	}
	b.cacheStatus(app.ID, status)
	return ep, true
}

// context is the bridge's lifetime, or a background one before start: a route
// handler can ask the local gateway without the background supervisor running.
func (b *perimeterBridge) context() context.Context {
	if b.ctx != nil {
		return b.ctx
	}
	return context.Background()
}

// localPerimeterEndpoint is the implicit local target's address.
func localPerimeterEndpoint() store.PerimeterTarget {
	base := perimeterAdmin()
	return store.PerimeterTarget{Kind: "local", AdminURL: strings.TrimSuffix(base.String(), "/")}
}

// appNamed finds the app a gateway says it fronts, case-insensitively.
func appNamed(apps []store.App, name string) (store.App, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return store.App{}, false
	}
	for _, a := range apps {
		if strings.EqualFold(strings.TrimSpace(a.Name), name) {
			return a, true
		}
	}
	return store.App{}, false
}

// setLocal records the local gateway's last answer for the targets list.
func (b *perimeterBridge) setLocal(lastError string, err error) {
	msg := lastError
	if err != nil {
		msg = err.Error()
	}
	b.mu.Lock()
	b.localErr = msg
	if err == nil {
		b.localOK = b.now()
	}
	b.mu.Unlock()
}

// runTarget runs the two loops one connected target needs and returns when the
// worker is stopped.
func (b *perimeterBridge) runTarget(ctx context.Context, ep store.PerimeterTarget) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		b.streamLoop(ctx, ep)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		b.ledgerLoop(ctx, ep)
	}()
	wg.Wait()
}

// streamLoop subscribes to /events, reconnecting with backoff 1 → 30 s. Each
// connect proves the target reachable and refreshes the cached /status.
func (b *perimeterBridge) streamLoop(ctx context.Context, ep store.PerimeterTarget) {
	backoff := time.Second
	for ctx.Err() == nil {
		client, err := b.clientFor(ep)
		if err != nil {
			b.recordError(ep, err)
		} else {
			statusCtx, cancel := context.WithTimeout(ctx, perimeterAdminTimeout)
			var status perimeterStatus
			err = client.jsonCall(statusCtx, "GET", "/status", nil, &status)
			cancel()
			if err != nil {
				b.recordError(ep, err)
			} else {
				b.recordOK(ep, status)
				started := b.now()
				err = client.watchEvents(ctx, func() { b.recordOK(ep, status) }, func(e events.Event) {
					b.onEvent(ep, client, status, e)
				})
				if ctx.Err() != nil {
					return
				}
				if b.now().Sub(started) > 10*time.Second {
					backoff = time.Second
				}
				if err != nil {
					b.recordError(ep, err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

// recordOK caches the gateway's answer and marks the target connected.
func (b *perimeterBridge) recordOK(ep store.PerimeterTarget, status perimeterStatus) {
	if ep.AppID > 0 {
		b.cacheStatus(ep.AppID, status)
	}
	now := b.now()
	if ep.Kind == "local" || ep.ID == 0 {
		b.mu.Lock()
		b.localOK = now
		b.localErr = ""
		if ep.AppID > 0 {
			delete(b.connDown, ep.AppID)
		}
		b.mu.Unlock()
		return
	}
	if err := b.st.MarkPerimeterTarget(context.Background(), ep.ID, now, ""); err != nil {
		log.Printf("vantage: perimeter target %d: %v", ep.ID, err)
	}
	b.mu.Lock()
	delete(b.connDown, ep.AppID)
	b.mu.Unlock()
}

// recordError marks the target unreachable and, after a minute of failure, asks
// for one desktop alert per hour.
func (b *perimeterBridge) recordError(ep store.PerimeterTarget, err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	if ep.Kind == "local" || ep.ID == 0 {
		b.mu.Lock()
		b.localErr = msg
		b.mu.Unlock()
	} else if uerr := b.st.MarkPerimeterTarget(context.Background(), ep.ID, time.Time{}, msg); uerr != nil {
		log.Printf("vantage: perimeter target %d: %v", ep.ID, uerr)
	}
	if ep.AppID <= 0 {
		return
	}
	now := b.now()
	b.mu.Lock()
	first, seen := b.connDown[ep.AppID]
	if !seen {
		b.connDown[ep.AppID] = now
	}
	b.mu.Unlock()
	if !seen || now.Sub(first) < time.Minute {
		return
	}
	b.sendAlert(ep.AppID, "gateway_down", "", "Sentinel · Perimeter",
		fmt.Sprintf("%s cannot be reached: %s. The gateway keeps enforcing; the screen will catch up when it answers again.", b.appLabel(ep), msg))
}

// ledgerLoop copies a remote gateway's watermark ledger into this install every
// 30 s. The local gateway's own file is already where the core reads it.
func (b *perimeterBridge) ledgerLoop(ctx context.Context, ep store.PerimeterTarget) {
	if ep.Kind != "remote" || ep.ID == 0 {
		return
	}
	if err := b.syncLedger(ctx, ep); err != nil && ctx.Err() == nil {
		log.Printf("vantage: perimeter ledger %d: %v", ep.ID, err)
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Re-read the row so the offset the last sync saved is the one the
			// next request starts from; a stale copy would append duplicates.
			if fresh, ok, err := b.st.PerimeterTargetByID(ctx, ep.ID); err == nil && ok {
				ep = fresh
			}
			if err := b.syncLedger(ctx, ep); err != nil && ctx.Err() == nil {
				log.Printf("vantage: perimeter ledger %d: %v", ep.ID, err)
			}
		}
	}
}

// syncLedger asks for the ledger from the saved offset, appends the lines to
// <data>/perimeter/<target>/ledger.jsonl and saves the new offset. Lines are
// written before the offset moves, so a crash repeats rather than loses them.
func (b *perimeterBridge) syncLedger(ctx context.Context, ep store.PerimeterTarget) error {
	if ep.Kind != "remote" || ep.ID == 0 {
		return nil
	}
	client, err := b.clientFor(ep)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var answer struct {
		Lines []string `json:"lines"`
		Next  int64    `json:"next"`
		Total int64    `json:"total"`
		// Reset means the gateway's ledger was replaced or truncated: the saved
		// offset names a line that no longer exists, and the copy starts over.
		Reset bool `json:"reset"`
	}
	path := fmt.Sprintf("/ledger?from=%d&limit=500", ep.LedgerOffset)
	if err := client.jsonCall(ctx, "GET", path, nil, &answer); err != nil {
		return err
	}
	if len(answer.Lines) > 0 || answer.Reset {
		file := filepath.Join(perimeterLedgerDir(ep.ID), "ledger.jsonl")
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return err
		}
		flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
		if answer.Reset {
			flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		}
		f, err := os.OpenFile(file, flags, 0o644)
		if err != nil {
			return err
		}
		for _, line := range answer.Lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if _, err := fmt.Fprintln(f, line); err != nil {
				f.Close()
				return err
			}
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if answer.Next != ep.LedgerOffset {
		if err := b.st.SetPerimeterTargetLedgerOffset(ctx, ep.ID, answer.Next); err != nil {
			return err
		}
	}
	return nil
}

// perimeterLedgerDir is where one remote target's synced ledger lives, beside the
// local gateway's ledger so every reader finds them in one place.
func perimeterLedgerDir(targetID int64) string {
	return filepath.Join(tripwire.PerimeterDir(), strconv.FormatInt(targetID, 10))
}

// onEvent fans one gateway event out to the screen and, for an outcome, asks for
// a desktop alert. Requests never reach either: the screen shows outcomes.
func (b *perimeterBridge) onEvent(ep store.PerimeterTarget, client *perimeterClient, status perimeterStatus, e events.Event) {
	if e.Kind == events.KindRequest || e.Kind == events.KindScore {
		return
	}
	if ep.AppID > 0 {
		b.fanout(ep.AppID, e)
	}
	if b.bus != nil {
		b.bus.Publish(e)
	}
	switch e.Kind {
	case events.KindStopped:
		b.notifyAsync(ep, client, "stopped", e.Client)
	case events.KindCanaryServed:
		b.notifyAsync(ep, client, "mark", e.Client)
	case events.KindAttack:
		if !b.attackBurst(ep.AppID, e.Client) {
			return
		}
		b.notifyAsync(ep, client, "attack", e.Client)
	case events.KindUpstreamDown:
		b.sendAlert(ep.AppID, "gateway_down", "", "Sentinel · Perimeter",
			fmt.Sprintf("%s is not answering its Perimeter gateway (%s). Agents can reach nothing until it is back.", appTitle(status, ep), oneLineText(e.Reason, 160)))
	}
}

// notifyAsync queues one outcome for the worker pool, after the cheap filters.
// The dedup key is checked here, so a burst of marks from one client is dropped
// without a gateway lookup; sendAlert checks it again when it claims the key.
func (b *perimeterBridge) notifyAsync(ep store.PerimeterTarget, client *perimeterClient, typ, clientID string) {
	if strings.TrimSpace(clientID) == "" || client == nil {
		return
	}
	if !b.alertWanted(ep.AppID, typ, clientID) {
		return
	}
	b.ensureNotifyWorkers()
	select {
	case b.notifyQ <- perimeterNotifyJob{ep: ep, client: client, typ: typ, clientID: clientID}:
	default:
		// The queue is full: a slow gateway loses a notification rather than the
		// event reader falling behind and dropping far more of them.
	}
}

// alertWanted is the cheap half of sendAlert: settings, quiet hours, and the
// hour's dedup, without the gateway lookup that names the client.
func (b *perimeterBridge) alertWanted(appID int64, typ, clientID string) bool {
	if appID <= 0 || strings.TrimSpace(clientID) == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), perimeterAdminTimeout)
	defer cancel()
	set, err := b.st.PerimeterAlertSettings(ctx)
	if err != nil || !set.Desktop || !set.Types[typ] {
		return false
	}
	now := b.now()
	if quietNow(now, set.QuietStart, set.QuietEnd) {
		return false
	}
	key := fmt.Sprintf("%d|%s|%s", appID, typ, clientID)
	b.mu.Lock()
	at, ok := b.alerted[key]
	b.mu.Unlock()
	return !ok || now.Sub(at) >= time.Hour
}

// pruneAlertStateLocked drops dedup entries older than the hour they gate and
// attack histograms whose hits have all aged out. The maps must not grow with
// every client a gateway ever saw.
func (b *perimeterBridge) pruneAlertStateLocked(now time.Time) {
	for key, at := range b.alerted {
		if now.Sub(at) >= time.Hour {
			delete(b.alerted, key)
		}
	}
	for group, at := range b.alertGroups {
		if now.Sub(at) >= time.Hour {
			delete(b.alertGroups, group)
			delete(b.alertCount, group)
		}
	}
	for key, hits := range b.attackHits {
		kept := hits[:0]
		for _, at := range hits {
			if now.Sub(at) <= time.Minute {
				kept = append(kept, at)
			}
		}
		if len(kept) == 0 {
			delete(b.attackHits, key)
			continue
		}
		b.attackHits[key] = kept
	}
}

// notifyOutcome sends one alert for a real client outcome. The gateway's own
// client record is checked first: a self-test or an allowed client never
// notifies, and a client the gateway cannot describe is not guessed at.
func (b *perimeterBridge) notifyOutcome(ep store.PerimeterTarget, client *perimeterClient, typ, clientID string) {
	if strings.TrimSpace(clientID) == "" || client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), perimeterAdminTimeout)
	defer cancel()
	var info perimeterClientInfo
	if err := client.jsonCall(ctx, "GET", "/clients/"+url.PathEscape(clientID), nil, &info); err != nil {
		return
	}
	if info.State == "selftest" || info.State == "allowed" {
		return
	}
	label := info.UALabel
	if label == "" {
		label = "a client"
	}
	short := clientID
	if len(short) > 8 {
		short = short[:8]
	}
	var body string
	switch typ {
	case "stopped":
		body = fmt.Sprintf("%s (%s) was stopped at %d of %d records on %s.", label, short, info.Records, info.Budget, firstText(info.LastPath, "the app"))
	case "mark":
		body = fmt.Sprintf("%s (%s) received %d marked record(s) on %s.", label, short, info.MarksServed, firstText(info.LastPath, "the app"))
	case "attack":
		body = fmt.Sprintf("%s (%s) was refused an attack burst on %s.", label, short, firstText(info.LastPath, "the app"))
	}
	b.sendAlert(ep.AppID, typ, clientID, "Sentinel · Perimeter", body)
}

// attackBurst reports whether this attack is the fifth in a minute from one
// client: the threshold the plan chose, so a single 404 probe is not an alert.
func (b *perimeterBridge) attackBurst(appID int64, clientID string) bool {
	if clientID == "" {
		return false
	}
	key := fmt.Sprintf("%d|%s", appID, clientID)
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	hits := b.attackHits[key]
	kept := hits[:0]
	for _, at := range hits {
		if now.Sub(at) <= time.Minute {
			kept = append(kept, at)
		}
	}
	kept = append(kept, now)
	b.attackHits[key] = kept
	return len(kept) == 5
}

// sendAlert applies the settings and the hour's dedup, then notifies. It returns
// whether a notification was actually sent.
func (b *perimeterBridge) sendAlert(appID int64, typ, clientID, title, body string) bool {
	if appID <= 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), perimeterAdminTimeout)
	defer cancel()
	set, err := b.st.PerimeterAlertSettings(ctx)
	if err != nil || !set.Desktop || !set.Types[typ] {
		return false
	}
	now := b.now()
	if quietNow(now, set.QuietStart, set.QuietEnd) {
		return false
	}
	key := fmt.Sprintf("%d|%s|%s", appID, typ, clientID)
	group := fmt.Sprintf("%d|%s", appID, typ)
	b.mu.Lock()
	if at, ok := b.alerted[key]; ok && now.Sub(at) < time.Hour {
		b.mu.Unlock()
		return false
	}
	b.alerted[key] = now
	if at, ok := b.alertGroups[group]; !ok || now.Sub(at) >= time.Hour {
		b.alertGroups[group] = now
		b.alertCount[group] = 1
	} else {
		b.alertCount[group]++
	}
	count := b.alertCount[group]
	b.mu.Unlock()

	if count > 1 {
		body = fmt.Sprintf("%s (%d this hour)", body, count)
	}
	body += " Open Sentinel → Live → Perimeter"
	if err := b.notify(title, body); err != nil {
		log.Printf("vantage: perimeter notification: %v", err)
		return false
	}
	return true
}

// quietNow reports whether now is inside the configured quiet window. The window
// may cross midnight (22:00 → 07:00); an empty or malformed bound means "not
// quiet", because a typo must not silence alerts forever.
func quietNow(now time.Time, start, end string) bool {
	from, okFrom := clockMinutes(start)
	to, okTo := clockMinutes(end)
	if !okFrom || !okTo || from == to {
		return false
	}
	at := now.Hour()*60 + now.Minute()
	if from < to {
		return at >= from && at < to
	}
	return at >= from || at < to // crosses midnight
}

// clockMinutes parses "HH:MM" into minutes since midnight.
func clockMinutes(v string) (int, bool) {
	parts := strings.SplitN(strings.TrimSpace(v), ":", 2)
	if len(parts) != 2 {
		return 0, false
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, false
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// fanout delivers one event to the app's stream subscribers without blocking:
// a slow screen misses events rather than stalling the gateway reader.
func (b *perimeterBridge) fanout(appID int64, e events.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sent := perimeterStreamEvent{AppID: appID, Event: e}
	for _, ch := range b.streams[appID] {
		select {
		case ch <- sent:
		default:
		}
	}
}

// subscribe registers one /stream reader.
func (b *perimeterBridge) subscribe(appID int64) (<-chan perimeterStreamEvent, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextSub++
	id := b.nextSub
	ch := make(chan perimeterStreamEvent, 32)
	if b.streams[appID] == nil {
		b.streams[appID] = map[int]chan perimeterStreamEvent{}
	}
	b.streams[appID][id] = ch
	return ch, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if m := b.streams[appID]; m != nil {
			// The channel is not closed: fanout may be sending under the same
			// lock, and a reader exits on its request context.
			delete(m, id)
		}
	}
}

// cacheStatus keeps the last /status per app for the routes that must not wait on
// a gateway (GET /api/apps, Posture).
func (b *perimeterBridge) cacheStatus(appID int64, status perimeterStatus) {
	if appID <= 0 {
		return
	}
	b.mu.Lock()
	b.statuses[appID] = status
	b.statusAt[appID] = b.now()
	b.mu.Unlock()
}

// cachedStatus returns the last /status for an app.
func (b *perimeterBridge) cachedStatus(appID int64) (perimeterStatus, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.statuses[appID]
	return s, ok
}

// appLabel names the app a target fronts, for notification text.
func (b *perimeterBridge) appLabel(ep store.PerimeterTarget) string {
	if ep.AppID > 0 {
		if app, err := b.st.GetApp(context.Background(), ep.AppID); err == nil && strings.TrimSpace(app.Name) != "" {
			return app.Name
		}
	}
	if status, ok := b.cachedStatus(ep.AppID); ok && status.App != "" {
		return status.App
	}
	return "The app"
}

// appTitle prefers the gateway's own name for the app.
func appTitle(status perimeterStatus, ep store.PerimeterTarget) string {
	if strings.TrimSpace(status.App) != "" {
		return status.App
	}
	return "The app"
}

// firstText returns v, or fallback when it is blank.
func firstText(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

// oneLineText flattens text for a notification body.
func oneLineText(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	if s == "" {
		return "no reason given"
	}
	return s
}

// notifySend runs the platform's notification command. It is a variable so a
// test can record what would have been shown without a desktop session.
var notifySend = func(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

// desktopNotify shows one desktop notification, or does nothing on a platform
// with no supported notifier.
func desktopNotify(title, body string) error {
	switch runtime.GOOS {
	case "linux":
		return notifySend("notify-send", "-a", "Sentinel", title, body)
	case "darwin":
		script := fmt.Sprintf("display notification %q with title %q", body, title)
		return notifySend("osascript", "-e", script)
	}
	return nil
}

// errPerimeterNoTarget is the setup refusal the routes share.
var errPerimeterNoTarget = errors.New("no Perimeter gateway is connected for this app")
