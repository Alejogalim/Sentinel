package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Alejogalim/sentinel/internal/nightscope"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
)

// sweepInterval is how often the scheduler looks for due apps. It is not the
// radar's period (that is settings' interval hours): this is only how often we
// check whether a period has passed.
const sweepInterval = 5 * time.Minute

// runTimeout bounds one app's sweep: a source set of six marks paced at
// ~6s each plus the webhook, with room for a slow API.
const runTimeout = 5 * time.Minute

// radar runs sweeps for Nucleus. One sweep at a time: the sources are rate
// limited and the store is shared, so two concurrent sweeps would mostly wait
// on each other.
type radar struct {
	st *store.Store
	// sources builds the source set from settings and the shared credentials.
	// Tests replace it so routes and the scheduler can be exercised without
	// the network.
	sources func(nightscope.Settings, nightscope.Credentials) []nightscope.Source
	mu      sync.Mutex
	// lockedAt throttles the "trial/licence required" log to once an hour: a
	// locked scheduler checks every five minutes and must not spam the log.
	lockedAt time.Time
}

// newRadar wires the real sources.
func newRadar(st *store.Store) *radar {
	return &radar{
		st: st,
		sources: func(s nightscope.Settings, c nightscope.Credentials) []nightscope.Source {
			return s.Sources(c)
		},
	}
}

// entitled reports whether a sweep may search: the local trial or a signed
// Overclock licence. The core checks the same rule before proxying, but a
// scheduler that trusted the caller would let a loopback client bypass it.
func (r *radar) entitled(ctx context.Context, set nightscope.Settings, now time.Time) (bool, error) {
	if nightscope.TrialActive(set.TrialStarted, now) {
		return true, nil
	}
	token, claims, found, err := r.st.LoadLicense(ctx)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	verified, err := overclock.Verify(overclock.PublicKey, token, now)
	switch {
	case err == nil:
		claims = verified
	case errors.Is(err, overclock.ErrExpired):
		// Describe still reports the stored plan and date, which is what the
		// log needs.
	default:
		return false, nil
	}
	for _, u := range overclock.Describe(claims, now).Unlocked {
		if u == string(overclock.FeatureNightscope) {
			return true, nil
		}
	}
	return false, nil
}

// loadCredentials reads the shared file. A missing file is normal; a broken
// one is returned so the UI can say why the keyed sources are not running.
func (r *radar) loadCredentials() (nightscope.Credentials, error) {
	creds, _, err := nightscope.LoadCredentials()
	return creds, err
}

// run sweeps one app and returns what it did.
//
// The timeout starts after the lock is taken, so a request that queued behind
// another sweep is not charged for the wait — it gets its own full budget. The
// store work inside Run is separate from that budget: the hits are facts, and a
// sweep that ran out of time while searching must still keep what it found.
func (r *radar) run(ctx context.Context, appID int64) (nightscope.RunResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	set, err := nightscope.LoadSettings(ctx, r.st)
	if err != nil {
		return nightscope.RunResult{}, err
	}
	ok, err := r.entitled(ctx, set, time.Now())
	if err != nil {
		return nightscope.RunResult{}, err
	}
	if !ok {
		return nightscope.RunResult{}, errors.New("nightscope needs an Overclock licence or a trial")
	}
	creds, err := r.loadCredentials()
	if err != nil {
		return nightscope.RunResult{}, err
	}
	res, err := nightscope.Run(runCtx, r.st, appID, r.sources(set, creds), set.Notifier())
	if err != nil {
		return res, err
	}
	if res.Notify != "" {
		// The run row already carries it; the log is what a headless install
		// has to read.
		log.Printf("nucleus: nightscope: %s run %d: alert failed: %s", res.App, res.RunID, res.Notify)
	}
	return res, nil
}

// sweep runs every app that is due, sequentially. A sweep that fails for one
// app does not stop the others: the run row and the UI record the failure.
func (r *radar) sweep(ctx context.Context) {
	apps, err := r.st.ListApps(ctx)
	if err != nil {
		log.Printf("nucleus: nightscope: list apps: %v", err)
		return
	}
	set, err := nightscope.LoadSettings(ctx, r.st)
	if err != nil {
		log.Printf("nucleus: nightscope: settings: %v", err)
		return
	}
	now := time.Now().UTC()
	ok, err := r.entitled(ctx, set, now)
	if err != nil {
		log.Printf("nucleus: nightscope: licence: %v", err)
		return
	}
	if !ok {
		if r.lockedAt.IsZero() || now.Sub(r.lockedAt) >= time.Hour {
			r.lockedAt = now
			log.Printf("nucleus: nightscope: paused: start the trial or activate an Overclock licence")
		}
		return
	}
	last, err := r.st.LastNightscopeRuns(ctx)
	if err != nil {
		log.Printf("nucleus: nightscope: last runs: %v", err)
		return
	}
	for _, app := range apps {
		if ctx.Err() != nil {
			return
		}
		var previous *store.NightscopeRun
		if run, ok := last[app.ID]; ok {
			previous = &run
		}
		if !nightscope.Due(previous, now, set.IntervalHours) {
			continue
		}
		res, err := r.run(ctx, app.ID)
		if err != nil {
			log.Printf("nucleus: nightscope: %s: %v", app.Name, err)
			continue
		}
		log.Printf("nucleus: nightscope: %s run %d: %d new, %d total, %s", app.Name, res.RunID, res.NewHits, res.Total, res.Status)
		if res.Notify != "" {
			log.Printf("nucleus: nightscope: %s run %d: alert failed: %s", app.Name, res.RunID, res.Notify)
		}
	}
}

// startScheduler sweeps once shortly after start and then on every tick.
func startScheduler(ctx context.Context, r *radar) {
	go func() {
		// Not immediately: a machine that just booted is busy, and a sweep is
		// never urgent enough to compete with start-up.
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				r.sweep(ctx)
				timer.Reset(sweepInterval)
			}
		}
	}()
}

// allowedHosts are the Host values the radar answers. A request whose Host is
// somewhere else was sent by a page (a DNS-rebinding attempt arrives with the
// attacker's name but a loopback address), so the peer check alone is not
// enough.
func allowedHosts() map[string]bool {
	hosts := map[string]bool{"127.0.0.1:7700": true, "localhost:7700": true, "[::1]:7700": true}
	// The configured listen address is always legitimate.
	if addr := env("NUCLEUS_LISTEN", ":7700"); addr != "" {
		hosts[strings.ToLower(addr)] = true
		if h, p, err := net.SplitHostPort(addr); err == nil {
			hosts[net.JoinHostPort(h, p)] = true
		}
	}
	return hosts
}

// guarded is the radar's entry check: loopback peer, an acceptable Host, no
// forwarding header, and JSON on anything that writes.
//
// Nucleus listens on all interfaces by default (the hosted Perimeter registry
// needs a reachable port), but the radar reads the operator's store and spends
// their rate limits, so it is not something another host may call — and not
// something a page on this machine may call either.
func guarded(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			writeError(w, http.StatusForbidden, errNotLoopback)
			return
		}
		if !allowedHosts()[strings.ToLower(r.Host)] {
			writeError(w, http.StatusForbidden, errNotLoopback)
			return
		}
		if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "" {
			writeError(w, http.StatusForbidden, errNotLoopback)
			return
		}
		if r.Method != http.MethodGet && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, errors.New("content type must be application/json"))
			return
		}
		next(w, r)
	}
}

// errNotLoopback is the one refusal the radar's routes give a remote caller.
var errNotLoopback = errors.New("nightscope is loopback-only")

// nightscopeRoutes registers POST /nightscope/run and GET /nightscope/status.
//
// status answers what the source set would do right now plus each app's last
// run; run is synchronous because the caller is the UI's "Run now" button and
// wants the result it then displays.
func nightscopeRoutes(mux *http.ServeMux, r *radar) {
	mux.HandleFunc("POST /nightscope/run", guarded(func(w http.ResponseWriter, req *http.Request) {
		req.Body = http.MaxBytesReader(w, req.Body, 1<<16)
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if body.AppID == 0 {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		res, err := r.run(req.Context(), body.AppID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, err)
				return
			}
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))

	mux.HandleFunc("GET /nightscope/status", guarded(func(w http.ResponseWriter, req *http.Request) {
		set, err := nightscope.LoadSettings(req.Context(), r.st)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		creds, err := r.loadCredentials()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		sources := make([]nightscope.SourceStatus, 0, 4)
		for _, src := range r.sources(set, creds) {
			st := nightscope.SourceStatus{Name: src.Name(), Enabled: true}
			if ok, reason := nightscope.Ready(src); !ok {
				st.Enabled = false
				st.Reason = reason
			}
			sources = append(sources, st)
		}
		apps, err := r.st.ListApps(req.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		last, err := r.st.LastNightscopeRuns(req.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		type appStatus struct {
			AppID   int64                `json:"appId"`
			App     string               `json:"app"`
			LastRun *store.NightscopeRun `json:"lastRun,omitempty"`
			Due     bool                 `json:"due"`
		}
		out := make([]appStatus, 0, len(apps))
		now := time.Now().UTC()
		for _, app := range apps {
			entry := appStatus{AppID: app.ID, App: app.Name}
			if run, ok := last[app.ID]; ok {
				entry.LastRun = &run
			}
			entry.Due = nightscope.Due(entry.LastRun, now, set.IntervalHours)
			out = append(out, entry)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"sources":       sources,
			"apps":          out,
			"intervalHours": set.IntervalHours,
		})
	}))
}
