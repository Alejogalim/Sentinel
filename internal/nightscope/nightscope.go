// Package nightscope is the clone radar: it searches public sources for the
// install's Tripwire marks and for lookalike listings, stores what it finds and
// tells the operator about anything new.
//
// Everything here is pure logic behind one small interface, so a source can be
// exercised against an httptest fake and the runner against a temporary store.
// Nothing in this package talks to the network unless a source is asked to.
package nightscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// UserAgent identifies the radar to the sources it queries. Some APIs refuse a
// request with no user agent at all.
const UserAgent = "Sentinel-Nightscope/0.1"

// DefaultIntervalHours is how often an app is swept when settings say nothing.
const DefaultIntervalHours = 6

// Hit kinds.
const (
	KindCanary    = "canary"    // a Tripwire mark was found verbatim
	KindLookalike = "lookalike" // a listing that resembles the app, no mark
)

// Source names. They are the strings stored in nightscope_hits.source and the
// ones settings may enable.
const (
	SourceGitHub = "github"
	// SourceGitHubRepos is the second GitHub transport: repository search plus
	// tarball scanning, for repos the code-search index never covered.
	SourceGitHubRepos = "github-repos"
	SourceITunes      = "itunes"
	SourceWeb         = "web"
)

// Hit is one thing a source found. The runner decides whether it is new, stores
// it and tells the webhook about it.
type Hit struct {
	Source  string  `json:"source"`
	Kind    string  `json:"kind"`
	Canary  string  `json:"canary,omitempty"`
	URL     string  `json:"url"`
	Title   string  `json:"title,omitempty"`
	Repo    string  `json:"repo,omitempty"`
	Path    string  `json:"path,omitempty"`
	Snippet string  `json:"snippet,omitempty"`
	Score   float64 `json:"score,omitempty"`
}

// Source is one place the radar looks. Search never mutates the app and never
// writes to the store: the runner owns both.
type Source interface {
	Name() string
	Search(ctx context.Context, app store.App, canaries []string) ([]Hit, error)
}

// conditional is a source that knows whether it can run at all. A source whose
// key is absent is not an error: it is disabled, with a reason the UI shows.
type conditional interface {
	Ready() (bool, string)
}

// SourceStatus is one source's outcome for a run, or its readiness when no run
// has happened: the UI shows these as chips.
type SourceStatus struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`
	Hits    int    `json:"hits"`
	Error   string `json:"error,omitempty"`
}

// Ready reports whether s can run and, when it cannot, the sentence to show.
func Ready(s Source) (bool, string) {
	if c, ok := s.(conditional); ok {
		return c.Ready()
	}
	return true, ""
}

// RunResult is what one sweep did. The webhook and the UI both read it.
type RunResult struct {
	RunID    int64                 `json:"runId"`
	AppID    int64                 `json:"appId"`
	App      string                `json:"app"`
	Started  time.Time             `json:"started"`
	Finished time.Time             `json:"finished"`
	Status   string                `json:"status"` // ok | partial | error
	Error    string                `json:"error,omitempty"`
	NewHits  int                   `json:"newHits"`
	Total    int                   `json:"totalHits"`
	Hits     []store.NightscopeHit `json:"hits"` // the new ones, with their ids
	Sources  []SourceStatus        `json:"sources"`
	Notified bool                  `json:"notified"`
	Notify   string                `json:"notifyError,omitempty"`
}

// Notifier is told about the hits a run added. A nil Notifier means "no alert",
// which is a normal install with no webhook configured.
type Notifier interface {
	Notify(ctx context.Context, app store.App, hits []store.NightscopeHit) error
}

// Run sweeps one app with the given sources and records the outcome.
//
// Deduplication is against the stored hits, keyed by (source, url, canary): a
// repo that keeps a mark is bumped, not alerted again. The webhook is called
// only when the run added something, so a quiet night sends nothing.
func Run(ctx context.Context, st *store.Store, appID int64, sources []Source, notifier Notifier) (RunResult, error) {
	app, err := st.GetApp(ctx, appID)
	if err != nil {
		return RunResult{}, err
	}
	// Retired marks are searched too: a copy made before a regeneration still
	// carries the old value, and finding it is the whole point.
	cans, err := tripwire.ListForDecode(ctx, st, appID)
	if err != nil {
		return RunResult{}, fmt.Errorf("nightscope: canaries: %w", err)
	}
	canaries := tripwire.Values(cans)

	existing, err := st.ListNightscopeHits(ctx, appID, 0)
	if err != nil {
		return RunResult{}, err
	}
	known := make(map[string]bool, len(existing))
	for _, h := range existing {
		known[hitKey(h.Source, h.URL, h.Canary)] = true
	}

	res := RunResult{
		AppID:   appID,
		App:     app.Name,
		Started: time.Now().UTC(),
		Sources: make([]SourceStatus, 0, len(sources)),
	}

	var (
		collected []Hit
		failed    int
		tried     int
	)
	for _, src := range sources {
		status := SourceStatus{Name: src.Name(), Enabled: true}
		if ok, reason := Ready(src); !ok {
			status.Enabled = false
			status.Reason = reason
			res.Sources = append(res.Sources, status)
			continue
		}
		tried++
		hits, err := src.Search(ctx, app, canaries)
		if err != nil {
			status.Error = err.Error()
			failed++
		}
		status.Hits = len(hits)
		res.Sources = append(res.Sources, status)
		collected = append(collected, hits...)
	}

	// One row per (source, url, canary) even when a source reports a file twice.
	fresh := make([]Hit, 0, len(collected))
	seen := make(map[string]bool, len(collected))
	for _, h := range collected {
		if strings.TrimSpace(h.URL) == "" {
			continue
		}
		k := hitKey(h.Source, h.URL, h.Canary)
		if known[k] || seen[k] {
			continue
		}
		seen[k] = true
		fresh = append(fresh, h)
	}

	now := time.Now().UTC()
	rows := make([]store.NightscopeHit, 0, len(collected))
	for _, h := range collected {
		rows = append(rows, store.NightscopeHit{
			AppID:     appID,
			Source:    h.Source,
			Kind:      h.Kind,
			Canary:    h.Canary,
			URL:       h.URL,
			Title:     h.Title,
			Repo:      h.Repo,
			Path:      h.Path,
			Snippet:   h.Snippet,
			Score:     h.Score,
			FirstSeen: now,
			LastSeen:  now,
		})
	}
	// Persisting is not part of the search budget: a sweep that ran out of time
	// still found what it found, and dropping it would make the next run search
	// the same sites again for the same answer.
	saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer saveCancel()
	if err := st.UpsertNightscopeHits(saveCtx, rows); err != nil {
		return RunResult{}, err
	}
	// Read them back so the result carries the stored ids (and the first_seen a
	// hit that was already known kept).
	stored, err := st.ListNightscopeHits(saveCtx, appID, 0)
	if err != nil {
		return RunResult{}, err
	}

	res.NewHits = len(fresh)
	res.Total = len(stored)
	res.Hits = newStoredHits(stored, fresh)
	res.Finished = time.Now().UTC()
	switch {
	case tried == 0:
		// Nothing ran: no keys, or every source disabled. "Skipped" is not a
		// sweep, so the scheduler keeps the app due instead of waiting six
		// hours on a run that never asked anything.
		res.Status = "skipped"
		res.Error = "no source could run"
	case failed == tried && len(collected) == 0:
		res.Status = "error"
		res.Error = "every source failed"
	case failed > 0:
		res.Status = "partial"
	default:
		res.Status = "ok"
	}

	// Alert the queue, newest first; mark only the ones the message listed so
	// the rest survive to the next run. Sending is time-bounded and uses a
	// context that outlives the sweep: the hits are already stored, and a
	// cancelled request must not also cancel the delivery.
	// What an alert must cover: every canary hit no delivered alert has carried
	// yet, including ones an earlier run found but could not send. Selecting
	// from the store (not from this run's hits) is what makes a webhook outage
	// lose no alert: the next run picks the queue back up.
	queued, err := st.UnnotifiedCanaryHits(saveCtx, appID)
	if err != nil {
		return RunResult{}, err
	}
	if notifier != nil && len(queued) > 0 {
		alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		sent := queued
		if len(sent) > alertCap {
			sent = sent[:alertCap]
		}
		if err := notifier.Notify(alertCtx, app, sent); err != nil {
			// A notifier that fails does not fail the run: the hits are stored
			// and the UI shows them. The error is kept on the run row.
			res.Notify = err.Error()
		} else {
			res.Notified = true
			ids := make([]int64, 0, len(sent))
			for _, h := range sent {
				ids = append(ids, h.ID)
			}
			if err := st.MarkNotified(saveCtx, ids, time.Now().UTC()); err != nil {
				log.Printf("nightscope: %s: marking alerts sent: %v", app.Name, err)
			}
		}
	}

	body, err := jsonSources(res.Sources)
	if err != nil {
		return res, err
	}
	runID, err := st.SaveNightscopeRun(saveCtx, store.NightscopeRun{
		AppID:       appID,
		Started:     res.Started,
		Finished:    res.Finished,
		Status:      res.Status,
		Error:       res.Error,
		NewHits:     res.NewHits,
		TotalHits:   res.Total,
		Sources:     body,
		NotifyError: res.Notify,
	})
	if err != nil {
		return res, err
	}
	res.RunID = runID
	return res, nil
}

// newStoredHits returns the stored rows for the hits this run added, in the
// order they were found.
func newStoredHits(all []store.NightscopeHit, fresh []Hit) []store.NightscopeHit {
	wanted := make(map[string]bool, len(fresh))
	for _, h := range fresh {
		wanted[hitKey(h.Source, h.URL, h.Canary)] = true
	}
	out := make([]store.NightscopeHit, 0, len(fresh))
	for _, row := range all {
		if wanted[hitKey(row.Source, row.URL, row.Canary)] {
			out = append(out, row)
		}
	}
	return out
}

// hitKey is the schema's uniqueness tuple, so "is this new" and "does the store
// already have it" can never disagree.
func hitKey(source, url, canary string) string {
	return source + "\x00" + url + "\x00" + canary
}

// jsonSources marshals a run's per-source outcomes; the run row keeps them
// verbatim so the UI reads back what happened, not a re-derivation.
func jsonSources(list []SourceStatus) ([]byte, error) {
	if list == nil {
		list = []SourceStatus{}
	}
	return json.Marshal(list)
}

// alertCap is how many hits one message lists. The rest stay unnotified and go
// out with the next run, which is why the queue is read from the store.
const alertCap = 10

// ErrNoWebhook reports a test alert with nothing configured.
var ErrNoWebhook = errors.New("nightscope: no webhook is configured")
