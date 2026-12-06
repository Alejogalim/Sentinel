package nightscope

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// DefaultIgnoreRepos is the repo the radar must never alert on: this one. The
// canaries live only in SQLite, but a stale branch, a test fixture or a fork
// would still be a hit, and "we found our own source" is not news.
const DefaultIgnoreRepos = "Alejogalim/sentinel"

// MaxIntervalHours is a year: a longer interval is a typo, not a schedule.
const MaxIntervalHours = 24 * 365

// DefaultSources are the sources an install enables when settings say nothing.
// github and itunes need no configuration beyond a token for github; web needs
// a key and reports itself disabled without one.
var DefaultSources = []string{SourceGitHub, SourceGitHubRepos, SourceITunes, SourceWeb}

// Settings is the radar's configuration after defaults are applied: what the
// store holds when it holds something, else the defaults.
type Settings struct {
	WebhookURL  string
	IgnoreRepos []string
	// WatchRepos are owner/name repos whose forks the repository source scans.
	// It has no settings column yet, so it is read from the environment:
	// SENTINEL_NIGHTSCOPE_WATCH_REPOS, comma-separated, empty by default.
	WatchRepos []string
	// OwnListings are the app's own store listings: track ids or exact seller
	// names, so the lookalike source does not report the app to itself.
	OwnListings   []string
	Enabled       []string
	IntervalHours int
}

// DefaultSettings is the first-run configuration.
func DefaultSettings() Settings {
	return Settings{
		IgnoreRepos: []string{DefaultIgnoreRepos},
		WatchRepos:  splitList(os.Getenv("SENTINEL_NIGHTSCOPE_WATCH_REPOS")),
		// Never nil: the API marshals this to JSON, and the screen joins it.
		// A null here blanked the entire Vantage app (audit, P0).
		OwnListings:   []string{},
		Enabled:       append([]string(nil), DefaultSources...),
		IntervalHours: DefaultIntervalHours,
	}
}

// LoadSettings reads the stored radar settings, applying defaults to anything
// the row leaves empty. A missing row is the normal first run, not an error.
func LoadSettings(ctx context.Context, st *store.Store) (Settings, error) {
	out := DefaultSettings()
	row, found, err := st.LoadNightscopeSettings(ctx)
	if err != nil {
		return out, err
	}
	if !found {
		return out, nil
	}
	out.WebhookURL = strings.TrimSpace(row.WebhookURL)
	out.OwnListings = splitList(row.OwnListings)
	if list := splitList(row.IgnoreRepos); len(list) > 0 {
		out.IgnoreRepos = list
	}
	if list := splitList(row.Sources); len(list) > 0 {
		out.Enabled = list
	}
	if row.IntervalHours > 0 {
		out.IntervalHours = row.IntervalHours
	}
	return out, nil
}

// splitList turns a stored comma list into values, dropping blanks so a trailing
// comma cannot name an empty repo.
func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// JoinList is splitList's inverse, for settings written back to the store.
func JoinList(xs []string) string {
	clean := make([]string, 0, len(xs))
	for _, x := range xs {
		if v := strings.TrimSpace(x); v != "" {
			clean = append(clean, v)
		}
	}
	return strings.Join(clean, ",")
}

// Sources builds the source set this configuration enables, in a fixed order so
// a run's status list reads the same every time. A disabled source is still
// built: it is what reports why it cannot run.
func (s Settings) Sources() []Source {
	on := make(map[string]bool, len(s.Enabled))
	for _, name := range s.Enabled {
		on[strings.ToLower(strings.TrimSpace(name))] = true
	}
	all := []Source{
		NewGitHub(s.IgnoreRepos),
		NewGitHubRepos(s.IgnoreRepos, s.WatchRepos),
		NewITunes(s.OwnListings...),
		NewWeb(),
	}
	out := make([]Source, 0, len(all))
	for _, src := range all {
		if on[src.Name()] {
			out = append(out, src)
		}
	}
	return out
}

// Notifier returns the configured webhook, or nil when there is none.
func (s Settings) Notifier() Notifier {
	if strings.TrimSpace(s.WebhookURL) == "" {
		return nil
	}
	return NewWebhook(s.WebhookURL)
}

// Due reports whether an app should be swept now. An app that was never swept is
// always due; otherwise the interval decides, with the last run's start so a
// long run does not delay the next one.
//
// A skipped run does not count as a sweep: nothing was asked, so the app stays
// due and the next check tries again rather than waiting out the interval.
func Due(last *store.NightscopeRun, now time.Time, intervalHours int) bool {
	if last == nil || last.Status == "skipped" {
		return true
	}
	if intervalHours <= 0 {
		intervalHours = DefaultIntervalHours
	}
	if intervalHours > MaxIntervalHours {
		intervalHours = MaxIntervalHours
	}
	return now.Sub(last.Started) >= time.Duration(intervalHours)*time.Hour
}
