package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NightscopeHit is one thing the radar found: a Tripwire mark in a public repo,
// or an app-store listing that resembles the app.
type NightscopeHit struct {
	ID        int64     `json:"id"`
	AppID     int64     `json:"appId"`
	Source    string    `json:"source"` // github | itunes | web
	Kind      string    `json:"kind"`   // canary | lookalike
	Canary    string    `json:"canary,omitempty"`
	URL       string    `json:"url"`
	Title     string    `json:"title,omitempty"`
	Repo      string    `json:"repo,omitempty"`
	Path      string    `json:"path,omitempty"`
	Snippet   string    `json:"snippet,omitempty"`
	Score     float64   `json:"score,omitempty"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	// NotifiedAt is when a delivered alert covered this hit; nil means it has
	// never been in one, which is what the next run selects.
	NotifiedAt *time.Time `json:"notifiedAt,omitempty"`
}

// NightscopeRun is one scheduled (or manual) radar sweep.
type NightscopeRun struct {
	ID        int64           `json:"id"`
	AppID     int64           `json:"appId"`
	Started   time.Time       `json:"started"`
	Finished  time.Time       `json:"finished"`
	Status    string          `json:"status"` // ok | partial | error
	Error     string          `json:"error,omitempty"`
	NewHits   int             `json:"newHits"`
	TotalHits int             `json:"totalHits"`
	Sources   json.RawMessage `json:"sources"`
	// NotifyError is why a webhook post failed, kept on the run row so a lost
	// alert is discoverable from the UI and not only in a log.
	NotifyError string `json:"notifyError,omitempty"`
}

// NightscopeSettings is the install's radar configuration. It is stored as one
// row (nightscope_settings), so every process that reads it agrees.
type NightscopeSettings struct {
	WebhookURL    string
	IgnoreRepos   string // comma-separated owner/name
	WatchRepos    string // comma-separated owner/name whose forks are scanned
	OwnListings   string // comma-separated track ids or exact seller names
	Sources       string // comma-separated source names
	IntervalHours int
	// TrialStarted is when the operator began the local 14-day Nightscope
	// trial. Zero means it was never started.
	TrialStarted time.Time
	Updated      time.Time
}

// UpsertNightscopeHits stores hits, bumping last_seen for a hit the store
// already had. A hit is identified by (app, source, url, canary), which is what
// the schema's UNIQUE constraint says, so a repo that keeps a mark stays one row
// and the run that finds it again is not a second alert.
func (s *Store) UpsertNightscopeHits(ctx context.Context, hits []NightscopeHit) error {
	if len(hits) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: upsert nightscope hits: %w", err)
	}
	defer tx.Rollback()

	for _, h := range hits {
		if h.AppID == 0 || strings.TrimSpace(h.URL) == "" {
			return InvalidError("store: nightscope hit needs an app and a url")
		}
		if h.Kind != "canary" && h.Kind != "lookalike" {
			return InvalidError("store: nightscope hit kind must be canary or lookalike, got " + h.Kind)
		}
		if h.FirstSeen.IsZero() {
			h.FirstSeen = time.Now().UTC()
		}
		if h.LastSeen.IsZero() {
			h.LastSeen = h.FirstSeen
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO nightscope_hits
			   (app_id, source, kind, canary, url, title, repo, path, snippet, score, first_seen, last_seen)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (app_id, source, url, canary) DO UPDATE SET
			     last_seen = excluded.last_seen,
			     title     = CASE WHEN excluded.title <> '' THEN excluded.title ELSE nightscope_hits.title END,
			     repo      = CASE WHEN excluded.repo <> '' THEN excluded.repo ELSE nightscope_hits.repo END,
			     path      = CASE WHEN excluded.path <> '' THEN excluded.path ELSE nightscope_hits.path END,
			     snippet   = CASE WHEN excluded.snippet <> '' THEN excluded.snippet ELSE nightscope_hits.snippet END,
			     score     = MAX(nightscope_hits.score, excluded.score)`,
			h.AppID, h.Source, h.Kind, h.Canary, h.URL, h.Title, h.Repo, h.Path, h.Snippet,
			h.Score, formatTime(h.FirstSeen), formatTime(h.LastSeen)); err != nil {
			return fmt.Errorf("store: upsert nightscope hit: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit nightscope hits: %w", err)
	}
	return nil
}

// optionalTime parses a nullable RFC3339 column.
func optionalTime(v sql.NullString) (*time.Time, error) {
	if !v.Valid || v.String == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// MarkNotified records that a delivered alert covered these hits. Only the ids
// a message actually listed are marked, so hits past an alert's cap stay queued
// for the next run instead of disappearing behind it.
func (s *Store) MarkNotified(ctx context.Context, ids []int64, at time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, 0, len(ids)+1)
	args = append(args, formatTime(at))
	for _, id := range ids {
		args = append(args, id)
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nightscope_hits SET notified_at = ? WHERE id IN (`+placeholders+`)`, args...); err != nil {
		return fmt.Errorf("store: mark nightscope hits notified: %w", err)
	}
	return nil
}

// UnnotifiedCanaryHits returns every canary hit no delivered alert has covered
// yet, newest first. Lookalikes are leads, not marks off the app, so they are
// not alerted on.
func (s *Store) UnnotifiedCanaryHits(ctx context.Context, appID int64) ([]NightscopeHit, error) {
	hits, err := s.ListNightscopeHits(ctx, appID, 0)
	if err != nil {
		return nil, err
	}
	out := make([]NightscopeHit, 0, 4)
	for _, h := range hits {
		if h.Kind == "canary" && h.NotifiedAt == nil {
			out = append(out, h)
		}
	}
	return out, nil
}

// ListNightscopeHits returns an app's hits, canary hits first and newest first
// inside each group: a mark that came off the app is the one worth looking at.
// limit <= 0 means every hit.
func (s *Store) ListNightscopeHits(ctx context.Context, appID int64, limit int) ([]NightscopeHit, error) {
	query := `SELECT id, app_id, source, kind, canary, url, title, repo, path, snippet, score, first_seen, last_seen, notified_at
	          FROM nightscope_hits WHERE app_id = ?
	          ORDER BY CASE kind WHEN 'canary' THEN 0 ELSE 1 END, last_seen DESC, id DESC`
	args := []any{appID}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list nightscope hits: %w", err)
	}
	defer rows.Close()

	out := make([]NightscopeHit, 0, 16)
	for rows.Next() {
		var (
			h        NightscopeHit
			title    sql.NullString
			repo     sql.NullString
			path     sql.NullString
			snippet  sql.NullString
			firstS   string
			lastS    string
			notified sql.NullString
		)
		if err := rows.Scan(&h.ID, &h.AppID, &h.Source, &h.Kind, &h.Canary, &h.URL,
			&title, &repo, &path, &snippet, &h.Score, &firstS, &lastS, &notified); err != nil {
			return nil, fmt.Errorf("store: scan nightscope hit: %w", err)
		}
		h.Title, h.Repo, h.Path, h.Snippet = title.String, repo.String, path.String, snippet.String
		if h.FirstSeen, err = time.Parse(time.RFC3339, firstS); err != nil {
			return nil, fmt.Errorf("store: parse nightscope first_seen: %w", err)
		}
		if h.LastSeen, err = time.Parse(time.RFC3339, lastS); err != nil {
			return nil, fmt.Errorf("store: parse nightscope last_seen: %w", err)
		}
		if h.NotifiedAt, err = optionalTime(notified); err != nil {
			return nil, fmt.Errorf("store: parse nightscope notified_at: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// GetNightscopeHit returns one hit, or ErrNotFound.
func (s *Store) GetNightscopeHit(ctx context.Context, id int64) (NightscopeHit, error) {
	var (
		h        NightscopeHit
		title    sql.NullString
		repo     sql.NullString
		path     sql.NullString
		snippet  sql.NullString
		firstS   string
		lastS    string
		notified sql.NullString
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, app_id, source, kind, canary, url, title, repo, path, snippet, score, first_seen, last_seen, notified_at
		 FROM nightscope_hits WHERE id = ?`, id).
		Scan(&h.ID, &h.AppID, &h.Source, &h.Kind, &h.Canary, &h.URL,
			&title, &repo, &path, &snippet, &h.Score, &firstS, &lastS, &notified)
	if errors.Is(err, sql.ErrNoRows) {
		return NightscopeHit{}, ErrNotFound
	}
	if err != nil {
		return NightscopeHit{}, fmt.Errorf("store: get nightscope hit: %w", err)
	}
	h.Title, h.Repo, h.Path, h.Snippet = title.String, repo.String, path.String, snippet.String
	if h.FirstSeen, err = time.Parse(time.RFC3339, firstS); err != nil {
		return NightscopeHit{}, fmt.Errorf("store: parse nightscope first_seen: %w", err)
	}
	if h.LastSeen, err = time.Parse(time.RFC3339, lastS); err != nil {
		return NightscopeHit{}, fmt.Errorf("store: parse nightscope last_seen: %w", err)
	}
	if h.NotifiedAt, err = optionalTime(notified); err != nil {
		return NightscopeHit{}, fmt.Errorf("store: parse nightscope notified_at: %w", err)
	}
	return h, nil
}

// SaveNightscopeRun records one sweep and returns its id.
func (s *Store) SaveNightscopeRun(ctx context.Context, run NightscopeRun) (int64, error) {
	if run.AppID == 0 {
		return 0, InvalidError("store: nightscope run needs an app")
	}
	if run.Started.IsZero() {
		run.Started = time.Now().UTC()
	}
	if run.Finished.IsZero() {
		run.Finished = run.Started
	}
	sources := run.Sources
	if len(sources) == 0 {
		sources = json.RawMessage("[]")
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO nightscope_runs (app_id, started, finished, status, error, new_hits, total_hits, sources, notify_error)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.AppID, formatTime(run.Started), formatTime(run.Finished), run.Status,
		nullString(run.Error), run.NewHits, run.TotalHits, string(sources), nullString(run.NotifyError))
	if err != nil {
		return 0, fmt.Errorf("store: save nightscope run: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: nightscope run id: %w", err)
	}
	return id, nil
}

// ListNightscopeRuns returns an app's runs newest first. limit <= 0 means all.
func (s *Store) ListNightscopeRuns(ctx context.Context, appID int64, limit int) ([]NightscopeRun, error) {
	query := `SELECT id, app_id, started, finished, status, error, new_hits, total_hits, sources, notify_error
	          FROM nightscope_runs WHERE app_id = ? ORDER BY started DESC, id DESC`
	args := []any{appID}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list nightscope runs: %w", err)
	}
	defer rows.Close()

	out := make([]NightscopeRun, 0, 8)
	for rows.Next() {
		var (
			run       NightscopeRun
			errText   sql.NullString
			startS    string
			endS      string
			sources   string
			notifyErr sql.NullString
		)
		if err := rows.Scan(&run.ID, &run.AppID, &startS, &endS, &run.Status, &errText,
			&run.NewHits, &run.TotalHits, &sources, &notifyErr); err != nil {
			return nil, fmt.Errorf("store: scan nightscope run: %w", err)
		}
		run.Error, run.NotifyError = errText.String, notifyErr.String
		run.Sources = json.RawMessage(sources)
		if run.Started, err = time.Parse(time.RFC3339, startS); err != nil {
			return nil, fmt.Errorf("store: parse nightscope started: %w", err)
		}
		if run.Finished, err = time.Parse(time.RFC3339, endS); err != nil {
			return nil, fmt.Errorf("store: parse nightscope finished: %w", err)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// LastNightscopeRuns returns each app's most recent run, keyed by app id. The
// scheduler needs exactly this: whether an app is due, without reading every
// run of every app.
func (s *Store) LastNightscopeRuns(ctx context.Context) (map[int64]NightscopeRun, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, started, finished, status, error, new_hits, total_hits, sources, notify_error
		 FROM nightscope_runs
		 WHERE id IN (SELECT MAX(id) FROM nightscope_runs GROUP BY app_id)`)
	if err != nil {
		return nil, fmt.Errorf("store: last nightscope runs: %w", err)
	}
	defer rows.Close()

	out := make(map[int64]NightscopeRun, 8)
	for rows.Next() {
		var (
			run       NightscopeRun
			errText   sql.NullString
			startS    string
			endS      string
			sources   string
			notifyErr sql.NullString
		)
		if err := rows.Scan(&run.ID, &run.AppID, &startS, &endS, &run.Status, &errText,
			&run.NewHits, &run.TotalHits, &sources, &notifyErr); err != nil {
			return nil, fmt.Errorf("store: scan last nightscope run: %w", err)
		}
		run.Error, run.NotifyError = errText.String, notifyErr.String
		run.Sources = json.RawMessage(sources)
		if run.Started, err = time.Parse(time.RFC3339, startS); err != nil {
			return nil, fmt.Errorf("store: parse nightscope started: %w", err)
		}
		if run.Finished, err = time.Parse(time.RFC3339, endS); err != nil {
			return nil, fmt.Errorf("store: parse nightscope finished: %w", err)
		}
		out[run.AppID] = run
	}
	return out, rows.Err()
}

// LoadNightscopeSettings returns the stored configuration and whether a row
// exists. No row is the normal first-run state: the caller applies defaults.
func (s *Store) LoadNightscopeSettings(ctx context.Context) (NightscopeSettings, bool, error) {
	var (
		ns      NightscopeSettings
		webhook sql.NullString
		ignore  sql.NullString
		watch   sql.NullString
		own     sql.NullString
		sources sql.NullString
		trial   sql.NullString
		updated sql.NullString
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT webhook_url, ignore_repos, watch_repos, own_listings, sources, interval_hours, trial_started, updated
		 FROM nightscope_settings WHERE id = 1`).
		Scan(&webhook, &ignore, &watch, &own, &sources, &ns.IntervalHours, &trial, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return NightscopeSettings{}, false, nil
	}
	if err != nil {
		return NightscopeSettings{}, false, fmt.Errorf("store: load nightscope settings: %w", err)
	}
	ns.WebhookURL = webhook.String
	ns.IgnoreRepos = ignore.String
	ns.WatchRepos = watch.String
	ns.OwnListings = own.String
	ns.Sources = sources.String
	if trial.Valid && trial.String != "" {
		if ns.TrialStarted, err = time.Parse(time.RFC3339, trial.String); err != nil {
			return NightscopeSettings{}, false, fmt.Errorf("store: parse nightscope trial time: %w", err)
		}
	}
	if updated.Valid && updated.String != "" {
		if ns.Updated, err = time.Parse(time.RFC3339, updated.String); err != nil {
			return NightscopeSettings{}, false, fmt.Errorf("store: parse nightscope settings time: %w", err)
		}
	}
	return ns, true, nil
}

// SaveNightscopeSettings stores the one radar settings row, replacing it. The
// webhook URL is written as given: the caller decides whether an empty value
// means "keep" (the UI never receives it back, so it cannot echo one).
func (s *Store) SaveNightscopeSettings(ctx context.Context, ns NightscopeSettings) error {
	if ns.IntervalHours < 0 {
		return InvalidError("store: nightscope interval must not be negative")
	}
	ns.Updated = time.Now().UTC().Truncate(time.Second)
	var trial any
	if !ns.TrialStarted.IsZero() {
		trial = formatTime(ns.TrialStarted)
	}
	if _, err := s.DB.ExecContext(ctx,
		`INSERT INTO nightscope_settings
		   (id, webhook_url, ignore_repos, watch_repos, own_listings, sources, interval_hours, trial_started, updated)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET
		     webhook_url    = excluded.webhook_url,
		     ignore_repos   = excluded.ignore_repos,
		     watch_repos    = excluded.watch_repos,
		     own_listings   = excluded.own_listings,
		     sources        = excluded.sources,
		     interval_hours = excluded.interval_hours,
		     trial_started  = excluded.trial_started,
		     updated        = excluded.updated`,
		nullIfEmpty(ns.WebhookURL), nullIfEmpty(ns.IgnoreRepos), nullIfEmpty(ns.WatchRepos),
		nullIfEmpty(ns.OwnListings), nullIfEmpty(ns.Sources), ns.IntervalHours, trial,
		formatTime(ns.Updated)); err != nil {
		return fmt.Errorf("store: save nightscope settings: %w", err)
	}
	return nil
}
