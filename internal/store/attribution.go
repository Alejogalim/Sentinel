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

// Attribution is the durable half of Perimeter: one row per client session.
// The gateway keeps the live state in memory (it has to score requests without
// a disk round trip); this is the copy that outlives a restart, a deploy, and
// the ten-minute session TTL, and it is what makes "this address received the
// marked bytes" a fact a week later.
//
// It is deliberately not the full session: risk, level and signals are kept
// because they explain why a client was flagged, but the record set and the
// rolling windows stay in the gateway, where they are only ever read live.
type Attribution struct {
	ID        string    `json:"id"`
	AppID     *int64    `json:"appId,omitempty"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Requests  int       `json:"requests"`
	Risk      float64   `json:"risk"`
	Level     int       `json:"level"`
	UA        string    `json:"ua,omitempty"`
	IP        string    `json:"ip,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Signals   []string  `json:"signals,omitempty"`
}

// SaveAttribution upserts one session. LastSeen, requests, risk and level move
// forward; FirstSeen never does, because that is the timestamp the evidence
// pack cites. An unknown session ID is an error rather than a silent no-op: a
// session that cannot be stored must not appear to have been.
func (s *Store) SaveAttribution(ctx context.Context, a Attribution) error {
	if strings.TrimSpace(a.ID) == "" {
		return errors.New("store: attribution session id required")
	}
	if strings.TrimSpace(a.IP) == "" && strings.TrimSpace(a.UA) == "" {
		return errors.New("store: attribution needs an address or a user agent")
	}
	signals := ""
	if len(a.Signals) > 0 {
		b, err := json.Marshal(a.Signals)
		if err != nil {
			return fmt.Errorf("store: encode signals: %w", err)
		}
		signals = string(b)
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO sessions (id, app_id, first_seen, last_seen, requests, risk, level, ua, ip, reason, signals)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			app_id    = COALESCE(excluded.app_id, sessions.app_id),
			last_seen = excluded.last_seen,
			requests  = MAX(sessions.requests, excluded.requests),
			risk      = excluded.risk,
			level     = excluded.level,
			ua        = COALESCE(excluded.ua, sessions.ua),
			ip        = COALESCE(excluded.ip, sessions.ip),
			reason    = COALESCE(NULLIF(excluded.reason, ''), sessions.reason),
			signals   = COALESCE(NULLIF(excluded.signals, ''), sessions.signals)`,
		a.ID, a.AppID, formatTime(a.FirstSeen), formatTime(a.LastSeen),
		a.Requests, a.Risk, a.Level, a.UA, a.IP, a.Reason, signals)
	if err != nil {
		return fmt.Errorf("store: save attribution: %w", err)
	}
	return nil
}

// AttributionByID returns the stored sessions for ids, keyed by session. An id
// that is not stored is absent from the map, never a zero row: "we have no
// record of this session" must be distinguishable from "this session had no
// address".
func (s *Store) AttributionByID(ctx context.Context, ids []string) (map[string]Attribution, error) {
	out := map[string]Attribution{}
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, app_id, first_seen, last_seen, requests, risk, level, ua, ip, reason, signals
		FROM sessions WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: attribution by id: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanAttribution(rows)
		if err != nil {
			return nil, err
		}
		out[a.ID] = a
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: attribution by id: %w", err)
	}
	return out, nil
}

// AttributionForApp returns the sessions recorded against one app, newest
// first. appID 0 means every app (a folder scan has no app until it is added).
func (s *Store) AttributionForApp(ctx context.Context, appID int64, limit int) ([]Attribution, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var (
		rows *sql.Rows
		err  error
	)
	if appID == 0 {
		rows, err = s.DB.QueryContext(ctx, `
			SELECT id, app_id, first_seen, last_seen, requests, risk, level, ua, ip, reason, signals
			FROM sessions ORDER BY last_seen DESC LIMIT ?`, limit)
	} else {
		rows, err = s.DB.QueryContext(ctx, `
			SELECT id, app_id, first_seen, last_seen, requests, risk, level, ua, ip, reason, signals
			FROM sessions WHERE app_id = ? ORDER BY last_seen DESC LIMIT ?`, appID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("store: attribution for app: %w", err)
	}
	defer rows.Close()
	out := []Attribution{}
	for rows.Next() {
		a, err := scanAttribution(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: attribution for app: %w", err)
	}
	return out, nil
}

// SaveAttributionEvent records one gateway event. It is best-effort by the
// caller's choice: an event is a hint about what happened, and losing one must
// never fail the request it describes.
func (s *Store) SaveAttributionEvent(ctx context.Context, ts time.Time, session, kind, path, reason string, risk float64, level int) error {
	switch kind {
	case "request", "score", "ladder", "decoy_hit", "canary_served", "tarpit":
	default:
		return fmt.Errorf("store: unknown attribution event %q", kind)
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO events (ts, session, kind, path, risk, level, reason) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		formatTime(ts), session, kind, path, risk, level, reason)
	if err != nil {
		return fmt.Errorf("store: save attribution event: %w", err)
	}
	return nil
}

// scanAttribution reads one joined row. signals arrives as a JSON array or NULL.
func scanAttribution(rows *sql.Rows) (Attribution, error) {
	var (
		a                 Attribution
		appID             sql.NullInt64
		first, last       string
		ua, ip, reason    sql.NullString
		signals           sql.NullString
	)
	if err := rows.Scan(&a.ID, &appID, &first, &last, &a.Requests, &a.Risk, &a.Level, &ua, &ip, &reason, &signals); err != nil {
		return Attribution{}, fmt.Errorf("store: scan attribution: %w", err)
	}
	if appID.Valid {
		id := appID.Int64
		a.AppID = &id
	}
	var err error
	if a.FirstSeen, err = time.Parse(time.RFC3339Nano, first); err != nil {
		return Attribution{}, fmt.Errorf("store: parse attribution first_seen %q: %w", first, err)
	}
	if a.LastSeen, err = time.Parse(time.RFC3339Nano, last); err != nil {
		return Attribution{}, fmt.Errorf("store: parse attribution last_seen %q: %w", last, err)
	}
	a.UA, a.IP, a.Reason = ua.String, ip.String, reason.String
	if signals.Valid && signals.String != "" {
		if err := json.Unmarshal([]byte(signals.String), &a.Signals); err != nil {
			return Attribution{}, fmt.Errorf("store: decode attribution signals: %w", err)
		}
	}
	return a, nil
}
