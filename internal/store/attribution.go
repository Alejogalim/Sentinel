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
	// IPHash is a keyed hash of IP. It outlives the raw address: the retention
	// sweep blanks IP after the configured window and leaves this in place, so a
	// returning client is still recognised without the address being kept.
	IPHash  string   `json:"ipHash,omitempty"`
	TLSFP   string   `json:"tls,omitempty"`
	Records int      `json:"records,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Signals []string `json:"signals,omitempty"`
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
		INSERT INTO sessions (id, app_id, first_seen, last_seen, requests, risk, level, ua, tls, ip, ip_hash, records, reason, signals)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			app_id    = COALESCE(excluded.app_id, sessions.app_id),
			last_seen = excluded.last_seen,
			requests  = MAX(sessions.requests, excluded.requests),
			risk      = excluded.risk,
			level     = excluded.level,
			ua        = COALESCE(excluded.ua, sessions.ua),
			tls       = COALESCE(excluded.tls, sessions.tls),
			ip        = COALESCE(excluded.ip, sessions.ip),
			ip_hash   = COALESCE(excluded.ip_hash, sessions.ip_hash),
			records   = MAX(sessions.records, excluded.records),
			reason    = COALESCE(NULLIF(excluded.reason, ''), sessions.reason),
			signals   = COALESCE(NULLIF(excluded.signals, ''), sessions.signals)`,
		a.ID, a.AppID, formatTime(a.FirstSeen), formatTime(a.LastSeen),
		a.Requests, a.Risk, a.Level, a.UA, a.TLSFP, a.IP, a.IPHash, a.Records, a.Reason, signals)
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
		SELECT id, app_id, first_seen, last_seen, requests, risk, level, ua, tls, ip, ip_hash, records, reason, signals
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
			SELECT id, app_id, first_seen, last_seen, requests, risk, level, ua, tls, ip, ip_hash, records, reason, signals
			FROM sessions ORDER BY last_seen DESC LIMIT ?`, limit)
	} else {
		rows, err = s.DB.QueryContext(ctx, `
			SELECT id, app_id, first_seen, last_seen, requests, risk, level, ua, tls, ip, ip_hash, records, reason, signals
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
func (s *Store) SaveAttributionEvent(ctx context.Context, ts time.Time, session, client, kind, path, reason string, risk float64, level int) error {
	switch kind {
	case "request", "score", "ladder", "decoy_hit", "canary_served", "tarpit", "attack",
		"stopped", "allowed", "forgotten", "upstream_down", "upstream_up":
	default:
		return fmt.Errorf("store: unknown attribution event %q", kind)
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO events (ts, session, client, kind, path, risk, level, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		formatTime(ts), session, client, kind, path, risk, level, reason)
	if err != nil {
		return fmt.Errorf("store: save attribution event: %w", err)
	}
	return nil
}

// scanAttribution reads one joined row. signals arrives as a JSON array or NULL.
func scanAttribution(rows *sql.Rows) (Attribution, error) {
	var (
		a                   Attribution
		appID               sql.NullInt64
		first, last         string
		ua, tls, ip, ipHash sql.NullString
		reason, signals     sql.NullString
	)
	if err := rows.Scan(&a.ID, &appID, &first, &last, &a.Requests, &a.Risk, &a.Level, &ua, &tls, &ip, &ipHash, &a.Records, &reason, &signals); err != nil {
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
	a.UA, a.TLSFP, a.IP, a.IPHash, a.Reason = ua.String, tls.String, ip.String, ipHash.String, reason.String
	if signals.Valid && signals.String != "" {
		if err := json.Unmarshal([]byte(signals.String), &a.Signals); err != nil {
			return Attribution{}, fmt.Errorf("store: decode attribution signals: %w", err)
		}
	}
	return a, nil
}

// RecentAttribution returns the sessions seen since the given time, newest
// first. It is what the gateway loads on boot so a returning client is met with
// the level it left at instead of a clean slate. Rows whose raw address the
// retention sweep has removed are still returned: their hash is enough to
// recognise a client, and their level is the part that matters.
func (s *Store) RecentAttribution(ctx context.Context, since time.Time, limit int) ([]Attribution, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, app_id, first_seen, last_seen, requests, risk, level, ua, tls, ip, ip_hash, records, reason, signals
		FROM sessions WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT ?`,
		formatTime(since), limit)
	if err != nil {
		return nil, fmt.Errorf("store: recent attribution: %w", err)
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
		return nil, fmt.Errorf("store: recent attribution: %w", err)
	}
	return out, nil
}

// RetentionSweep removes the raw address from every session last seen before
// cutoff, and reports how many rows it cleared. The keyed hash stays: it is what
// recognition uses from then on, and it cannot be turned back into an address.
//
// Only sessions are swept. The watermark ledger is the evidence file and is
// append-only by design; that is why Perimeter writes the hash there and never
// the address, so retention never has to rewrite a chained line.
func (s *Store) RetentionSweep(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE sessions SET ip = '' WHERE ip != '' AND last_seen < ?`,
		formatTime(cutoff))
	if err != nil {
		return 0, fmt.Errorf("store: retention sweep: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: retention sweep count: %w", err)
	}
	return n, nil
}

// SetIPHash fills in the keyed hash for a session that was stored before the
// column existed. It touches one field: the level and the evidence stay as they
// are, because this is a repair, not a new judgement.
func (s *Store) SetIPHash(ctx context.Context, id, ipHash string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(ipHash) == "" {
		return errors.New("store: set ip hash needs a session id and a hash")
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE sessions SET ip_hash = ? WHERE id = ?`, ipHash, id)
	if err != nil {
		return fmt.Errorf("store: set ip hash: %w", err)
	}
	return nil
}

// ClearAttribution un-flags every session that came from an address or from its
// keyed hash. It resets the judgement — level, risk, signals, reason — and keeps
// the row, so a pack built earlier still names the client it named. Deleting the
// row would erase evidence; clearing it says "this one was a false positive".
func (s *Store) ClearAttribution(ctx context.Context, ip, ipHash string) (int64, error) {
	ip = strings.TrimSpace(ip)
	ipHash = strings.TrimSpace(ipHash)
	if ip == "" && ipHash == "" {
		return 0, errors.New("store: clear attribution needs an ip or an ip hash")
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE sessions
		SET level = 0, risk = 0, signals = NULL, reason = '', records = 0
		WHERE (ip != '' AND ip = ?) OR (ip_hash != '' AND ip_hash = ?)`, ip, ipHash)
	if err != nil {
		return 0, fmt.Errorf("store: clear attribution: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: clear attribution count: %w", err)
	}
	return n, nil
}
