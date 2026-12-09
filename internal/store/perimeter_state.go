package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PerimeterSessionState is one live session's ladder state as the store keeps
// it: enough that a restart resumes at the level and record count it left at.
type PerimeterSessionState struct {
	Session      string
	Client       string
	IPHash       string
	UA           string
	Level        int
	Hard         bool
	Records      int
	PinUntil     time.Time
	AllowedUntil time.Time
	FirstSeen    time.Time
	LastSeen     time.Time
}

// PerimeterClientState is the grouped client row: its counters and the reasons
// it was flagged, so /clients is as honest after a restart as before it.
type PerimeterClientState struct {
	Client       string
	IPHash       string
	UA           string
	Level        int
	Hard         bool
	Records      int
	Marks        int
	Attacks      int
	Sessions     int
	Stopped      bool
	Signals      []string
	AllowedUntil time.Time
	FirstSeen    time.Time
	LastSeen     time.Time
}

// PerimeterAddressState is one keyed address's rolling-day record count and pin.
type PerimeterAddressState struct {
	IPHash       string
	Records      int
	RecordsSince time.Time
	PinUntil     time.Time
	AllowedUntil time.Time
	LastSeen     time.Time
}

// PerimeterState is everything the gateway restores on start.
type PerimeterState struct {
	Sessions  []PerimeterSessionState
	Clients   []PerimeterClientState
	Addresses []PerimeterAddressState
}

// SavePerimeterSession upserts one session's ladder state. Level, hard flag and
// record count are the newest snapshot: a reset writes zero and must stick.
func (s *Store) SavePerimeterSession(ctx context.Context, st PerimeterSessionState) error {
	if strings.TrimSpace(st.Session) == "" {
		return fmt.Errorf("store: perimeter session state needs a session id")
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO perimeter_sessions
			(session, client, ip_hash, ua, level, hard, records, pin_until, allowed_until, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(session) DO UPDATE SET
			client        = excluded.client,
			ip_hash       = COALESCE(NULLIF(excluded.ip_hash, ''), perimeter_sessions.ip_hash),
			ua            = COALESCE(NULLIF(excluded.ua, ''), perimeter_sessions.ua),
			level         = excluded.level,
			hard          = excluded.hard,
			records       = excluded.records,
			pin_until     = CASE WHEN excluded.pin_until = '' THEN perimeter_sessions.pin_until ELSE excluded.pin_until END,
			allowed_until = CASE WHEN excluded.allowed_until = '' THEN perimeter_sessions.allowed_until ELSE excluded.allowed_until END,
			first_seen    = CASE WHEN excluded.first_seen = '' THEN perimeter_sessions.first_seen ELSE MIN(perimeter_sessions.first_seen, excluded.first_seen) END,
			last_seen     = MAX(perimeter_sessions.last_seen, excluded.last_seen)`,
		st.Session, st.Client, st.IPHash, st.UA, st.Level, boolInt(st.Hard), st.Records,
		formatOptionalTime(st.PinUntil), formatOptionalTime(st.AllowedUntil),
		formatOptionalTime(st.FirstSeen), formatOptionalTime(st.LastSeen))
	if err != nil {
		return fmt.Errorf("store: save perimeter session: %w", err)
	}
	return nil
}

// SavePerimeterClient upserts one grouped client row. Sessions is monotonic (a
// restart must not lower the count the screen shows for the window), while the
// judgement fields are the newest snapshot so an allow or a forget sticks.
func (s *Store) SavePerimeterClient(ctx context.Context, st PerimeterClientState) error {
	if strings.TrimSpace(st.Client) == "" {
		return fmt.Errorf("store: perimeter client state needs a client id")
	}
	signals := ""
	if len(st.Signals) > 0 {
		b, err := json.Marshal(st.Signals)
		if err != nil {
			return fmt.Errorf("store: encode perimeter signals: %w", err)
		}
		signals = string(b)
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO perimeter_clients
			(client, ip_hash, ua, level, hard, records, marks, attacks, sessions, stopped, signals, allowed_until, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(client) DO UPDATE SET
			ip_hash       = COALESCE(NULLIF(excluded.ip_hash, ''), perimeter_clients.ip_hash),
			ua            = COALESCE(NULLIF(excluded.ua, ''), perimeter_clients.ua),
			level         = excluded.level,
			hard          = excluded.hard,
			records       = MAX(perimeter_clients.records, excluded.records),
			marks         = MAX(perimeter_clients.marks, excluded.marks),
			attacks       = MAX(perimeter_clients.attacks, excluded.attacks),
			sessions      = MAX(perimeter_clients.sessions, excluded.sessions),
			stopped       = excluded.stopped,
			signals       = excluded.signals,
			allowed_until = CASE WHEN excluded.allowed_until = '' THEN perimeter_clients.allowed_until ELSE excluded.allowed_until END,
			first_seen    = CASE WHEN excluded.first_seen = '' THEN perimeter_clients.first_seen ELSE MIN(perimeter_clients.first_seen, excluded.first_seen) END,
			last_seen     = MAX(perimeter_clients.last_seen, excluded.last_seen)`,
		st.Client, st.IPHash, st.UA, st.Level, boolInt(st.Hard), st.Records, st.Marks, st.Attacks, st.Sessions,
		boolInt(st.Stopped), signals, formatOptionalTime(st.AllowedUntil),
		formatOptionalTime(st.FirstSeen), formatOptionalTime(st.LastSeen))
	if err != nil {
		return fmt.Errorf("store: save perimeter client: %w", err)
	}
	return nil
}

// SavePerimeterAddress upserts one address's day count. The count never shrinks
// from a write: only the aging window and a forget remove it.
func (s *Store) SavePerimeterAddress(ctx context.Context, st PerimeterAddressState) error {
	if strings.TrimSpace(st.IPHash) == "" {
		return fmt.Errorf("store: perimeter address state needs an ip hash")
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO perimeter_addresses
			(ip_hash, records, records_since, pin_until, allowed_until, last_seen)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip_hash) DO UPDATE SET
			records = MAX(perimeter_addresses.records, excluded.records),
			records_since = CASE
				WHEN excluded.records > perimeter_addresses.records OR perimeter_addresses.records_since = ''
				THEN excluded.records_since
				ELSE perimeter_addresses.records_since END,
			pin_until     = CASE WHEN excluded.pin_until = '' THEN perimeter_addresses.pin_until ELSE MAX(perimeter_addresses.pin_until, excluded.pin_until) END,
			allowed_until = CASE WHEN excluded.allowed_until = '' THEN perimeter_addresses.allowed_until ELSE excluded.allowed_until END,
			last_seen     = MAX(perimeter_addresses.last_seen, excluded.last_seen)`,
		st.IPHash, st.Records, formatOptionalTime(st.RecordsSince),
		formatOptionalTime(st.PinUntil), formatOptionalTime(st.AllowedUntil),
		formatOptionalTime(st.LastSeen))
	if err != nil {
		return fmt.Errorf("store: save perimeter address: %w", err)
	}
	return nil
}

// LoadPerimeterState returns the state the gateway should restore: sessions and
// clients seen since `since`, plus any address whose count, pin or allow is
// still live.
func (s *Store) LoadPerimeterState(ctx context.Context, since time.Time) (PerimeterState, error) {
	var out PerimeterState
	cut := formatTime(since)
	now := formatTime(time.Now())

	rows, err := s.DB.QueryContext(ctx, `
		SELECT session, client, ip_hash, ua, level, hard, records, pin_until, allowed_until, first_seen, last_seen
		FROM perimeter_sessions WHERE last_seen >= ? ORDER BY last_seen DESC`, cut)
	if err != nil {
		return out, fmt.Errorf("store: load perimeter sessions: %w", err)
	}
	for rows.Next() {
		var (
			st             PerimeterSessionState
			level, records int
			hard           int
			pin, allowed   sql.NullString
			first, last    string
		)
		if err := rows.Scan(&st.Session, &st.Client, &st.IPHash, &st.UA, &level, &hard, &records, &pin, &allowed, &first, &last); err != nil {
			rows.Close()
			return out, fmt.Errorf("store: scan perimeter session: %w", err)
		}
		st.Level = level
		st.Hard = hard != 0
		st.Records = records
		st.PinUntil = parseOptionalTime(pin)
		st.AllowedUntil = parseOptionalTime(allowed)
		st.FirstSeen = parseRequiredTime(first)
		st.LastSeen = parseRequiredTime(last)
		out.Sessions = append(out.Sessions, st)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, fmt.Errorf("store: load perimeter sessions: %w", err)
	}
	rows.Close()

	rows, err = s.DB.QueryContext(ctx, `
		SELECT client, ip_hash, ua, level, hard, records, marks, attacks, sessions, stopped, signals, allowed_until, first_seen, last_seen
		FROM perimeter_clients WHERE last_seen >= ? OR allowed_until >= ? ORDER BY last_seen DESC`, cut, now)
	if err != nil {
		return out, fmt.Errorf("store: load perimeter clients: %w", err)
	}
	for rows.Next() {
		var (
			st            PerimeterClientState
			hard, stopped int
			signals       sql.NullString
			allowed       sql.NullString
			first, last   string
		)
		if err := rows.Scan(&st.Client, &st.IPHash, &st.UA, &st.Level, &hard, &st.Records,
			&st.Marks, &st.Attacks, &st.Sessions, &stopped, &signals, &allowed, &first, &last); err != nil {
			rows.Close()
			return out, fmt.Errorf("store: scan perimeter client: %w", err)
		}
		st.Hard = hard != 0
		st.Stopped = stopped != 0
		if signals.Valid && signals.String != "" {
			if err := json.Unmarshal([]byte(signals.String), &st.Signals); err != nil {
				rows.Close()
				return out, fmt.Errorf("store: decode perimeter signals: %w", err)
			}
		}
		st.AllowedUntil = parseOptionalTime(allowed)
		st.FirstSeen = parseRequiredTime(first)
		st.LastSeen = parseRequiredTime(last)
		out.Clients = append(out.Clients, st)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, fmt.Errorf("store: load perimeter clients: %w", err)
	}
	rows.Close()

	rows, err = s.DB.QueryContext(ctx, `
		SELECT ip_hash, records, records_since, pin_until, allowed_until, last_seen
		FROM perimeter_addresses WHERE last_seen >= ? OR pin_until >= ? OR allowed_until >= ?`, cut, now, now)
	if err != nil {
		return out, fmt.Errorf("store: load perimeter addresses: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			st            PerimeterAddressState
			since, pin    sql.NullString
			allowed, last sql.NullString
		)
		if err := rows.Scan(&st.IPHash, &st.Records, &since, &pin, &allowed, &last); err != nil {
			return out, fmt.Errorf("store: scan perimeter address: %w", err)
		}
		st.RecordsSince = parseOptionalTime(since)
		st.PinUntil = parseOptionalTime(pin)
		st.AllowedUntil = parseOptionalTime(allowed)
		st.LastSeen = parseOptionalTime(last)
		out.Addresses = append(out.Addresses, st)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("store: load perimeter addresses: %w", err)
	}
	return out, nil
}

// ForgetPerimeterState deletes the state rows a forget erased: the sessions,
// the client rows and the address rows named by the target. It reports how many
// rows went with it.
func (s *Store) ForgetPerimeterState(ctx context.Context, sessions, clients, ipHashes []string) (int64, error) {
	var total int64
	del := func(query string, args ...any) error {
		if len(args) == 0 {
			return nil
		}
		res, err := s.DB.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		total += n
		return nil
	}
	if err := del(`DELETE FROM perimeter_sessions WHERE session IN (`+placeholders(len(sessions))+`)`, anyStrings(sessions)...); err != nil {
		return total, fmt.Errorf("store: forget perimeter sessions: %w", err)
	}
	if err := del(`DELETE FROM perimeter_clients WHERE client IN (`+placeholders(len(clients))+`)`, anyStrings(clients)...); err != nil {
		return total, fmt.Errorf("store: forget perimeter clients: %w", err)
	}
	if err := del(`DELETE FROM perimeter_addresses WHERE ip_hash IN (`+placeholders(len(ipHashes))+`)`, anyStrings(ipHashes)...); err != nil {
		return total, fmt.Errorf("store: forget perimeter addresses: %w", err)
	}
	return total, nil
}

// ForgetAttribution clears the judgement held about the sessions a forget
// named, and about the rows that match the client's address hash and user agent.
// The rows stay: an evidence pack built earlier still names the client it named.
func (s *Store) ForgetAttribution(ctx context.Context, sessions []string, ipHash, ua string) (int64, error) {
	var total int64
	if len(sessions) > 0 {
		res, err := s.DB.ExecContext(ctx, `
			UPDATE sessions SET level = 0, risk = 0, signals = NULL, reason = '', records = 0
			WHERE id IN (`+placeholders(len(sessions))+`)`, anyStrings(sessions)...)
		if err != nil {
			return 0, fmt.Errorf("store: forget attribution sessions: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	if ipHash != "" {
		res, err := s.DB.ExecContext(ctx, `
			UPDATE sessions SET level = 0, risk = 0, signals = NULL, reason = '', records = 0
			WHERE ip_hash = ? AND (? = '' OR ua = ?)`, ipHash, ua, ua)
		if err != nil {
			return total, fmt.Errorf("store: forget attribution client: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// placeholders returns "?,?,?" for n values.
func placeholders(n int) string {
	if n <= 0 {
		return "NULL"
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// anyStrings boxes a string slice for variadic query arguments.
func anyStrings(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// parseRequiredTime reads an RFC3339 column, zero when it is empty.
func parseRequiredTime(raw string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}

// formatOptionalTime renders t as RFC3339, or "" for the zero time.
func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

// parseOptionalTime reads a nullable RFC3339 column.
func parseOptionalTime(ns sql.NullString) time.Time {
	if !ns.Valid || ns.String == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, ns.String)
	if err != nil {
		return time.Time{}
	}
	return t
}
