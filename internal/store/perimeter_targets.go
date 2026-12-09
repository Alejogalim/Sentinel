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

// PerimeterTarget is one gateway the core talks to over its admin API.
//
// Kind is "local" (the implicit gateway on $SENTINEL_PERIMETER_ADMIN or
// 127.0.0.1:7701, never stored) or "remote" (a gateway packaged for a server,
// reached over pinned TLS with Token). Token is a credential: it has no JSON tag
// on purpose, and the routes build their own view without it.
type PerimeterTarget struct {
	ID         int64
	AppID      int64
	Kind       string
	AdminURL   string
	PublicURL  string
	Token      string
	CertSHA256 string
	CreatedAt  time.Time
	LastOKAt   time.Time
	LastError  string
	// LedgerOffset is how many lines of the gateway's watermark ledger have been
	// appended to the desktop's copy.
	LedgerOffset int64
}

// PerimeterAlertSettings is one row: whether desktop alerts are on, which outcome
// types may notify, and the quiet hours (” = none).
type PerimeterAlertSettings struct {
	Desktop bool `json:"desktop"`
	// Types maps an outcome type (stopped, mark, attack, gateway_down) to on/off.
	// A missing key means off, so a type is only sent when it was chosen.
	Types      map[string]bool `json:"types"`
	QuietStart string          `json:"quietStart"`
	QuietEnd   string          `json:"quietEnd"`
}

// DefaultPerimeterAlertTypes are the outcome types a fresh install notifies on.
func DefaultPerimeterAlertTypes() map[string]bool {
	return map[string]bool{"stopped": true, "mark": true, "attack": true, "gateway_down": true}
}

// CreatePerimeterTarget inserts a remote target and returns it with ID and
// CreatedAt filled in. The local gateway is implicit and never stored.
func (s *Store) CreatePerimeterTarget(ctx context.Context, t PerimeterTarget) (PerimeterTarget, error) {
	if t.AppID <= 0 {
		return PerimeterTarget{}, InvalidError("store: perimeter target needs an app")
	}
	if t.Kind != "remote" {
		return PerimeterTarget{}, InvalidError("store: only a remote perimeter target is stored")
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO perimeter_targets
		 (app_id, kind, admin_url, public_url, token, cert_sha256, created_at, ledger_offset)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.AppID, t.Kind, strings.TrimSpace(t.AdminURL), strings.TrimSpace(t.PublicURL),
		t.Token, strings.ToLower(strings.TrimSpace(t.CertSHA256)), formatTime(t.CreatedAt), t.LedgerOffset)
	if err != nil {
		return PerimeterTarget{}, fmt.Errorf("store: create perimeter target: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return PerimeterTarget{}, fmt.Errorf("store: perimeter target id: %w", err)
	}
	t.ID = id
	t.CreatedAt = t.CreatedAt.UTC()
	return t, nil
}

// perimeterTargetColumns is every column the model reads, in scan order.
const perimeterTargetColumns = `id, app_id, kind, admin_url, public_url, token, cert_sha256,
	created_at, last_ok_at, last_error, ledger_offset`

// scanPerimeterTarget reads one target row. The timestamp columns are stored as
// RFC3339 text; an empty one is the zero time.
func scanPerimeterTarget(sc interface{ Scan(...any) error }) (PerimeterTarget, error) {
	var (
		t               PerimeterTarget
		created, lastOK string
	)
	if err := sc.Scan(&t.ID, &t.AppID, &t.Kind, &t.AdminURL, &t.PublicURL, &t.Token,
		&t.CertSHA256, &created, &lastOK, &t.LastError, &t.LedgerOffset); err != nil {
		return PerimeterTarget{}, err
	}
	if v, err := time.Parse(time.RFC3339, created); err == nil {
		t.CreatedAt = v.UTC()
	}
	if v, err := time.Parse(time.RFC3339, lastOK); err == nil {
		t.LastOKAt = v.UTC()
	}
	return t, nil
}

// PerimeterTargets returns every remote target, oldest first.
func (s *Store) PerimeterTargets(ctx context.Context) ([]PerimeterTarget, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+perimeterTargetColumns+` FROM perimeter_targets ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: list perimeter targets: %w", err)
	}
	defer rows.Close()
	out := []PerimeterTarget{}
	for rows.Next() {
		t, err := scanPerimeterTarget(rows)
		if err != nil {
			return nil, fmt.Errorf("store: read perimeter target: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list perimeter targets: %w", err)
	}
	return out, nil
}

// PerimeterTargetForApp returns the app's newest remote target, or ok=false when
// it has none.
func (s *Store) PerimeterTargetForApp(ctx context.Context, appID int64) (PerimeterTarget, bool, error) {
	row := s.DB.QueryRowContext(ctx,
		`SELECT `+perimeterTargetColumns+` FROM perimeter_targets
		 WHERE app_id = ? ORDER BY id DESC LIMIT 1`, appID)
	t, err := scanPerimeterTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PerimeterTarget{}, false, nil
	}
	if err != nil {
		return PerimeterTarget{}, false, fmt.Errorf("store: perimeter target for app %d: %w", appID, err)
	}
	return t, true, nil
}

// PerimeterTargetByID returns one target, or ok=false when the id names none.
func (s *Store) PerimeterTargetByID(ctx context.Context, id int64) (PerimeterTarget, bool, error) {
	row := s.DB.QueryRowContext(ctx,
		`SELECT `+perimeterTargetColumns+` FROM perimeter_targets WHERE id = ?`, id)
	t, err := scanPerimeterTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PerimeterTarget{}, false, nil
	}
	if err != nil {
		return PerimeterTarget{}, false, fmt.Errorf("store: perimeter target %d: %w", id, err)
	}
	return t, true, nil
}

// UpdatePerimeterTargetEndpoints saves where a target can be reached. Addresses
// are the only fields the setup card changes; the token and pin stay as packaged.
func (s *Store) UpdatePerimeterTargetEndpoints(ctx context.Context, id int64, adminURL, publicURL string) error {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE perimeter_targets SET admin_url = ?, public_url = ? WHERE id = ?`,
		strings.TrimSpace(adminURL), strings.TrimSpace(publicURL), id)
	if err != nil {
		return fmt.Errorf("store: update perimeter target %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update perimeter target %d: %w", id, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeletePerimeterTarget removes one remote target.
func (s *Store) DeletePerimeterTarget(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM perimeter_targets WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete perimeter target %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete perimeter target %d: %w", id, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkPerimeterTarget records the last background answer: okAt is the time of a
// successful probe (zero to leave it), lastError the reason the last one failed
// (” clears it). Both are written in one statement so the pair cannot disagree.
func (s *Store) MarkPerimeterTarget(ctx context.Context, id int64, okAt time.Time, lastError string) error {
	lastError = strings.TrimSpace(lastError)
	var okValue any
	if !okAt.IsZero() {
		okValue = formatTime(okAt)
	}
	_, err := s.DB.ExecContext(ctx,
		`UPDATE perimeter_targets
		 SET last_ok_at = COALESCE(?, last_ok_at), last_error = ?
		 WHERE id = ?`, okValue, lastError, id)
	if err != nil {
		return fmt.Errorf("store: mark perimeter target %d: %w", id, err)
	}
	return nil
}

// SetPerimeterTargetLedgerOffset saves how far the remote ledger has been synced.
func (s *Store) SetPerimeterTargetLedgerOffset(ctx context.Context, id, offset int64) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE perimeter_targets SET ledger_offset = ? WHERE id = ?`, offset, id)
	if err != nil {
		return fmt.Errorf("store: perimeter ledger offset %d: %w", id, err)
	}
	return nil
}

// PerimeterAlertSettings returns the one settings row, or the defaults when it is
// missing (an install upgraded from before alerts existed).
func (s *Store) PerimeterAlertSettings(ctx context.Context) (PerimeterAlertSettings, error) {
	set := PerimeterAlertSettings{Desktop: true, Types: DefaultPerimeterAlertTypes()}
	var (
		desktop    int
		types      string
		quietStart string
		quietEnd   string
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT desktop, types, quiet_start, quiet_end FROM perimeter_alert_settings WHERE id = 1`).
		Scan(&desktop, &types, &quietStart, &quietEnd)
	if errors.Is(err, sql.ErrNoRows) {
		return set, nil
	}
	if err != nil {
		return PerimeterAlertSettings{}, fmt.Errorf("store: perimeter alert settings: %w", err)
	}
	set.Desktop = desktop != 0
	set.QuietStart = quietStart
	set.QuietEnd = quietEnd
	parsed := map[string]bool{}
	if err := json.Unmarshal([]byte(types), &parsed); err == nil && parsed != nil {
		set.Types = parsed
	}
	return set, nil
}

// SavePerimeterAlertSettings replaces the one settings row.
func (s *Store) SavePerimeterAlertSettings(ctx context.Context, set PerimeterAlertSettings) error {
	if set.Types == nil {
		set.Types = map[string]bool{}
	}
	body, err := json.Marshal(set.Types)
	if err != nil {
		return fmt.Errorf("store: encode perimeter alert types: %w", err)
	}
	desktop := 0
	if set.Desktop {
		desktop = 1
	}
	_, err = s.DB.ExecContext(ctx,
		`INSERT INTO perimeter_alert_settings (id, desktop, types, quiet_start, quiet_end)
		 VALUES (1, ?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET
		     desktop     = excluded.desktop,
		     types       = excluded.types,
		     quiet_start = excluded.quiet_start,
		     quiet_end   = excluded.quiet_end`,
		desktop, string(body), strings.TrimSpace(set.QuietStart), strings.TrimSpace(set.QuietEnd))
	if err != nil {
		return fmt.Errorf("store: save perimeter alert settings: %w", err)
	}
	return nil
}

// SavePerimeterSelftest stores an app's last self-test answer verbatim.
func (s *Store) SavePerimeterSelftest(ctx context.Context, appID int64, result []byte, at time.Time) error {
	if appID <= 0 {
		return InvalidError("store: a perimeter self-test needs an app")
	}
	if len(result) == 0 {
		return InvalidError("store: the perimeter self-test result is empty")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO perimeter_selftests (app_id, result, at) VALUES (?, ?, ?)
		 ON CONFLICT (app_id) DO UPDATE SET result = excluded.result, at = excluded.at`,
		appID, string(result), formatTime(at))
	if err != nil {
		return fmt.Errorf("store: save perimeter self-test for app %d: %w", appID, err)
	}
	return nil
}

// PerimeterSelftest returns an app's last self-test answer and when it ran.
func (s *Store) PerimeterSelftest(ctx context.Context, appID int64) (result []byte, at time.Time, found bool, err error) {
	var (
		body string
		when string
	)
	err = s.DB.QueryRowContext(ctx,
		`SELECT result, at FROM perimeter_selftests WHERE app_id = ?`, appID).Scan(&body, &when)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("store: perimeter self-test for app %d: %w", appID, err)
	}
	if v, perr := time.Parse(time.RFC3339, when); perr == nil {
		at = v.UTC()
	}
	return []byte(body), at, true, nil
}
