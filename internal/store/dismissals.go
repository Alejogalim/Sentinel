package store

import (
	"context"
	"fmt"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// Who marked a dismissal. The store accepts only these two.
const (
	DismissedByUser  = "user"  // the Sentinel screen
	DismissedByAgent = "agent" // an MCP client, with a reason
)

// What a dismissal does to the score. Empty means DismissKindFalsePositive.
const (
	DismissKindFalsePositive = "false_positive" // not a leak: out of the score
	DismissKindStructural    = "structural"     // cannot be hidden: shown, never scored
	DismissKindAcceptedRisk  = "accepted_risk"  // a real leak, accepted until Expires
)

// Dismissal is one finding marked "Not an issue". Fingerprint is the stable
// identity every scan drops by (dragnet.Fingerprint); the rest is what the
// dismissal list shows without the report it came from. Source is DismissedByUser
// or DismissedByAgent; empty means DismissedByUser. Kind is one of the
// DismissKind constants; empty means DismissKindFalsePositive. Expires is set only
// for accepted_risk; nil means it never ends.
type Dismissal struct {
	Fingerprint string           `json:"fingerprint"`
	Kind        string           `json:"kind"`
	Category    dragnet.Category `json:"category"`
	File        string           `json:"file,omitempty"`
	URL         string           `json:"url,omitempty"`
	Line        int              `json:"line,omitempty"`
	Evidence    string           `json:"evidence"`
	Reason      string           `json:"reason,omitempty"`
	Source      string           `json:"source"`
	Created     time.Time        `json:"created"`
	Expires     *time.Time       `json:"expires,omitempty"`
}

// DismissFinding records a dismissal for one app. A fingerprint already dismissed
// for the app is updated in place (its kind, reason, expiry, source and time),
// never duplicated, so the newest dismissal says who made it. An accepted_risk
// needs an expiry; the other kinds never expire.
func (s *Store) DismissFinding(ctx context.Context, appID int64, d Dismissal) error {
	kind := d.Kind
	if kind == "" {
		kind = DismissKindFalsePositive
	}
	var expires any
	switch kind {
	case DismissKindFalsePositive, DismissKindStructural:
	case DismissKindAcceptedRisk:
		if d.Expires == nil {
			return InvalidError("store: accepted_risk needs an expiry")
		}
		expires = formatTime(d.Expires.UTC())
	default:
		return InvalidError(fmt.Sprintf("store: unknown dismissal kind %q", d.Kind))
	}
	created := d.Created
	if created.IsZero() {
		created = time.Now()
	}
	source := d.Source
	if source == "" {
		source = DismissedByUser
	}
	if source != DismissedByUser && source != DismissedByAgent {
		return fmt.Errorf("store: dismiss finding: unknown source %q", d.Source)
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO dragnet_dismissals (app_id, fingerprint, category, file, url, line, evidence, reason, source, created, kind, expires)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (app_id, fingerprint) DO UPDATE SET
			category = excluded.category, file = excluded.file, url = excluded.url, line = excluded.line,
			evidence = excluded.evidence, reason = excluded.reason, source = excluded.source, created = excluded.created,
			kind = excluded.kind, expires = excluded.expires`,
		appID, d.Fingerprint, string(d.Category), nullString(d.File), nullString(d.URL), nullInt(d.Line),
		d.Evidence, nullString(d.Reason), source, formatTime(created), kind, expires)
	if err != nil {
		return fmt.Errorf("store: dismiss finding: %w", err)
	}
	return nil
}

// RestoreDismissal removes a dismissal. It reports false when the app has none
// with that fingerprint; the finding returns on the next scan, not before.
func (s *Store) RestoreDismissal(ctx context.Context, appID int64, fingerprint string) (bool, error) {
	res, err := s.DB.ExecContext(ctx,
		`DELETE FROM dragnet_dismissals WHERE app_id = ? AND fingerprint = ?`, appID, fingerprint)
	if err != nil {
		return false, fmt.Errorf("store: restore dismissal: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: restore dismissal: %w", err)
	}
	return n > 0, nil
}

// ListDismissals returns one app's dismissals, newest first, expired ones
// included so the list can show them. The slice is empty, never nil.
func (s *Store) ListDismissals(ctx context.Context, appID int64) ([]Dismissal, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT fingerprint, kind, category, COALESCE(file, ''), COALESCE(url, ''), COALESCE(line, 0),
			evidence, COALESCE(reason, ''), source, created, expires
		 FROM dragnet_dismissals WHERE app_id = ? ORDER BY created DESC, rowid DESC`, appID)
	if err != nil {
		return nil, fmt.Errorf("store: list dismissals: %w", err)
	}
	defer rows.Close()

	out := []Dismissal{}
	for rows.Next() {
		var (
			d        Dismissal
			category string
			created  string
			expires  *string
		)
		if err := rows.Scan(&d.Fingerprint, &d.Kind, &category, &d.File, &d.URL, &d.Line, &d.Evidence, &d.Reason, &d.Source, &created, &expires); err != nil {
			return nil, fmt.Errorf("store: scan dismissal: %w", err)
		}
		d.Category = dragnet.Category(category)
		if d.Created, err = time.Parse(time.RFC3339, created); err != nil {
			return nil, fmt.Errorf("store: dismissal time: %w", err)
		}
		if expires != nil {
			t, err := time.Parse(time.RFC3339, *expires)
			if err != nil {
				return nil, fmt.Errorf("store: dismissal expiry: %w", err)
			}
			d.Expires = &t
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DismissedSet returns the live dismissals for one app, keyed by fingerprint, ready
// to hand to dragnet.ApplyDismissals. An accepted_risk past its expiry is left out:
// its finding is open again. The map is empty, never nil.
func (s *Store) DismissedSet(ctx context.Context, appID int64) (map[string]dragnet.Dismissal, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT fingerprint, kind, expires FROM dragnet_dismissals
		  WHERE app_id = ? AND (expires IS NULL OR expires > ?)`,
		appID, formatTime(time.Now().UTC()))
	if err != nil {
		return nil, fmt.Errorf("store: dismissed set: %w", err)
	}
	defer rows.Close()

	out := map[string]dragnet.Dismissal{}
	for rows.Next() {
		var (
			fp      string
			d       dragnet.Dismissal
			expires *string
		)
		if err := rows.Scan(&fp, &d.Kind, &expires); err != nil {
			return nil, fmt.Errorf("store: scan dismissed fingerprint: %w", err)
		}
		if expires != nil {
			if d.Expires, err = time.Parse(time.RFC3339, *expires); err != nil {
				return nil, fmt.Errorf("store: dismissal expiry: %w", err)
			}
		}
		out[fp] = d
	}
	return out, rows.Err()
}
