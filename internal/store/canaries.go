package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// CanaryStatusNew is the status of a mark no check has looked at yet. The other
// values a check writes are "in_source", "shipped", "live" and "missing"; they
// live in the tripwire package, which is what produces them.
const CanaryStatusNew = "new"

// Canary is one stored mark. It is the storage shape: the tripwire package
// converts to and from its own Canary, so the store never depends on how marks
// are generated. Retired marks are no longer in the app's active set but stay
// decodable: a copy that carries one can still be tied to this install.
type Canary struct {
	Value   string
	Kind    string
	Where   string
	Created time.Time
	Retired bool

	// Placement is the human sentence naming where the mark goes; Where stays
	// the bare file the patch edits. Origin is "ai" or "template". Status and
	// Checked come from the last Check run and are empty/new until one ran.
	Placement string
	Origin    string
	Status    string
	Checked   *time.Time

	// Body is the record a `record` mark plants, as compact JSON: the object
	// that goes into the app's own data file, with the mark's value as its id.
	// It is empty for every other kind, which is why the column defaults to ''
	// rather than NULL.
	Body string
}

// SaveCanaries replaces an app's active canary set in one transaction. The set
// it replaces is retired, not deleted, so a mark already planted in source (or
// served on a decoy row) still decodes. A set is generated and planted
// together, so a half-written one would name marks the patch never used.
func (s *Store) SaveCanaries(ctx context.Context, appID int64, cans []Canary) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: save canaries: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`UPDATE canaries SET retired = 1 WHERE app_id = ? AND retired = 0`, appID); err != nil {
		return fmt.Errorf("store: retire canaries for app %d: %w", appID, err)
	}
	for _, c := range cans {
		if err := insertCanary(ctx, tx, appID, c); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit canaries: %w", err)
	}
	return nil
}

// EnsureCanaries returns the app's active canaries, inserting a generated set
// when it holds fewer than min. Listing, retiring and inserting happen in one
// transaction, so two concurrent first runs cannot each replace the other's set.
// fresh is called only when a set is needed, inside the transaction, and is
// handed every value the table already holds: the value column is UNIQUE across
// all apps and retired rows stay, so a generated set that repeated one could not
// be inserted.
func (s *Store) EnsureCanaries(ctx context.Context, appID int64, min int, fresh func(existing []string) []Canary) ([]Canary, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: ensure canaries: %w", err)
	}
	defer tx.Rollback()

	have, err := listCanaries(ctx, tx, appID, true)
	if err != nil {
		return nil, err
	}
	if len(have) >= min {
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("store: commit canaries: %w", err)
		}
		return have, nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE canaries SET retired = 1 WHERE app_id = ? AND retired = 0`, appID); err != nil {
		return nil, fmt.Errorf("store: retire canaries for app %d: %w", appID, err)
	}
	existing, err := allCanaryValues(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := fresh(existing)
	for _, c := range out {
		if err := insertCanary(ctx, tx, appID, c); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit canaries: %w", err)
	}
	return out, nil
}

// ListCanaries returns an app's active canaries oldest first. An app with none
// is not an error: it has simply not generated any yet.
func (s *Store) ListCanaries(ctx context.Context, appID int64) ([]Canary, error) {
	return listCanaries(ctx, s.DB, appID, true)
}

// ListCanariesForDecode returns every canary the app ever held, retired ones
// included: a decoder has to recognise a mark planted before Regenerate.
func (s *Store) ListCanariesForDecode(ctx context.Context, appID int64) ([]Canary, error) {
	return listCanaries(ctx, s.DB, appID, false)
}

// listCanaries reads an app's rows, oldest first, with retired rows skipped when
// activeOnly is set. It takes a *sql.Tx or *sql.DB: both are queryers, and a
// tiny interface here would only obscure that.
func listCanaries(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, appID int64, activeOnly bool) ([]Canary, error) {
	query := `SELECT value, kind, location, created, retired, placement, origin, status, checked, body FROM canaries WHERE app_id = ?`
	if activeOnly {
		query += ` AND retired = 0`
	}
	query += ` ORDER BY id`
	rows, err := q.QueryContext(ctx, query, appID)
	if err != nil {
		return nil, fmt.Errorf("store: list canaries: %w", err)
	}
	defer rows.Close()

	out := []Canary{}
	for rows.Next() {
		var (
			c        Canary
			location *string
			created  string
			retired  int
			checked  *string
		)
		if err := rows.Scan(&c.Value, &c.Kind, &location, &created, &retired,
			&c.Placement, &c.Origin, &c.Status, &checked, &c.Body); err != nil {
			return nil, fmt.Errorf("store: scan canary: %w", err)
		}
		c.Where = deref(location)
		c.Retired = retired != 0
		if t, err := time.Parse(time.RFC3339, created); err == nil {
			c.Created = t
		}
		if s := deref(checked); s != "" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				c.Checked = &t
			}
		}
		if c.Origin == "" {
			c.Origin = "template"
		}
		if c.Status == "" {
			c.Status = CanaryStatusNew
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AllCanaryValues returns every stored canary across apps, retired included, so
// a decode with no app named still looks for every mark this install planted.
func (s *Store) AllCanaryValues(ctx context.Context) ([]string, error) {
	return allCanaryValues(ctx, s.DB)
}

// allCanaryValues is AllCanaryValues over a *sql.DB or a *sql.Tx: EnsureCanaries
// needs it inside its own transaction, where the store's handle would deadlock.
func allCanaryValues(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT value FROM canaries ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: all canary values: %w", err)
	}
	defer rows.Close()

	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("store: scan canary value: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// insertCanary writes one row. It takes the *sql.Tx or *sql.DB directly because
// both are queryers, and a tiny interface here would only obscure that.
func insertCanary(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, appID int64, c Canary) error {
	created := c.Created
	if created.IsZero() {
		created = time.Now().UTC()
	}
	retired := 0
	if c.Retired {
		retired = 1
	}
	origin := c.Origin
	if origin == "" {
		origin = "template"
	}
	status := c.Status
	if status == "" {
		status = CanaryStatusNew
	}
	var checked any
	if c.Checked != nil && !c.Checked.IsZero() {
		checked = formatTime(*c.Checked)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO canaries (app_id, value, kind, location, created, retired, placement, origin, status, checked, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		appID, c.Value, c.Kind, nullIfEmpty(c.Where), formatTime(created), retired,
		c.Placement, origin, status, checked, c.Body); err != nil {
		return fmt.Errorf("store: insert canary %s: %w", c.Value, err)
	}
	return nil
}

// UpdateCanaryStatus records what one check found for one mark: its status and
// when that status was established. It reports whether the value is one of the
// app's active canaries, so a caller cannot claim a result for a mark that is
// not there (a retired one, or another app's).
func (s *Store) UpdateCanaryStatus(ctx context.Context, appID int64, value, status string, checked time.Time) (bool, error) {
	if strings.TrimSpace(value) == "" {
		return false, nil
	}
	when := checked
	if when.IsZero() {
		when = time.Now()
	}
	// retired = 0: a check must never write a status onto a mark a regenerate
	// replaced, or the screen would show a retired value as current.
	res, err := s.DB.ExecContext(ctx,
		`UPDATE canaries SET status = ?, checked = ? WHERE app_id = ? AND value = ? AND retired = 0`,
		status, formatTime(when), appID, value)
	if err != nil {
		return false, fmt.Errorf("store: update canary %s status: %w", value, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: update canary %s status: %w", value, err)
	}
	return n > 0, nil
}
