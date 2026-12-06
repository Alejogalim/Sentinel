package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
)

// Finding statuses, as the operator and the scan write them.
const (
	StatusOpen          = "open"
	StatusAcknowledged  = "acknowledged"
	StatusFixed         = "fixed"
	StatusFalsePositive = "false_positive"
)

// Statuses the operator may set. The scan never sets these; it only observes.
var operatorStatuses = map[string]bool{
	StatusAcknowledged:  true,
	StatusFixed:         true,
	StatusFalsePositive: true,
	StatusOpen:          true,
}

// VantageFinding is one weakness as the screen lists it: the stored row plus
// the facts of the latest run that saw it.
type VantageFinding struct {
	ID          int64  `json:"id"`
	AppID       int64  `json:"appId"`
	Fingerprint string `json:"fingerprint"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence"`
	Location    string `json:"location"`
	Surface     string `json:"surface,omitempty"`
	// Depth is the shallowest run mode that can observe the row: 0 standard,
	// 1 deep, 2 intrusive.
	Depth      int        `json:"depth"`
	Confidence string     `json:"confidence,omitempty"`
	Autofix    bool       `json:"autofix"`
	Status     string     `json:"status"`
	FirstSeen  time.Time  `json:"firstSeen"`
	LastSeen   time.Time  `json:"lastSeen"`
	FirstRun   int64      `json:"firstRun,omitempty"`
	LastRun    int64      `json:"lastRun,omitempty"`
	Resolved   *time.Time `json:"resolved,omitempty"`
	// Reopened is true when the row is open again after a fix: the scan cannot
	// see the fix, so the row proves the weakness is back.
	Reopened bool `json:"reopened,omitempty"`
	// Verdict is the last verification's answer for this row: "closed",
	// "still_open" or "error", with when it was recorded. It is separate from
	// status because a person can mark a fix by hand and a check can prove it,
	// and the two disagreeing is information.
	Verdict    string     `json:"verdict,omitempty"`
	VerifiedAt *time.Time `json:"verifiedAt,omitempty"`
}

// surfaceOf says which side of an app a finding was seen on. A run that only
// probed the live server must not close a finding that came from the source,
// so the reconciliation compares this before retiring anything.
func surfaceOf(l adversary.Location) string {
	switch {
	case strings.TrimSpace(l.URL) != "":
		return "url"
	case strings.TrimSpace(l.File) != "":
		return "file"
	}
	return ""
}

// locationText is the location as one readable line, the same shape Dragnet
// uses, so a row reads the same in both screens.
func locationText(l adversary.Location) string {
	switch {
	case strings.TrimSpace(l.URL) != "" && l.Param != "":
		return l.URL + " [" + l.Param + "]"
	case strings.TrimSpace(l.URL) != "":
		return l.URL
	case strings.TrimSpace(l.File) != "" && l.Line > 0:
		return fmt.Sprintf("%s:%d", l.File, l.Line)
	default:
		return l.File
	}
}

// FindingDiff is what one run changed in the app's finding set. The counts are
// over the stored rows, so "new" is "a row we did not have", not "a row this
// report happens to contain".
type FindingDiff struct {
	New        []VantageFinding `json:"new"`
	Open       []VantageFinding `json:"open"`
	Fixed      []VantageFinding `json:"fixed"`
	Reopened   []VantageFinding `json:"reopened"`
	Suppressed []VantageFinding `json:"suppressed"`
	// Unobserved are rows this run could not have seen because it did not look
	// at that side of the app. They keep their status and are never counted as
	// fixed.
	Unobserved []VantageFinding `json:"unobserved,omitempty"`
}

// DiffCount is the summary the screen's header shows.
type DiffCount struct {
	New      int `json:"new"`
	Open     int `json:"open"`
	Fixed    int `json:"fixed"`
	Reopened int `json:"reopened"`
}

// Count reduces the diff to its four headline numbers.
func (d FindingDiff) Count() DiffCount {
	return DiffCount{New: len(d.New), Open: len(d.Open), Fixed: len(d.Fixed), Reopened: len(d.Reopened)}
}

// ReconcileFindings records what one run saw and answers what changed.
//
// The rules, in order:
//   - A finding the run saw that has no row: insert it as open, new.
//   - A finding the run saw that has a row: refresh severity, evidence and
//     last_seen. A row marked fixed or false_positive that the run sees again is
//     open again and reported as reopened; an acknowledged row stays
//     acknowledged.
//   - A row the run did not see, on a surface the run did look at and at a
//     depth that could produce it: fixed. This is a proof of absence, so it
//     only applies to what the run actually tested.
//   - A row the run could not have seen - the other surface, or a class only a
//     deeper mode proves - is unobserved, and its status is untouched.
//
// An empty fingerprint on a finding is a bug in the engine, not an untracked
// row; it is skipped, because a row that cannot be identified would collide.
func (s *Store) ReconcileFindings(ctx context.Context, appID, runID int64, findings []adversary.Finding, sawURL, sawFile bool, runDepth int) (FindingDiff, error) {
	if appID == 0 {
		return FindingDiff{}, InvalidError("store: reconcile needs an app")
	}
	now := time.Now().UTC()
	diff := FindingDiff{}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return FindingDiff{}, fmt.Errorf("store: reconcile begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	seen := make(map[string]adversary.Finding, len(findings))
	for _, f := range findings {
		fp := strings.TrimSpace(f.Fingerprint)
		if fp == "" {
			continue
		}
		seen[fp] = f
	}

	for fp, f := range seen {
		row, err := scanVantageFinding(tx.QueryRowContext(ctx,
			`SELECT id, app_id, fingerprint, severity, category, title, evidence, location, surface,
			        depth, confidence, autofix, status, first_seen, last_seen, first_run, last_run, resolved,
		        verdict, verified_at
			 FROM vantage_findings WHERE app_id = ? AND fingerprint = ?`, appID, fp))
		switch {
		case errors.Is(err, ErrNotFound):
			row, err := s.insertFinding(ctx, tx, appID, runID, fp, f, now)
			if err != nil {
				return FindingDiff{}, err
			}
			diff.New = append(diff.New, row)
			continue
		case err != nil:
			return FindingDiff{}, err
		}

		// The row exists: it is either still open, or it is back. A reopened row
		// keeps its resolved time on purpose - that is what makes it readable as
		// "fixed on Tuesday, back on Thursday" instead of a row with no history.
		reopened := row.Status == StatusFixed || row.Status == StatusFalsePositive
		status := row.Status
		var resolved any
		if row.Resolved != nil {
			resolved = row.Resolved.Format(time.RFC3339)
		}
		if reopened {
			status = StatusOpen
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE vantage_findings
			 SET severity = ?, category = ?, title = ?, evidence = ?, location = ?, surface = ?,
			     depth = ?, confidence = ?, autofix = ?, status = ?, last_seen = ?, last_run = ?, resolved = ?
			 WHERE id = ?`,
			string(f.Severity), string(f.Category), f.Title, f.Evidence, locationText(f.Location),
			surfaceOf(f.Location), findingDepth(f), f.Confidence, boolInt(f.Autofix),
			status, formatTime(now), runID, resolved, row.ID); err != nil {
			return FindingDiff{}, fmt.Errorf("store: refresh finding %d: %w", row.ID, err)
		}
		row.Status = status
		row.Depth = findingDepth(f)
		row.Severity = string(f.Severity)
		row.Evidence = f.Evidence
		row.Location = locationText(f.Location)
		row.LastSeen = now
		row.LastRun = runID
		if reopened {
			row.Reopened = true
			diff.Reopened = append(diff.Reopened, row)
			continue
		}
		if row.Status == StatusAcknowledged {
			continue
		}
		diff.Open = append(diff.Open, row)
	}

	// Retire what this run could have seen and did not. Only rows the scanner
	// owns are candidates: an open row, or an acknowledged one whose weakness is
	// now provably gone. A false positive is the operator's verdict, so a run
	// that stops seeing it changes nothing.
	rows, err := tx.QueryContext(ctx,
		`SELECT id, app_id, fingerprint, severity, category, title, evidence, location, surface,
		        depth, confidence, autofix, status, first_seen, last_seen, first_run, last_run, resolved,
		        verdict, verified_at
		 FROM vantage_findings WHERE app_id = ? AND status IN (?, ?)`,
		appID, StatusOpen, StatusAcknowledged)
	if err != nil {
		return FindingDiff{}, fmt.Errorf("store: reconcile sweep: %w", err)
	}
	var candidates []VantageFinding
	for rows.Next() {
		row, err := scanVantageFinding(rows)
		if err != nil {
			rows.Close()
			return FindingDiff{}, err
		}
		candidates = append(candidates, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return FindingDiff{}, fmt.Errorf("store: reconcile sweep: %w", err)
	}

	for _, row := range candidates {
		if _, ok := seen[row.Fingerprint]; ok {
			continue
		}
		if !surfaceProbed(row.Surface, sawURL, sawFile) || row.Depth > runDepth {
			diff.Unobserved = append(diff.Unobserved, row)
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE vantage_findings SET status = ?, resolved = ?, last_seen = ?, last_run = ? WHERE id = ?`,
			StatusFixed, formatTime(now), formatTime(now), runID, row.ID); err != nil {
			return FindingDiff{}, fmt.Errorf("store: retire finding %d: %w", row.ID, err)
		}
		row.Status = StatusFixed
		row.Resolved = &now
		row.LastRun = runID
		diff.Fixed = append(diff.Fixed, row)
	}

	// Suppressed rows are neither open nor new: they are the operator's answer,
	// listed so the screen can show what it is not counting.
	if err := tx.Commit(); err != nil {
		return FindingDiff{}, fmt.Errorf("store: reconcile commit: %w", err)
	}
	diff.Suppressed, err = s.suppressedFindings(ctx, appID)
	if err != nil {
		return FindingDiff{}, err
	}
	return diff, nil
}

// surfaceProbed says whether a run that looked at (sawURL, sawFile) could have
// observed a finding on this surface. A finding with no surface is treated as
// observable by anything, because there is nothing to be wrong about.
func surfaceProbed(surface string, sawURL, sawFile bool) bool {
	switch surface {
	case "url":
		return sawURL
	case "file":
		return sawFile
	default:
		return sawURL || sawFile
	}
}

// insertFinding adds a row for a weakness the app has never shown before.
func (s *Store) insertFinding(ctx context.Context, tx *sql.Tx, appID, runID int64, fp string, f adversary.Finding, now time.Time) (VantageFinding, error) {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO vantage_findings
		   (app_id, fingerprint, severity, category, title, evidence, location, surface, depth,
		    confidence, autofix, status, first_seen, last_seen, first_run, last_run)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		appID, fp, string(f.Severity), string(f.Category), f.Title, f.Evidence,
		locationText(f.Location), surfaceOf(f.Location), findingDepth(f),
		f.Confidence, boolInt(f.Autofix), StatusOpen, formatTime(now), formatTime(now), runID, runID)
	if err != nil {
		return VantageFinding{}, fmt.Errorf("store: insert finding: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return VantageFinding{}, fmt.Errorf("store: finding id: %w", err)
	}
	return VantageFinding{
		ID: id, AppID: appID, Fingerprint: fp, Severity: string(f.Severity),
		Category: string(f.Category), Title: f.Title, Evidence: f.Evidence,
		Location: locationText(f.Location), Surface: surfaceOf(f.Location),
		Depth:      findingDepth(f),
		Confidence: f.Confidence, Autofix: f.Autofix, Status: StatusOpen,
		FirstSeen: now, LastSeen: now, FirstRun: runID, LastRun: runID,
	}, nil
}

// suppressedFindings lists the rows the operator set aside.
func (s *Store) suppressedFindings(ctx context.Context, appID int64) ([]VantageFinding, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, fingerprint, severity, category, title, evidence, location, surface,
		        depth, confidence, autofix, status, first_seen, last_seen, first_run, last_run, resolved,
		        verdict, verified_at
		 FROM vantage_findings WHERE app_id = ? AND status IN (?, ?) ORDER BY last_seen DESC`,
		appID, StatusAcknowledged, StatusFalsePositive)
	if err != nil {
		return nil, fmt.Errorf("store: suppressed findings: %w", err)
	}
	defer rows.Close()
	out := []VantageFinding{}
	for rows.Next() {
		row, err := scanVantageFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: suppressed findings: %w", err)
	}
	return out, nil
}

// ListVantageFindings returns an app's findings, worst first, then most
// recently seen. status filters when non-empty ("open", "fixed", ...); a status
// of "reopened" is not a stored value, so it lists open rows that were resolved
// before.
func (s *Store) ListVantageFindings(ctx context.Context, appID int64, status string) ([]VantageFinding, error) {
	q := `SELECT id, app_id, fingerprint, severity, category, title, evidence, location, surface,
	             depth, confidence, autofix, status, first_seen, last_seen, first_run, last_run, resolved,
	             verdict, verified_at
	      FROM vantage_findings WHERE app_id = ?`
	args := []any{appID}
	switch strings.TrimSpace(status) {
	case "":
	case StatusOpen:
		q += ` AND status IN (?, ?)`
		args = append(args, StatusOpen, StatusAcknowledged)
	default:
		if !operatorStatuses[status] {
			return nil, InvalidError("store: unknown finding status " + status)
		}
		q += ` AND status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
	                last_seen DESC, id DESC`

	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list findings: %w", err)
	}
	defer rows.Close()
	out := []VantageFinding{}
	for rows.Next() {
		row, err := scanVantageFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list findings: %w", err)
	}
	return out, nil
}

// SetFindingStatus records the operator's decision about one row. A status
// outside the four the operator may set is rejected: "new" and "reopened" are
// observations, not decisions.
func (s *Store) SetFindingStatus(ctx context.Context, appID, findingID int64, status string) (VantageFinding, error) {
	if !operatorStatuses[status] {
		return VantageFinding{}, InvalidError("store: status must be open, acknowledged, fixed or false_positive")
	}
	now := time.Now().UTC()
	var resolved any
	if status == StatusFixed || status == StatusFalsePositive {
		resolved = formatTime(now)
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE vantage_findings SET status = ?, resolved = ? WHERE id = ? AND app_id = ?`,
		status, resolved, findingID, appID)
	if err != nil {
		return VantageFinding{}, fmt.Errorf("store: set finding status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return VantageFinding{}, fmt.Errorf("store: set finding status: %w", err)
	}
	if n == 0 {
		return VantageFinding{}, ErrNotFound
	}
	row, err := scanVantageFinding(s.DB.QueryRowContext(ctx,
		`SELECT id, app_id, fingerprint, severity, category, title, evidence, location, surface,
		        depth, confidence, autofix, status, first_seen, last_seen, first_run, last_run, resolved,
		        verdict, verified_at
		 FROM vantage_findings WHERE id = ?`, findingID))
	if err != nil {
		return VantageFinding{}, err
	}
	return row, nil
}

// LoadFinding returns one row by id, scoped to its app.
func (s *Store) LoadFinding(ctx context.Context, appID, findingID int64) (VantageFinding, error) {
	return scanVantageFinding(s.DB.QueryRowContext(ctx,
		`SELECT id, app_id, fingerprint, severity, category, title, evidence, location, surface,
		        depth, confidence, autofix, status, first_seen, last_seen, first_run, last_run, resolved,
		        verdict, verified_at
		 FROM vantage_findings WHERE id = ? AND app_id = ?`, findingID, appID))
}

// scanVantageFinding reads one row from any scanner, including a *sql.Row.
func scanVantageFinding(sc interface{ Scan(...any) error }) (VantageFinding, error) {
	var (
		f                   VantageFinding
		autofix             int
		firstSeen, lastSeen string
		resolved            sql.NullString
		firstRun, lastRun   sql.NullInt64
	)
	var verifiedAt sql.NullString
	err := sc.Scan(&f.ID, &f.AppID, &f.Fingerprint, &f.Severity, &f.Category, &f.Title,
		&f.Evidence, &f.Location, &f.Surface, &f.Depth, &f.Confidence, &autofix, &f.Status,
		&firstSeen, &lastSeen, &firstRun, &lastRun, &resolved, &f.Verdict, &verifiedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return VantageFinding{}, ErrNotFound
	}
	if err != nil {
		return VantageFinding{}, fmt.Errorf("store: scan finding: %w", err)
	}
	f.Autofix = autofix != 0
	if f.FirstSeen, err = time.Parse(time.RFC3339, firstSeen); err != nil {
		return VantageFinding{}, fmt.Errorf("store: parse finding %d first_seen: %w", f.ID, err)
	}
	if f.LastSeen, err = time.Parse(time.RFC3339, lastSeen); err != nil {
		return VantageFinding{}, fmt.Errorf("store: parse finding %d last_seen: %w", f.ID, err)
	}
	f.FirstRun, f.LastRun = firstRun.Int64, lastRun.Int64
	if resolved.Valid && resolved.String != "" {
		at, err := time.Parse(time.RFC3339, resolved.String)
		if err != nil {
			return VantageFinding{}, fmt.Errorf("store: parse finding %d resolved: %w", f.ID, err)
		}
		f.Resolved = &at
	}
	if verifiedAt.Valid && verifiedAt.String != "" {
		at, err := time.Parse(time.RFC3339, verifiedAt.String)
		if err != nil {
			return VantageFinding{}, fmt.Errorf("store: parse finding %d verified_at: %w", f.ID, err)
		}
		f.VerifiedAt = &at
	}
	// An open row that was resolved before is one the scan saw come back. The
	// resolved time stays: it is the record of when it was fixed.
	if f.Status == StatusOpen && f.Resolved != nil {
		f.Reopened = true
	}
	return f, nil
}

// findingDepth is the mode a finding needs: what the stage that produced it
// recorded, or the category's floor when it was built outside a stage (a static
// finding bridged from Dragnet, for instance).
func findingDepth(f adversary.Finding) int {
	if f.Depth > 0 {
		return f.Depth
	}
	return adversary.CategoryDepth(f.Category)
}

// SetFindingVerdict records the answer of a verification. The verdict is not the
// status: a person may mark a fix by hand and a check may then prove it, and
// "marked fixed, still provable" is a real state worth keeping.
func (s *Store) SetFindingVerdict(ctx context.Context, appID int64, fingerprint, verdict string, at time.Time) (VantageFinding, error) {
	switch verdict {
	case "closed", "still_open", "error":
	default:
		return VantageFinding{}, InvalidError("store: verdict must be closed, still_open or error")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return VantageFinding{}, InvalidError("store: a verdict needs a fingerprint")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE vantage_findings SET verdict = ?, verified_at = ? WHERE app_id = ? AND fingerprint = ?`,
		verdict, formatTime(at.UTC()), appID, fingerprint)
	if err != nil {
		return VantageFinding{}, fmt.Errorf("store: set finding verdict: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return VantageFinding{}, fmt.Errorf("store: set finding verdict: %w", err)
	}
	if n == 0 {
		return VantageFinding{}, ErrNotFound
	}
	return scanVantageFinding(s.DB.QueryRowContext(ctx,
		`SELECT id, app_id, fingerprint, severity, category, title, evidence, location, surface,
		        depth, confidence, autofix, status, first_seen, last_seen, first_run, last_run, resolved,
		        verdict, verified_at
		 FROM vantage_findings WHERE app_id = ? AND fingerprint = ?`, appID, fingerprint))
}
