package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The case lifecycle and the sources a case can come from. They are strings in
// the schema; these are the values the routes accept.
const (
	CaseOpen        = "open"
	CaseNoticeReady = "notice_ready"
	CaseNoticeSent  = "notice_sent"
	CaseResolved    = "resolved"
	CaseDismissed   = "dismissed"

	CaseSourceManual     = "manual"
	CaseSourceNightscope = "nightscope"
	CaseSourcePerimeter  = "perimeter"
	CaseSourceAgent      = "agent"

	NoteAuthorYou      = "you"
	NoteAuthorAgent    = "agent"
	NoteAuthorSentinel = "sentinel"
)

// CaseStatuses and CaseSources are the allowed values, in the order a screen
// shows them.
var (
	CaseStatuses = []string{CaseOpen, CaseNoticeReady, CaseNoticeSent, CaseResolved, CaseDismissed}
	CaseSources  = []string{CaseSourceManual, CaseSourceNightscope, CaseSourcePerimeter, CaseSourceAgent}
	NoteAuthors  = []string{NoteAuthorYou, NoteAuthorAgent, NoteAuthorSentinel}
)

// LineupCase is one suspect tracked over time: its reports, the notices drafted
// for it and the notes written about it.
type LineupCase struct {
	ID          int64  `json:"id"`
	AppID       int64  `json:"appId"`
	Title       string `json:"title"`
	SuspectURL  string `json:"suspectUrl,omitempty"`
	SuspectRoot string `json:"suspectRoot,omitempty"`
	RepoURL     string `json:"repoUrl,omitempty"`
	// Commit and Path are the revision and the file set a Nightscope hit named;
	// every comparison of the case reads them, so a re-run measures the same
	// evidence the hit pointed at.
	Commit    string    `json:"commit,omitempty"`
	Path      string    `json:"path,omitempty"`
	Source    string    `json:"source"`
	SourceRef string    `json:"sourceRef,omitempty"`
	Status    string    `json:"status"`
	Strength  string    `json:"strength"`
	Host      string    `json:"host,omitempty"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
}

// LineupCasePatch is a partial update: nil fields keep their value, so the same
// struct serves the route's PATCH and a run updating the case strength.
type LineupCasePatch struct {
	Status   *string `json:"status,omitempty"`
	Title    *string `json:"title,omitempty"`
	Strength *string `json:"strength,omitempty"`
	Host     *string `json:"host,omitempty"`
	Commit   *string `json:"commit,omitempty"`
	Path     *string `json:"path,omitempty"`
}

// LineupNotice is one drafted notice for a case. Body is plain text; SentAt is
// nil until the user marks it sent.
type LineupNotice struct {
	ID        int64      `json:"id"`
	CaseID    int64      `json:"caseId"`
	ReportID  int64      `json:"reportId,omitempty"`
	Channel   string     `json:"channel"`
	Recipient string     `json:"recipient,omitempty"`
	Subject   string     `json:"subject,omitempty"`
	Body      string     `json:"body"`
	Created   time.Time  `json:"created"`
	SentAt    *time.Time `json:"sentAt,omitempty"`
}

// LineupProfile is the install-wide name and contact a notice is signed with.
type LineupProfile struct {
	Name      string `json:"name"`
	Email     string `json:"email"`
	Address   string `json:"address"`
	Phone     string `json:"phone"`
	Company   string `json:"company"`
	Signature string `json:"signature"`
}

// LineupCaseNote is one note on a case. Author is you, agent or sentinel.
type LineupCaseNote struct {
	ID     int64     `json:"id"`
	CaseID int64     `json:"caseId"`
	At     time.Time `json:"at"`
	Author string    `json:"author"`
	Text   string    `json:"text"`
}

// CreateLineupCase inserts c and returns it with ID and times filled in. The
// title is derived from the suspect when empty, so a case is never nameless.
func (s *Store) CreateLineupCase(ctx context.Context, c LineupCase) (LineupCase, error) {
	if c.AppID == 0 {
		return LineupCase{}, InvalidError("store: lineup case needs an app")
	}
	c.Title = strings.TrimSpace(c.Title)
	c.SuspectURL = strings.TrimSpace(c.SuspectURL)
	c.SuspectRoot = strings.TrimSpace(c.SuspectRoot)
	c.RepoURL = strings.TrimSpace(c.RepoURL)
	c.Commit = strings.TrimSpace(c.Commit)
	c.Path = strings.TrimSpace(c.Path)
	c.SourceRef = strings.TrimSpace(c.SourceRef)
	if c.Title == "" {
		c.Title = caseTitle(c)
	}
	if c.Source == "" {
		c.Source = CaseSourceManual
	}
	if !contains(CaseSources, c.Source) {
		return LineupCase{}, InvalidError(fmt.Sprintf("store: unknown lineup case source %q", c.Source))
	}
	if c.Status == "" {
		c.Status = CaseOpen
	}
	if !contains(CaseStatuses, c.Status) {
		return LineupCase{}, InvalidError(fmt.Sprintf("store: unknown lineup case status %q", c.Status))
	}
	now := time.Now().UTC().Truncate(time.Second)
	c.Created, c.Updated = now, now

	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO lineup_cases (app_id, title, suspect_url, suspect_root, repo_url, suspect_commit, suspect_path, source, source_ref, status, strength, host, created, updated)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.AppID, c.Title, nullString(c.SuspectURL), nullString(c.SuspectRoot), nullString(c.RepoURL),
		nullString(c.Commit), nullString(c.Path),
		c.Source, nullString(c.SourceRef), c.Status, c.Strength, c.Host,
		formatTime(c.Created), formatTime(c.Updated))
	if err != nil {
		return LineupCase{}, fmt.Errorf("store: create lineup case: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return LineupCase{}, fmt.Errorf("store: lineup case id: %w", err)
	}
	c.ID = id
	return c, nil
}

// GetLineupCase returns one case, or ErrNotFound.
func (s *Store) GetLineupCase(ctx context.Context, id int64) (LineupCase, error) {
	row := s.DB.QueryRowContext(ctx,
		`SELECT id, app_id, title, COALESCE(suspect_url, ''), COALESCE(suspect_root, ''),
		        COALESCE(repo_url, ''), COALESCE(suspect_commit, ''), COALESCE(suspect_path, ''), source, COALESCE(source_ref, ''), status, strength,
		        COALESCE(host, ''), created, updated
		 FROM lineup_cases WHERE id = ?`, id)
	c, err := scanLineupCase(row)
	if errors.Is(err, sql.ErrNoRows) {
		return LineupCase{}, ErrNotFound
	}
	if err != nil {
		return LineupCase{}, fmt.Errorf("store: get lineup case: %w", err)
	}
	return c, nil
}

// ListLineupCases returns an app's cases, newest activity first; the slice is
// empty, never nil.
func (s *Store) ListLineupCases(ctx context.Context, appID int64) ([]LineupCase, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, app_id, title, COALESCE(suspect_url, ''), COALESCE(suspect_root, ''),
		        COALESCE(repo_url, ''), COALESCE(suspect_commit, ''), COALESCE(suspect_path, ''), source, COALESCE(source_ref, ''), status, strength,
		        COALESCE(host, ''), created, updated
		 FROM lineup_cases WHERE app_id = ? ORDER BY updated DESC, id DESC`, appID)
	if err != nil {
		return nil, fmt.Errorf("store: list lineup cases: %w", err)
	}
	defer rows.Close()

	out := []LineupCase{}
	for rows.Next() {
		c, err := scanLineupCase(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan lineup case: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list lineup cases: %w", err)
	}
	return out, nil
}

// UpdateLineupCase applies patch and returns the updated case. ErrNotFound
// means no such case; a bad status or title validates like Create.
func (s *Store) UpdateLineupCase(ctx context.Context, id int64, patch LineupCasePatch) (LineupCase, error) {
	current, err := s.GetLineupCase(ctx, id)
	if err != nil {
		return LineupCase{}, err
	}
	if patch.Status != nil {
		if !contains(CaseStatuses, *patch.Status) {
			return LineupCase{}, InvalidError(fmt.Sprintf("store: unknown lineup case status %q", *patch.Status))
		}
		current.Status = *patch.Status
	}
	if patch.Title != nil {
		title := strings.TrimSpace(*patch.Title)
		if title == "" {
			return LineupCase{}, InvalidError("store: lineup case title cannot be empty")
		}
		current.Title = title
	}
	if patch.Strength != nil {
		current.Strength = *patch.Strength
	}
	if patch.Host != nil {
		current.Host = strings.TrimSpace(*patch.Host)
	}
	if patch.Commit != nil {
		current.Commit = strings.TrimSpace(*patch.Commit)
	}
	if patch.Path != nil {
		current.Path = strings.TrimSpace(*patch.Path)
	}
	current.Updated = time.Now().UTC().Truncate(time.Second)
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE lineup_cases SET title = ?, status = ?, strength = ?, host = ?, suspect_commit = ?, suspect_path = ?, updated = ? WHERE id = ?`,
		current.Title, current.Status, current.Strength, current.Host,
		nullString(current.Commit), nullString(current.Path), formatTime(current.Updated), id); err != nil {
		return LineupCase{}, fmt.Errorf("store: update lineup case: %w", err)
	}
	return current, nil
}

// FindLineupCase returns the case already tracking a suspect, comparing the
// non-empty identifiers: the same URL, folder or repo is the same suspect.
// ErrNotFound means this suspect is new.
func (s *Store) FindLineupCase(ctx context.Context, appID int64, url, root, repo string) (LineupCase, error) {
	url, root, repo = strings.TrimSpace(url), strings.TrimSpace(root), strings.TrimSpace(repo)
	if appID == 0 || (url == "" && root == "" && repo == "") {
		return LineupCase{}, ErrNotFound
	}
	row := s.DB.QueryRowContext(ctx,
		`SELECT id, app_id, title, COALESCE(suspect_url, ''), COALESCE(suspect_root, ''),
		        COALESCE(repo_url, ''), COALESCE(suspect_commit, ''), COALESCE(suspect_path, ''), source, COALESCE(source_ref, ''), status, strength,
		        COALESCE(host, ''), created, updated
		 FROM lineup_cases
		 WHERE app_id = ?
		   AND ((? <> '' AND suspect_url = ?) OR (? <> '' AND suspect_root = ?) OR (? <> '' AND repo_url = ?))
		 ORDER BY updated DESC, id DESC LIMIT 1`,
		appID, url, url, root, root, repo, repo)
	c, err := scanLineupCase(row)
	if errors.Is(err, sql.ErrNoRows) {
		return LineupCase{}, ErrNotFound
	}
	if err != nil {
		return LineupCase{}, fmt.Errorf("store: find lineup case: %w", err)
	}
	return c, nil
}

// DeleteLineupCase removes a case with its reports, notices and notes in one
// transaction, returning the deleted report ids so the caller can remove their
// screenshot directories. ErrNotFound means no such case.
func (s *Store) DeleteLineupCase(ctx context.Context, id int64) ([]int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: delete lineup case: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `SELECT id FROM lineup_reports WHERE case_id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("store: list case reports: %w", err)
	}
	var reportIDs []int64
	for rows.Next() {
		var rid int64
		if err := rows.Scan(&rid); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan case report: %w", err)
		}
		reportIDs = append(reportIDs, rid)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("store: list case reports: %w", err)
	}
	rows.Close()

	for _, q := range []string{
		`DELETE FROM lineup_notices WHERE case_id = ?`,
		`DELETE FROM lineup_case_notes WHERE case_id = ?`,
		`DELETE FROM lineup_reports WHERE case_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return nil, fmt.Errorf("store: delete lineup case children: %w", err)
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM lineup_cases WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("store: delete lineup case: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("store: delete lineup case: %w", err)
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: delete lineup case: %w", err)
	}
	return reportIDs, nil
}

// SaveLineupNotice stores a drafted notice and returns its id.
func (s *Store) SaveLineupNotice(ctx context.Context, n LineupNotice) (int64, error) {
	if n.CaseID == 0 {
		return 0, InvalidError("store: lineup notice needs a case")
	}
	if strings.TrimSpace(n.Channel) == "" {
		return 0, InvalidError("store: lineup notice needs a channel")
	}
	if strings.TrimSpace(n.Body) == "" {
		return 0, InvalidError("store: lineup notice needs a body")
	}
	if n.Created.IsZero() {
		n.Created = time.Now().UTC().Truncate(time.Second)
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO lineup_notices (case_id, report_id, channel, recipient, subject, body, created)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		n.CaseID, nullInt(int(n.ReportID)), n.Channel, n.Recipient, n.Subject, n.Body, formatTime(n.Created))
	if err != nil {
		return 0, fmt.Errorf("store: save lineup notice: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: lineup notice id: %w", err)
	}
	return id, nil
}

// ListLineupNotices returns a case's notices, newest first.
func (s *Store) ListLineupNotices(ctx context.Context, caseID int64) ([]LineupNotice, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, COALESCE(case_id, 0), COALESCE(report_id, 0), channel, COALESCE(recipient, ''),
		        COALESCE(subject, ''), body, created, sent_at
		 FROM lineup_notices WHERE case_id = ? ORDER BY created DESC, id DESC`, caseID)
	if err != nil {
		return nil, fmt.Errorf("store: list lineup notices: %w", err)
	}
	defer rows.Close()

	out := []LineupNotice{}
	for rows.Next() {
		var (
			n       LineupNotice
			created string
			sent    sql.NullString
		)
		if err := rows.Scan(&n.ID, &n.CaseID, &n.ReportID, &n.Channel, &n.Recipient, &n.Subject, &n.Body, &created, &sent); err != nil {
			return nil, fmt.Errorf("store: scan lineup notice: %w", err)
		}
		n.Created, err = time.Parse(time.RFC3339, created)
		if err != nil {
			return nil, fmt.Errorf("store: parse lineup notice %d time: %w", n.ID, err)
		}
		if sent.Valid && sent.String != "" {
			t, err := time.Parse(time.RFC3339, sent.String)
			if err != nil {
				return nil, fmt.Errorf("store: parse lineup notice %d sent time: %w", n.ID, err)
			}
			n.SentAt = &t
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list lineup notices: %w", err)
	}
	return out, nil
}

// GetLineupNotice returns one notice, or ErrNotFound.
func (s *Store) GetLineupNotice(ctx context.Context, id int64) (LineupNotice, error) {
	var (
		n       LineupNotice
		created string
		sent    sql.NullString
	)
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, COALESCE(case_id, 0), COALESCE(report_id, 0), channel, COALESCE(recipient, ''),
		        COALESCE(subject, ''), body, created, sent_at
		 FROM lineup_notices WHERE id = ?`, id).
		Scan(&n.ID, &n.CaseID, &n.ReportID, &n.Channel, &n.Recipient, &n.Subject, &n.Body, &created, &sent)
	if errors.Is(err, sql.ErrNoRows) {
		return LineupNotice{}, ErrNotFound
	}
	if err != nil {
		return LineupNotice{}, fmt.Errorf("store: get lineup notice: %w", err)
	}
	if n.Created, err = time.Parse(time.RFC3339, created); err != nil {
		return LineupNotice{}, fmt.Errorf("store: parse lineup notice %d time: %w", n.ID, err)
	}
	if sent.Valid && sent.String != "" {
		t, err := time.Parse(time.RFC3339, sent.String)
		if err != nil {
			return LineupNotice{}, fmt.Errorf("store: parse lineup notice %d sent time: %w", n.ID, err)
		}
		n.SentAt = &t
	}
	return n, nil
}

// UpdateLineupNotice replaces the text the user edited before sending it. The
// recipient and channel stay as drafted: the user edits the letter, not where it
// goes. ErrNotFound means no such notice.
func (s *Store) UpdateLineupNotice(ctx context.Context, id int64, subject, body string) (LineupNotice, error) {
	if strings.TrimSpace(body) == "" {
		return LineupNotice{}, InvalidError("store: a notice body cannot be empty")
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE lineup_notices SET subject = ?, body = ? WHERE id = ?`,
		strings.TrimSpace(subject), body, id)
	if err != nil {
		return LineupNotice{}, fmt.Errorf("store: update lineup notice: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return LineupNotice{}, fmt.Errorf("store: update lineup notice: %w", err)
	}
	if n == 0 {
		return LineupNotice{}, ErrNotFound
	}
	return s.GetLineupNotice(ctx, id)
}

// BackfillLineupStrength fills the strength column of reports and cases written
// before strength was recorded. derive scores a stored report body; the caller
// supplies it because the store does not depend on the lineup package.
//
// It is idempotent and cheap after the first pass: only rows whose strength is
// still empty are read, and the migration that added the column left exactly
// those behind.
func (s *Store) BackfillLineupStrength(ctx context.Context, derive func([]byte) (string, error)) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, report FROM lineup_reports WHERE strength = ''`)
	if err != nil {
		return fmt.Errorf("store: backfill lineup strength: %w", err)
	}
	type update struct {
		id       int64
		strength string
	}
	var reports []update
	for rows.Next() {
		var (
			id   int64
			body string
		)
		if err := rows.Scan(&id, &body); err != nil {
			rows.Close()
			return fmt.Errorf("store: scan unscored report: %w", err)
		}
		strength, err := derive([]byte(body))
		if err != nil || strength == "" {
			continue
		}
		reports = append(reports, update{id: id, strength: strength})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: backfill lineup strength: %w", err)
	}
	rows.Close()
	for _, r := range reports {
		if _, err := s.DB.ExecContext(ctx, `UPDATE lineup_reports SET strength = ? WHERE id = ?`, r.strength, r.id); err != nil {
			return fmt.Errorf("store: backfill report %d strength: %w", r.id, err)
		}
	}

	// A case's strength is its newest comparison's. Reports just backfilled above
	// are read again rather than trusted from the column, so the two passes agree
	// even when the first one skipped a body.
	rows, err = s.DB.QueryContext(ctx,
		`SELECT c.id, r.report
		 FROM lineup_cases c
		 JOIN lineup_reports r ON r.id = (
		   SELECT r2.id FROM lineup_reports r2 WHERE r2.case_id = c.id
		   ORDER BY r2.created DESC, r2.id DESC LIMIT 1
		 )
		 WHERE c.strength = ''`)
	if err != nil {
		return fmt.Errorf("store: backfill case strengths: %w", err)
	}
	var cases []update
	for rows.Next() {
		var (
			id   int64
			body string
		)
		if err := rows.Scan(&id, &body); err != nil {
			rows.Close()
			return fmt.Errorf("store: scan unscored case: %w", err)
		}
		strength, err := derive([]byte(body))
		if err != nil || strength == "" {
			continue
		}
		cases = append(cases, update{id: id, strength: strength})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: backfill case strengths: %w", err)
	}
	rows.Close()
	for _, c := range cases {
		if _, err := s.DB.ExecContext(ctx, `UPDATE lineup_cases SET strength = ? WHERE id = ?`, c.strength, c.id); err != nil {
			return fmt.Errorf("store: backfill case %d strength: %w", c.id, err)
		}
	}
	return nil
}

// MarkLineupNoticeSent records that the user sent a notice and returns the
// notice's case id. A zero at means now. The case moves to notice_sent; a
// resolved or dismissed case keeps its status, because the user already
// decided it.
func (s *Store) MarkLineupNoticeSent(ctx context.Context, id int64, at time.Time) (int64, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	var caseID int64
	err := s.DB.QueryRowContext(ctx, `SELECT COALESCE(case_id, 0) FROM lineup_notices WHERE id = ?`, id).Scan(&caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("store: mark lineup notice: %w", err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE lineup_notices SET sent_at = ? WHERE id = ?`, formatTime(at), id); err != nil {
		return 0, fmt.Errorf("store: mark lineup notice sent: %w", err)
	}
	if caseID == 0 {
		return 0, nil
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE lineup_cases SET status = ?, updated = ?
		 WHERE id = ? AND status NOT IN (?, ?)`,
		CaseNoticeSent, formatTime(at), caseID, CaseResolved, CaseDismissed); err != nil {
		return 0, fmt.Errorf("store: mark case notice sent: %w", err)
	}
	return caseID, nil
}

// GetLineupProfile returns the install's notice profile; an unset profile is
// empty, not an error.
func (s *Store) GetLineupProfile(ctx context.Context) (LineupProfile, error) {
	var p LineupProfile
	err := s.DB.QueryRowContext(ctx,
		`SELECT name, email, address, phone, company, signature FROM lineup_profile WHERE id = 1`).
		Scan(&p.Name, &p.Email, &p.Address, &p.Phone, &p.Company, &p.Signature)
	if errors.Is(err, sql.ErrNoRows) {
		return LineupProfile{}, nil
	}
	if err != nil {
		return LineupProfile{}, fmt.Errorf("store: get lineup profile: %w", err)
	}
	return p, nil
}

// SaveLineupProfile replaces the notice profile.
func (s *Store) SaveLineupProfile(ctx context.Context, p LineupProfile) error {
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO lineup_profile (id, name, email, address, phone, company, signature)
		 VALUES (1, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name = excluded.name, email = excluded.email, address = excluded.address,
		   phone = excluded.phone, company = excluded.company, signature = excluded.signature`,
		strings.TrimSpace(p.Name), strings.TrimSpace(p.Email), strings.TrimSpace(p.Address),
		strings.TrimSpace(p.Phone), strings.TrimSpace(p.Company), p.Signature)
	if err != nil {
		return fmt.Errorf("store: save lineup profile: %w", err)
	}
	return nil
}

// AddLineupCaseNote appends a note and returns it with its id and time. Only
// CaseID, Author and Text are read from the input; an empty author is "you".
func (s *Store) AddLineupCaseNote(ctx context.Context, in LineupCaseNote) (LineupCaseNote, error) {
	if in.CaseID == 0 {
		return LineupCaseNote{}, InvalidError("store: lineup note needs a case")
	}
	text := strings.TrimSpace(in.Text)
	if text == "" {
		return LineupCaseNote{}, InvalidError("store: lineup note is empty")
	}
	author := in.Author
	if author == "" {
		author = NoteAuthorYou
	}
	if !contains(NoteAuthors, author) {
		return LineupCaseNote{}, InvalidError(fmt.Sprintf("store: unknown lineup note author %q", author))
	}
	n := LineupCaseNote{CaseID: in.CaseID, Author: author, Text: text, At: time.Now().UTC().Truncate(time.Second)}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO lineup_case_notes (case_id, at, author, text) VALUES (?, ?, ?, ?)`,
		n.CaseID, formatTime(n.At), n.Author, n.Text)
	if err != nil {
		return LineupCaseNote{}, fmt.Errorf("store: add lineup note: %w", err)
	}
	if n.ID, err = res.LastInsertId(); err != nil {
		return LineupCaseNote{}, fmt.Errorf("store: lineup note id: %w", err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE lineup_cases SET updated = ? WHERE id = ?`, formatTime(n.At), n.CaseID); err != nil {
		return LineupCaseNote{}, fmt.Errorf("store: touch lineup case: %w", err)
	}
	return n, nil
}

// ListLineupCaseNotes returns a case's notes oldest first, which is the order a
// timeline reads.
func (s *Store) ListLineupCaseNotes(ctx context.Context, caseID int64) ([]LineupCaseNote, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, case_id, at, author, text FROM lineup_case_notes WHERE case_id = ? ORDER BY at, id`, caseID)
	if err != nil {
		return nil, fmt.Errorf("store: list lineup notes: %w", err)
	}
	defer rows.Close()

	out := []LineupCaseNote{}
	for rows.Next() {
		var (
			n  LineupCaseNote
			at string
		)
		if err := rows.Scan(&n.ID, &n.CaseID, &at, &n.Author, &n.Text); err != nil {
			return nil, fmt.Errorf("store: scan lineup note: %w", err)
		}
		if n.At, err = time.Parse(time.RFC3339, at); err != nil {
			return nil, fmt.Errorf("store: parse lineup note %d time: %w", n.ID, err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list lineup notes: %w", err)
	}
	return out, nil
}

// scanLineupCase reads one row in the column order the queries above use.
func scanLineupCase(row interface{ Scan(...any) error }) (LineupCase, error) {
	var (
		c                LineupCase
		created, updated string
	)
	if err := row.Scan(&c.ID, &c.AppID, &c.Title, &c.SuspectURL, &c.SuspectRoot, &c.RepoURL,
		&c.Commit, &c.Path, &c.Source, &c.SourceRef, &c.Status, &c.Strength, &c.Host, &created, &updated); err != nil {
		return LineupCase{}, err
	}
	var err error
	if c.Created, err = time.Parse(time.RFC3339, created); err != nil {
		return LineupCase{}, err
	}
	if c.Updated, err = time.Parse(time.RFC3339, updated); err != nil {
		return LineupCase{}, err
	}
	return c, nil
}

// caseTitle derives a readable name from the suspect.
func caseTitle(c LineupCase) string {
	switch {
	case c.SuspectURL != "":
		return c.SuspectURL
	case c.RepoURL != "":
		return c.RepoURL
	case c.SuspectRoot != "":
		return c.SuspectRoot
	default:
		return "Untitled copy"
	}
}

// contains reports whether xs holds v.
func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
