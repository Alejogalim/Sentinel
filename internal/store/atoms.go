package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// atomRetention is how long the atoms of a fingerprint the latest scan no longer
// finds are kept. A fix is verified after the scan that found the secret, and its
// build can run later, so they outlive the scans that follow.
const atomRetention = 30 * 24 * time.Hour

// SaveAtoms records what a scan emitted, for the verification that follows it:
// each secret's value hash on its finding row, every atom under its finding's
// fingerprint, the suppression count at the time the finding was seen, and each
// secret's file, rule and evidence. Hashes only, never values. A fingerprint the
// scan finds replaces its atoms; the others are kept for atomRetention. A secret a
// measured scan (one with Exposure) no longer finds is marked fixed, and stays in
// the rotation list until a person attests it.
func (s *Store) SaveAtoms(ctx context.Context, appID int64, rep dragnet.Report) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: save atoms: %w", err)
	}
	defer tx.Rollback()

	created := formatTime(rep.ScannedAt)
	cutoff := formatTime(rep.ScannedAt.Add(-atomRetention))
	suppressed := rep.Coverage.Suppressed.Inline + rep.Coverage.Suppressed.IgnoreFile
	if _, err := tx.ExecContext(ctx, `DELETE FROM dragnet_atoms WHERE app_id = ? AND created < ?`, appID, cutoff); err != nil {
		return fmt.Errorf("store: prune atoms: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dragnet_atom_baseline_fp WHERE app_id = ? AND created < ?`, appID, cutoff); err != nil {
		return fmt.Errorf("store: prune suppression baseline: %w", err)
	}

	present := map[string]bool{}
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		fp := dragnet.Fingerprint(f)
		if !seen[fp] {
			seen[fp] = true
			if _, err := tx.ExecContext(ctx, `DELETE FROM dragnet_atoms WHERE app_id = ? AND fingerprint = ?`, appID, fp); err != nil {
				return fmt.Errorf("store: clear atoms for %s: %w", f.ID, err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO dragnet_atom_baseline_fp (app_id, fingerprint, suppressed, created) VALUES (?, ?, ?, ?)
				 ON CONFLICT (app_id, fingerprint) DO UPDATE SET suppressed = excluded.suppressed, created = excluded.created`,
				appID, fp, suppressed, created); err != nil {
				return fmt.Errorf("store: save suppression baseline for %s: %w", f.ID, err)
			}
		}
		secret := ""
		for _, a := range f.Atoms {
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO dragnet_atoms (app_id, fingerprint, kind, hash, created) VALUES (?, ?, ?, ?, ?)`,
				appID, fp, a.Kind, a.Hash, created); err != nil {
				return fmt.Errorf("store: save atom for %s: %w", f.ID, err)
			}
			if a.Kind == "secret" {
				secret = a.Hash
			}
		}
		if secret == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE findings SET atom = ? WHERE app_id = ? AND id = ?`, secret, appID, f.ID); err != nil {
			return fmt.Errorf("store: save finding atom %s: %w", f.ID, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO dragnet_secrets (app_id, fingerprint, created, file, rule, evidence) VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT (app_id, fingerprint) DO UPDATE SET file = excluded.file, rule = excluded.rule,
			 evidence = excluded.evidence, fixed = NULL`,
			appID, fp, created, f.Location.File, f.Rule, f.Evidence); err != nil {
			return fmt.Errorf("store: save secret %s: %w", f.ID, err)
		}
		present[fp] = true
	}

	if rep.Exposure != nil {
		gone, err := unfixedSecretsNotIn(ctx, tx, appID, present)
		if err != nil {
			return err
		}
		for _, fp := range gone {
			if _, err := tx.ExecContext(ctx,
				`UPDATE dragnet_secrets SET fixed = ? WHERE app_id = ? AND fingerprint = ?`,
				created, appID, fp); err != nil {
				return fmt.Errorf("store: mark secret fixed: %w", err)
			}
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO dragnet_atom_baseline (app_id, suppressed, created) VALUES (?, ?, ?)
		 ON CONFLICT (app_id) DO UPDATE SET suppressed = excluded.suppressed, created = excluded.created`,
		appID, suppressed, created); err != nil {
		return fmt.Errorf("store: save suppression baseline: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: save atoms: %w", err)
	}
	return nil
}

// unfixedSecretsNotIn lists the app's secrets not yet marked fixed that the scan
// did not find. The rows are read before any is updated.
func unfixedSecretsNotIn(ctx context.Context, tx *sql.Tx, appID int64, present map[string]bool) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT fingerprint FROM dragnet_secrets WHERE app_id = ? AND fixed IS NULL`, appID)
	if err != nil {
		return nil, fmt.Errorf("store: read secrets: %w", err)
	}
	defer rows.Close()
	var gone []string
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("store: read secrets: %w", err)
		}
		if !present[fp] {
			gone = append(gone, fp)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read secrets: %w", err)
	}
	return gone, nil
}

// LoadAtoms returns the atoms the last scan that found fingerprint recorded, or
// nil when there are none.
func (s *Store) LoadAtoms(ctx context.Context, appID int64, fingerprint string) ([]dragnet.Atom, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT kind, hash FROM dragnet_atoms WHERE app_id = ? AND fingerprint = ? ORDER BY kind, hash`,
		appID, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("store: read atoms: %w", err)
	}
	defer rows.Close()
	var out []dragnet.Atom
	for rows.Next() {
		var a dragnet.Atom
		if err := rows.Scan(&a.Kind, &a.Hash); err != nil {
			return nil, fmt.Errorf("store: read atoms: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// LoadSuppressedBaseline returns the suppression count recorded when the scan last
// found fingerprint. A fingerprint never recorded falls back to the app's last
// scan. ok is false when no scan has recorded one.
func (s *Store) LoadSuppressedBaseline(ctx context.Context, appID int64, fingerprint string) (suppressed int, ok bool, err error) {
	err = s.DB.QueryRowContext(ctx,
		`SELECT suppressed FROM dragnet_atom_baseline_fp WHERE app_id = ? AND fingerprint = ?`,
		appID, fingerprint).Scan(&suppressed)
	if err == nil {
		return suppressed, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, fmt.Errorf("store: read suppression baseline: %w", err)
	}
	err = s.DB.QueryRowContext(ctx,
		`SELECT suppressed FROM dragnet_atom_baseline WHERE app_id = ?`, appID).Scan(&suppressed)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("store: read suppression baseline: %w", err)
	}
	return suppressed, true, nil
}

// findingAtom is the value atom a finding carries, or "" when it has none. The
// finding rows keep it, so a report saved outside a scan keeps the secret's
// fingerprint (SaveReport rewrites every finding row).
func findingAtom(f dragnet.Finding) string {
	for _, a := range f.Atoms {
		if a.Kind == "secret" {
			return a.Hash
		}
	}
	return ""
}

// attachAtoms gives each stored secret finding its value atom, so its fingerprint
// is the same after a reload as it was at scan time. It is called by LoadReport.
func (s *Store) attachAtoms(ctx context.Context, appID int64, fs []dragnet.Finding) error {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, atom FROM findings WHERE app_id = ? AND atom != ''`, appID)
	if err != nil {
		return fmt.Errorf("store: read finding atoms: %w", err)
	}
	defer rows.Close()
	atoms := map[string]string{}
	for rows.Next() {
		var id, atom string
		if err := rows.Scan(&id, &atom); err != nil {
			return fmt.Errorf("store: read finding atoms: %w", err)
		}
		atoms[id] = atom
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: read finding atoms: %w", err)
	}
	for i := range fs {
		if h, ok := atoms[fs[i].ID]; ok {
			fs[i].Atoms = []dragnet.Atom{{Kind: "secret", Hash: h}}
		}
	}
	return nil
}

// AttestRotation records that the credential behind a secret fingerprint has been
// rotated. It reports false when the app has never had that secret: a rotation
// can only be attested for a secret a scan actually found.
func (s *Store) AttestRotation(ctx context.Context, appID int64, fingerprint, note string) (bool, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE dragnet_secrets SET attested = ?, note = ? WHERE app_id = ? AND fingerprint = ?`,
		formatTime(time.Now().UTC()), note, appID, fingerprint)
	if err != nil {
		return false, fmt.Errorf("store: attest rotation: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: attest rotation: %w", err)
	}
	return n > 0, nil
}

// RotationState says whether a fingerprint is a secret a scan has ever found, and
// whether its rotation has been attested. A secret that was fixed in source stays
// known: the attestation outlives the scan that found it.
func (s *Store) RotationState(ctx context.Context, appID int64, fingerprint string) (secret, attested bool, err error) {
	var at sql.NullString
	err = s.DB.QueryRowContext(ctx,
		`SELECT attested FROM dragnet_secrets WHERE app_id = ? AND fingerprint = ?`,
		appID, fingerprint).Scan(&at)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, false, nil
	case err != nil:
		return false, false, fmt.Errorf("store: read rotation: %w", err)
	}
	return true, at.Valid, nil
}

// SecretRotation is a secret a scan has found and no one has attested as rotated.
// FixedAt is the time a measured scan first stopped finding it, "" while the
// secret is still in the report.
type SecretRotation struct {
	Fingerprint string `json:"fingerprint"`
	File        string `json:"file"`
	Rule        string `json:"rule"`
	Evidence    string `json:"evidence"`
	FixedAt     string `json:"fixedAt"`
}

// PendingRotations lists every secret fingerprint the app has ever scanned that has
// no rotation attestation, whether or not the latest scan still finds it. Attested
// secrets are not listed. The result is never nil, so it encodes as [].
func (s *Store) PendingRotations(ctx context.Context, appID int64) ([]SecretRotation, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT fingerprint, file, rule, evidence, COALESCE(fixed, '') FROM dragnet_secrets
		 WHERE app_id = ? AND attested IS NULL
		   AND fingerprint NOT IN (SELECT fingerprint FROM dragnet_dismissals WHERE app_id = ? AND kind = 'false_positive')
		 ORDER BY created, fingerprint`, appID, appID)
	if err != nil {
		return nil, fmt.Errorf("store: read rotations: %w", err)
	}
	defer rows.Close()
	out := []SecretRotation{}
	for rows.Next() {
		var r SecretRotation
		if err := rows.Scan(&r.Fingerprint, &r.File, &r.Rule, &r.Evidence, &r.FixedAt); err != nil {
			return nil, fmt.Errorf("store: read rotations: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read rotations: %w", err)
	}
	return out, nil
}

// SeenFinding says whether an earlier scan of the app reported a finding with this
// fingerprint. A finding a later scan no longer reports (because it was fixed, or
// because an earlier verify rescanned) is still one that existed, so verifying it
// answers with a verdict instead of not_found.
func (s *Store) SeenFinding(ctx context.Context, appID int64, fingerprint string) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx,
		`SELECT 1 FROM dragnet_atom_baseline_fp WHERE app_id = ? AND fingerprint = ?`,
		appID, fingerprint).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: read seen finding: %w", err)
	}
	return true, nil
}
