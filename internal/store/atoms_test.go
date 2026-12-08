package store

import (
	"context"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// TestAtomsSurviveReloadKeepSecretFingerprint: a secret saved with its value
// atom reloads with the same fingerprint, so a dismissal or an item id made from
// the scan still names it. Without the findings.atom column the reload would fall
// back to the evidence and the id would change.
func TestAtomsSurviveReloadKeepSecretFingerprint(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "atoms")

	f := dragnet.Finding{
		ID: "F-001", Severity: dragnet.High, Category: dragnet.CatSecret,
		Location: dragnet.Location{File: "src/config.ts", Line: 3},
		Evidence: "OPENAI_API_KEY=[SECRET_1]",
		Atoms:    []dragnet.Atom{{Kind: "secret", Hash: "0123456789abcdef0123456789abcdef"}},
	}
	rep := dragnet.Report{Target: "/tmp/atoms", Kind: "folder", ScannedAt: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC), Findings: []dragnet.Finding{f}}
	rep.Coverage.Suppressed.Inline = 2
	rep.Coverage.Suppressed.IgnoreFile = 1

	if err := s.SaveReport(ctx, app.ID, rep); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAtoms(ctx, app.ID, rep); err != nil {
		t.Fatal(err)
	}

	loaded, ok, err := s.LoadReport(ctx, app.ID)
	if err != nil || !ok {
		t.Fatalf("LoadReport ok=%v err=%v", ok, err)
	}
	if err := s.attachAtoms(ctx, app.ID, loaded.Findings); err != nil {
		t.Fatal(err)
	}
	if got, want := dragnet.Fingerprint(loaded.Findings[0]), dragnet.Fingerprint(f); got != want {
		t.Fatalf("fingerprint after reload = %s, want %s", got, want)
	}

	atoms, err := s.LoadAtoms(ctx, app.ID, dragnet.Fingerprint(f))
	if err != nil {
		t.Fatal(err)
	}
	if len(atoms) != 1 || atoms[0] != f.Atoms[0] {
		t.Fatalf("LoadAtoms = %v, want %v", atoms, f.Atoms)
	}

	suppressed, ok, err := s.LoadSuppressedBaseline(ctx, app.ID, dragnet.Fingerprint(f))
	if err != nil || !ok || suppressed != 3 {
		t.Fatalf("baseline = %d ok=%v err=%v, want 3 true nil", suppressed, ok, err)
	}
}

// TestSuppressedBaselineAbsentBeforeAnyScan: an app never scanned has no baseline,
// which is not an error, so a verdict can tell "no record" from "zero suppressed".
func TestSuppressedBaselineAbsentBeforeAnyScan(t *testing.T) {
	s := newTestStore(t)
	app := dismissApp(t, s, "unscanned")
	_, ok, err := s.LoadSuppressedBaseline(context.Background(), app.ID, "unscanned")
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v, want false nil", ok, err)
	}
}

// atomSecret is a secret finding with a value atom of its own, as the atom tests scan it.
func atomSecret() dragnet.Finding {
	return dragnet.Finding{
		ID: "F-001", Severity: dragnet.High, Category: dragnet.CatSecret,
		Location: dragnet.Location{File: "src/config.ts", Line: 3},
		Evidence: "sk-p...redacted", Rule: "OpenAI API key",
		Atoms: []dragnet.Atom{{Kind: "secret", Hash: "0123456789abcdef0123456789abcdef"}},
	}
}

// atomReport is a measured scan at 09:minute holding the given findings. Exposure is
// measured, so a secret it does not hold counts as no longer found.
func atomReport(minute int, findings ...dragnet.Finding) dragnet.Report {
	zero := 0
	return dragnet.Report{
		Target: "/tmp/atoms", Kind: "folder", Exposure: &zero, Findings: findings,
		ScannedAt: time.Date(2026, 12, 8, 9, minute, 0, 0, time.UTC),
	}
}

// TestAtomsOfAFixedSecretOutliveTheScanThatStoppedFindingIt: a secret a later scan
// no longer finds keeps its atoms, so its fix can still be searched for, and it is
// listed for rotation with the time it went. A scan that finds it again clears that
// time.
func TestAtomsOfAFixedSecretOutliveTheScanThatStoppedFindingIt(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "fixed-secret-atoms")
	f := atomSecret()
	fp := dragnet.Fingerprint(f)

	if err := s.SaveAtoms(ctx, app.ID, atomReport(9, f)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAtoms(ctx, app.ID, atomReport(10)); err != nil {
		t.Fatal(err)
	}
	atoms, err := s.LoadAtoms(ctx, app.ID, fp)
	if err != nil || len(atoms) != 1 || atoms[0] != f.Atoms[0] {
		t.Fatalf("atoms after the scan stopped finding the secret = %v err=%v, want %v", atoms, err, f.Atoms)
	}
	pending, err := s.PendingRotations(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := SecretRotation{Fingerprint: fp, File: "src/config.ts", Rule: "OpenAI API key", Evidence: "sk-p...redacted", FixedAt: "2026-12-08T09:10:00Z"}
	if len(pending) != 1 || pending[0] != want {
		t.Fatalf("pending = %+v, want [%+v]", pending, want)
	}

	if err := s.SaveAtoms(ctx, app.ID, atomReport(11, f)); err != nil {
		t.Fatal(err)
	}
	pending, err = s.PendingRotations(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].FixedAt != "" {
		t.Fatalf("pending after the secret came back = %+v, want one still-present secret", pending)
	}
}

// TestPendingRotationsDropsAttestedSecrets: an attested secret leaves the rotation
// list, and an app with none gets an empty list rather than nil.
func TestPendingRotationsDropsAttestedSecrets(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "attested-secret")
	f := atomSecret()

	none, err := s.PendingRotations(ctx, app.ID)
	if err != nil || none == nil || len(none) != 0 {
		t.Fatalf("pending before any scan = %v (nil=%v) err=%v, want an empty list", none, none == nil, err)
	}
	if err := s.SaveAtoms(ctx, app.ID, atomReport(9, f)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.AttestRotation(ctx, app.ID, dragnet.Fingerprint(f), "rotated"); err != nil || !ok {
		t.Fatalf("AttestRotation ok=%v err=%v, want true nil", ok, err)
	}
	pending, err := s.PendingRotations(ctx, app.ID)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after attestation = %+v err=%v, want none", pending, err)
	}
}

// TestSuppressedBaselineIsKeptPerFinding: a scan of other findings does not replace
// the suppression count a finding was last seen under.
func TestSuppressedBaselineIsKeptPerFinding(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	app := dismissApp(t, s, "per-finding-baseline")
	f := atomSecret()
	other := atomSecret()
	other.ID = "F-002"
	other.Atoms = []dragnet.Atom{{Kind: "secret", Hash: "fedcba9876543210fedcba9876543210"}}

	first := atomReport(9, f)
	first.Coverage.Suppressed.Inline = 3
	if err := s.SaveAtoms(ctx, app.ID, first); err != nil {
		t.Fatal(err)
	}
	second := atomReport(10, other)
	second.Coverage.Suppressed.Inline = 7
	if err := s.SaveAtoms(ctx, app.ID, second); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.LoadSuppressedBaseline(ctx, app.ID, dragnet.Fingerprint(f)); err != nil || !ok || got != 3 {
		t.Fatalf("baseline of the first finding = %d ok=%v err=%v, want 3", got, ok, err)
	}
	if got, ok, err := s.LoadSuppressedBaseline(ctx, app.ID, dragnet.Fingerprint(other)); err != nil || !ok || got != 7 {
		t.Fatalf("baseline of the second finding = %d ok=%v err=%v, want 7", got, ok, err)
	}
}
