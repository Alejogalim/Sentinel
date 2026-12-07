package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func newLedgerApp(t *testing.T, st *Store) App {
	t.Helper()
	app, err := st.CreateApp(context.Background(), App{Name: "ledger", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func TestLedgerApplyTwiceIsRefused(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	app := newLedgerApp(t, st)

	if err := st.RecordApply(ctx, app.ID, "D-aaaaaaaaaaaa", "hash1", "sentinel/fix-f-001"); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if err := st.RecordApply(ctx, app.ID, "D-aaaaaaaaaaaa", "hash1", "sentinel/fix-f-001-2"); !errors.Is(err, ErrAlreadyApplied) {
		t.Fatalf("second apply of the same diff = %v, want ErrAlreadyApplied", err)
	}
	// A different diff for the same item is a new apply, not a repeat.
	if err := st.RecordApply(ctx, app.ID, "D-aaaaaaaaaaaa", "hash2", ""); err != nil {
		t.Fatalf("a new diff for the same item: %v", err)
	}

	rows, err := st.LedgerFor(ctx, app.ID, "D-aaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].DiffHash != "hash1" || rows[1].DiffHash != "hash2" {
		t.Fatalf("ledger = %+v, want hash1 then hash2, oldest first", rows)
	}
	if rows[0].Branch != "sentinel/fix-f-001" || rows[0].AppliedAt.IsZero() {
		t.Errorf("first row = %+v, want its branch and a time", rows[0])
	}
}

func TestLedgerUniqueIsEnforcedInSQL(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	app := newLedgerApp(t, st)
	const ins = `INSERT INTO mcp_fix_ledger (app_id, item_id, diff_hash, branch, applied_at) VALUES (?, 'D-x', 'h', '', '2026-12-07T00:00:00Z')`
	if _, err := st.DB.ExecContext(ctx, ins, app.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, ins, app.ID); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Fatalf("duplicate row = %v, want a UNIQUE violation from SQL", err)
	}
}

func TestLedgerVerdictIncrements(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	app := newLedgerApp(t, st)

	// A verdict with no apply behind it gets its own row.
	row, err := st.RecordVerdict(ctx, app.ID, "R-bbbbbbbbbbbb", "still_open")
	if err != nil {
		t.Fatal(err)
	}
	if row.VerifyCount != 1 || row.DiffHash != "" || row.Verdict != "still_open" {
		t.Fatalf("first verdict row = %+v", row)
	}

	row, err = st.RecordVerdict(ctx, app.ID, "R-bbbbbbbbbbbb", "closed")
	if err != nil {
		t.Fatal(err)
	}
	if row.VerifyCount != 2 || row.Verdict != "closed" {
		t.Fatalf("second verdict row = %+v, want count 2 and closed", row)
	}

	rows, err := st.LedgerFor(ctx, app.ID, "R-bbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("verdicts made %d rows, want the one newest row updated", len(rows))
	}

	if _, err := st.RecordVerdict(ctx, app.ID, "R-bbbbbbbbbbbb", ""); err == nil {
		t.Fatal("an empty verdict was accepted")
	}
}

func TestLedgerRowsGoWithTheApp(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	app := newLedgerApp(t, st)
	if err := st.RecordApply(ctx, app.ID, "D-cccccccccccc", "h", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordVerdict(ctx, app.ID, "D-cccccccccccc", "closed"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteApp(ctx, app.ID); err != nil {
		t.Fatal(err)
	}
	rows, err := st.LedgerFor(ctx, app.ID, "D-cccccccccccc")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("ledger survived the app: %+v", rows)
	}
}
