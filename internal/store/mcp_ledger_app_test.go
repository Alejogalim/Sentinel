package store

import (
	"context"
	"testing"
)

func TestLedgerForAppSpansItems(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	app := newLedgerApp(t, st)
	other, err := st.CreateApp(ctx, App{Name: "ledger-other", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	if err := st.RecordApply(ctx, app.ID, "D-aaaaaaaaaaaa", "h1", "b1"); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordApply(ctx, app.ID, "P-perimeter", "h2", "b2"); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordApply(ctx, other.ID, "D-bbbbbbbbbbbb", "h3", "b3"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordVerdict(ctx, app.ID, "P-perimeter", "closed"); err != nil {
		t.Fatal(err)
	}

	rows, err := st.LedgerForApp(ctx, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ItemID != "D-aaaaaaaaaaaa" || rows[1].ItemID != "P-perimeter" {
		t.Fatalf("app ledger = %+v, want its two items oldest first and nothing from the other app", rows)
	}
	if rows[1].Verdict != "closed" || rows[1].VerifyCount != 1 || rows[1].DiffHash != "h2" {
		t.Errorf("P-perimeter row = %+v, want verdict closed, verify count 1, diff h2", rows[1])
	}

	none, err := st.LedgerForApp(ctx, 999999)
	if err != nil || len(none) != 0 {
		t.Fatalf("unknown app = %+v, %v; want no rows and no error", none, err)
	}
}
