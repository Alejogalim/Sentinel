package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveListWitness(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	shop, err := s.CreateApp(ctx, App{Name: "shop", Kind: "web"})
	if err != nil {
		t.Fatalf("CreateApp shop: %v", err)
	}
	desk, err := s.CreateApp(ctx, App{Name: "tradequote", Kind: "desktop"})
	if err != nil {
		t.Fatalf("CreateApp tradequote: %v", err)
	}

	const (
		digest1 = "1111111111111111111111111111111111111111111111111111111111111111"
		digest2 = "2222222222222222222222222222222222222222222222222222222222222222"
		digest3 = "3333333333333333333333333333333333333333333333333333333333333333"
	)
	first := []byte(`{"v":1,"digest":"` + digest1 + `"}`)
	second := []byte(`{"v":1,"digest":"` + digest2 + `"}`)
	other := []byte(`{"v":1,"digest":"` + digest3 + `"}`)

	id1, err := s.SaveWitness(ctx, shop.ID, digest1, first)
	if err != nil {
		t.Fatalf("SaveWitness first: %v", err)
	}
	id2, err := s.SaveWitness(ctx, shop.ID, digest2, second)
	if err != nil {
		t.Fatalf("SaveWitness second: %v", err)
	}
	if _, err := s.SaveWitness(ctx, desk.ID, digest3, other); err != nil {
		t.Fatalf("SaveWitness other app: %v", err)
	}
	if id1 == 0 || id2 == 0 || id1 == id2 {
		t.Fatalf("ids = %d, %d, want distinct non-zero ids", id1, id2)
	}

	records, err := s.ListWitness(ctx, shop.ID)
	if err != nil {
		t.Fatalf("ListWitness shop: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("len(records) = %d, want 2", len(records))
	}
	// Newest first: the second save wins even when both land in the same second.
	if records[0].ID != id2 || records[1].ID != id1 {
		t.Fatalf("order = [%d %d], want [%d %d] (newest first)", records[0].ID, records[1].ID, id2, id1)
	}
	if records[0].AppID != shop.ID || records[1].AppID != shop.ID {
		t.Fatalf("app ids = [%d %d], want %d", records[0].AppID, records[1].AppID, shop.ID)
	}
	if records[0].Digest != digest2 || string(records[0].Bundle) != string(second) {
		t.Fatalf("newest record = %+v, want digest %s and verbatim bundle", records[0], digest2)
	}
	if records[0].Created.IsZero() {
		t.Fatal("Created is zero")
	}
	if d := time.Since(records[0].Created); d < 0 || d > time.Minute {
		t.Fatalf("Created = %v, want about now", records[0].Created)
	}

	// Per-app isolation: the desktop app sees only its own bundle.
	otherRecords, err := s.ListWitness(ctx, desk.ID)
	if err != nil {
		t.Fatalf("ListWitness tradequote: %v", err)
	}
	if len(otherRecords) != 1 || otherRecords[0].Digest != digest3 || otherRecords[0].AppID != desk.ID {
		t.Fatalf("tradequote records = %+v, want one record for %s", otherRecords, digest3)
	}

	// An app that was never witnessed is empty, not an error.
	missing, err := s.ListWitness(ctx, 99999)
	if err != nil {
		t.Fatalf("ListWitness missing app: %v", err)
	}
	if missing == nil {
		t.Fatal("ListWitness returned nil, want empty slice")
	}
	if len(missing) != 0 {
		t.Fatalf("missing app records = %+v, want none", missing)
	}
}

func TestSaveWitnessRequiresDigestAndBundle(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sentinel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	app, err := s.CreateApp(ctx, App{Name: "shop", Kind: "web"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	if _, err := s.SaveWitness(ctx, app.ID, "  ", []byte(`{}`)); err == nil {
		t.Fatal("empty digest accepted, want error")
	}
	if _, err := s.SaveWitness(ctx, app.ID, "abc", nil); err == nil {
		t.Fatal("empty bundle accepted, want error")
	}
	if _, err := s.SaveWitness(ctx, 99999, "abc", []byte(`{}`)); err == nil {
		t.Fatal("unknown app accepted, want foreign key error")
	}
}
