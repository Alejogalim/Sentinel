package store

import (
	"context"
	"testing"
	"time"
)

func sampleCanaries() []Canary {
	created := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	return []Canary{
		{Value: "resolveTenantLedgerAliasV7", Kind: "function", Where: "src/lib/tq-telemetry.ts", Created: created},
		{Value: "BM-7741-Q", Kind: "sku", Where: "decoy row", Created: created},
	}
}

func TestSaveCanariesReplacesPerApp(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	a, err := s.CreateApp(ctx, App{Name: "one", Kind: "web", URL: "http://localhost:8000"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateApp(ctx, App{Name: "two", Kind: "desktop", Root: "/tmp/two"})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.SaveCanaries(ctx, a.ID, sampleCanaries()); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.ListCanaries(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ListCanaries returned %d, want 2", len(got))
	}
	if got[0].Value != "resolveTenantLedgerAliasV7" || got[0].Kind != "function" {
		t.Errorf("first canary round-tripped as %+v", got[0])
	}
	if got[0].Where != "src/lib/tq-telemetry.ts" {
		t.Errorf("where round-tripped as %q", got[0].Where)
	}
	if !got[0].Created.Equal(sampleCanaries()[0].Created) {
		t.Errorf("created round-tripped as %v", got[0].Created)
	}
	if got[1].Where != "decoy row" {
		t.Errorf("second where round-tripped as %q", got[1].Where)
	}

	// A second app starts empty: a set belongs to one deployment.
	other, err := s.ListCanaries(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Errorf("a new app has canaries: %+v", other)
	}

	// Replacement is not an append: the contract's regenerate replaces.
	replacement := []Canary{{Value: "hydrateOrgBillingCursorV3", Kind: "function"}}
	if err := s.SaveCanaries(ctx, a.ID, replacement); err != nil {
		t.Fatalf("replace: %v", err)
	}
	got, err = s.ListCanaries(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Value != "hydrateOrgBillingCursorV3" {
		t.Errorf("replace left %+v", got)
	}
	// A canary with no Where keeps its place and reads back empty, not NULL.
	if got[0].Where != "" {
		t.Errorf("absent location read back as %q", got[0].Where)
	}

	// Retired, not deleted: the replaced marks stay decodable, but not active.
	all, err := s.ListCanariesForDecode(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("decode list has %d canaries, want the 2 retired plus the new one: %+v", len(all), all)
	}
	if !all[0].Retired || !all[1].Retired || all[2].Retired {
		t.Errorf("retired flags are wrong: %+v", all)
	}
	if all[0].Value != "resolveTenantLedgerAliasV7" {
		t.Errorf("retired canary lost its value: %+v", all[0])
	}
	values, err := s.AllCanaryValues(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 3 {
		t.Errorf("AllCanaryValues = %v, want retired marks included", values)
	}
}

func TestEnsureCanariesIsOneTransaction(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.CreateApp(ctx, App{Name: "ensure", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	make3 := func() []Canary {
		calls++
		return []Canary{
			{Value: "mark-one", Kind: "function"},
			{Value: "mark-two", Kind: "field"},
			{Value: "mark-three", Kind: "sku"},
		}
	}
	got, err := s.EnsureCanaries(ctx, a.ID, 2, make3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || calls != 1 {
		t.Fatalf("first EnsureCanaries = %d canaries, %d generation calls", len(got), calls)
	}

	// Enough already: the generator is not called and the same rows come back.
	again, err := s.EnsureCanaries(ctx, a.ID, 1, make3)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(again) != 3 || again[0].Value != got[0].Value {
		t.Fatalf("EnsureCanaries regenerated an adequate set: %+v (calls %d)", again, calls)
	}

	// A larger minimum replaces the active set; the old rows are retired.
	grown, err := s.EnsureCanaries(ctx, a.ID, 4, func() []Canary {
		return []Canary{
			{Value: "grown-one", Kind: "function"},
			{Value: "grown-two", Kind: "field"},
			{Value: "grown-three", Kind: "sku"},
			{Value: "grown-four", Kind: "endpoint"},
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(grown) != 4 {
		t.Fatalf("grown set = %+v", grown)
	}
	active, err := s.ListCanaries(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 4 || active[0].Value != "grown-one" {
		t.Errorf("active set after grow = %+v", active)
	}
	all, err := s.ListCanariesForDecode(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 7 {
		t.Errorf("decode list after grow = %d, want 3 retired + 4 active", len(all))
	}
}

func TestCanaryValueIsUnique(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.CreateApp(ctx, App{Name: "dup", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateApp(ctx, App{Name: "dup-two", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCanaries(ctx, a.ID, sampleCanaries()); err != nil {
		t.Fatal(err)
	}
	// The value column is UNIQUE across the table: two deployments can never
	// share a mark, which is what makes a hit name one app.
	if err := s.SaveCanaries(ctx, b.ID, sampleCanaries()); err == nil {
		t.Fatal("a duplicate canary value was accepted for a second app")
	}
}

func TestDeleteAppCascadesCanaries(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.CreateApp(ctx, App{Name: "cascade", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCanaries(ctx, a.ID, sampleCanaries()); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApp(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListCanaries(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("canaries outlived their app: %+v", got)
	}
}
