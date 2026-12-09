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
	// The generator is handed the values the table already holds, which is what
	// keeps a fresh set from colliding with the UNIQUE value column.
	var sawExisting []string
	make3 := func(existing []string) []Canary {
		calls++
		sawExisting = existing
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
	if len(sawExisting) != 0 {
		t.Errorf("the generator was handed %v for an empty table", sawExisting)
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
	grown, err := s.EnsureCanaries(ctx, a.ID, 4, func(existing []string) []Canary {
		if len(existing) != 3 {
			t.Errorf("the generator was handed %d values, want the 3 already stored: %v", len(existing), existing)
		}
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

// TestCanaryStatusRoundTrip is the v2 migration: placement, origin, status and
// checked persist, and UpdateCanaryStatus writes the last check's answer.
func TestCanaryStatusRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.CreateApp(ctx, App{Name: "marks", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	checked := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	cans := []Canary{
		{Value: "deck-rail-8841-PQ7K", Kind: "seed", Where: "src/lib/db.ts",
			Placement: "src/lib/db.ts - the seed record", Origin: "ai", Status: "shipped",
			Checked: &checked, Created: checked},
		{Value: "--studyforge-rail-PQ7K", Kind: "css", Where: "src/styles.css",
			Placement: "src/styles.css - :root", Origin: "template", Status: "new"},
	}
	if err := s.SaveCanaries(ctx, a.ID, cans); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.ListCanaries(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ListCanaries returned %d rows, want 2", len(got))
	}
	if got[0].Placement != cans[0].Placement || got[0].Origin != "ai" || got[0].Status != "shipped" {
		t.Errorf("first row round-tripped as %+v", got[0])
	}
	if got[0].Checked == nil || !got[0].Checked.Equal(checked) {
		t.Errorf("checked round-tripped as %v, want %v", got[0].Checked, checked)
	}
	if got[1].Checked != nil {
		t.Errorf("an unchecked mark round-tripped a time: %v", got[1].Checked)
	}
	// Defaults hold for a row written without them: origin template, status new.
	if got[1].Origin != "template" || got[1].Status != "new" {
		t.Errorf("defaults round-tripped as origin=%q status=%q", got[1].Origin, got[1].Status)
	}

	// UpdateCanaryStatus records one mark's verdict and says it was there.
	when := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)
	ok, err := s.UpdateCanaryStatus(ctx, a.ID, "--studyforge-rail-PQ7K", "in_source", when)
	if err != nil {
		t.Fatalf("UpdateCanaryStatus: %v", err)
	}
	if !ok {
		t.Error("UpdateCanaryStatus reported the mark was not there")
	}
	got, err = s.ListCanaries(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got[1].Status != "in_source" || got[1].Checked == nil || !got[1].Checked.Equal(when) {
		t.Errorf("updated row = status %q checked %v", got[1].Status, got[1].Checked)
	}

	// A value the app does not hold is refused, not silently written onto
	// somebody else's mark.
	if ok, err := s.UpdateCanaryStatus(ctx, a.ID, "not-a-mark", "shipped", when); err != nil || ok {
		t.Errorf("UpdateCanaryStatus on an unknown value = %v, %v; want false, nil", ok, err)
	}
	// A retired mark keeps whatever status it had: a regenerate makes the old
	// values decodable, not current.
	when2 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if err := s.SaveCanaries(ctx, a.ID, []Canary{{Value: "fresh-mark-v2-PQ7K", Kind: "seed"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.UpdateCanaryStatus(ctx, a.ID, "--studyforge-rail-PQ7K", "shipped", when2); err != nil || ok {
		t.Errorf("UpdateCanaryStatus on a retired mark = %v, %v; want false, nil", ok, err)
	}
	all, err := s.ListCanariesForDecode(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		if c.Value == "--studyforge-rail-PQ7K" && c.Status == "shipped" {
			t.Error("a retired mark's status was rewritten by a check")
		}
	}

	// And another app's mark is not writable through this app id.
	b, err := s.CreateApp(ctx, App{Name: "other", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.UpdateCanaryStatus(ctx, b.ID, "--studyforge-rail-PQ7K", "missing", when); ok {
		t.Error("a mark was updated through another app's id")
	}
}

// TestMigrationAddsCanaryV2Columns proves the migration landed on a fresh
// database, so a store opened from an older file upgrades rather than failing on
// the new columns.
func TestMigrationAddsCanaryV2Columns(t *testing.T) {
	s := newTestStore(t)
	cols := map[string]bool{}
	rows, err := s.DB.Query(`PRAGMA table_info(canaries)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid     int
			name    string
			ctype   string
			notnull int
			dflt    any
			pk      int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		cols[name] = true
	}
	for _, want := range []string{"placement", "origin", "status", "checked", "body"} {
		if !cols[want] {
			t.Errorf("canaries has no %s column after the migrations", want)
		}
	}
}

// TestUpdateCanaryStatusSkipsRetiredRows is the SQL-level guarantee: the UPDATE
// carries "retired = 0", so a retired row keeps its status and check time however
// a check reports on it.
// TestCanaryRecordBodyRoundTrip is the record kind's storage contract: the
// catalogue row a `record` mark plants survives a round trip byte for byte, and
// every other kind reads back with an empty body rather than a NULL.
func TestCanaryRecordBodyRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.CreateApp(ctx, App{Name: "records", Kind: "desktop"})
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"sku":"AD-10288-R","name":"Contract Sealant Tube - 36 in","brand":"Meridian Surfaces","category":"Adhesives","unit":"each","basePrice":11.49,"stock":164,"leadDays":12}`
	if err := s.SaveCanaries(ctx, a.ID, []Canary{
		{Value: "AD-10288-R", Kind: "record", Where: "seed/materials.json", Placement: "seed/materials.json - the materials array", Body: body},
		{Value: "ledgerAliasV7", Kind: "function"},
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.ListCanaries(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ListCanaries returned %d rows, want 2", len(got))
	}
	if got[0].Body != body {
		t.Errorf("record body round-tripped as %q", got[0].Body)
	}
	if got[0].Kind != "record" {
		t.Errorf("record kind round-tripped as %q", got[0].Kind)
	}
	if got[1].Body != "" {
		t.Errorf("a function mark carries a body: %q", got[1].Body)
	}
	// Retired records stay decodable, body and all.
	if err := s.SaveCanaries(ctx, a.ID, []Canary{{Value: "ledgerAliasV9", Kind: "function"}}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	all, err := s.ListCanariesForDecode(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].Body != body {
		t.Errorf("retired record lost its body: %+v", all[0])
	}
}

func TestUpdateCanaryStatusSkipsRetiredRows(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	a, err := s.CreateApp(ctx, App{Name: "retire", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	checked := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	if err := s.SaveCanaries(ctx, a.ID, []Canary{
		{Value: "deck-rail-8841-PQ7K", Kind: "seed", Status: "shipped", Checked: &checked},
		{Value: "deck-shelf-8842-QK7P", Kind: "seed", Status: "new"},
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	// A regenerate retires both and stores a fresh value.
	if err := s.SaveCanaries(ctx, a.ID, []Canary{{Value: "deck-lane-8843-PQ7K", Kind: "seed"}}); err != nil {
		t.Fatalf("regenerate: %v", err)
	}
	later := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	for _, value := range []string{"deck-rail-8841-PQ7K", "deck-shelf-8842-QK7P"} {
		if ok, err := s.UpdateCanaryStatus(ctx, a.ID, value, "live", later); err != nil || ok {
			t.Errorf("UpdateCanaryStatus(%q on a retired row) = %v, %v; want false, nil", value, ok, err)
		}
	}
	all, err := s.ListCanariesForDecode(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Canary{}
	for _, c := range all {
		got[c.Value] = c
	}
	if c := got["deck-rail-8841-PQ7K"]; c.Status != "shipped" || c.Checked == nil || !c.Checked.Equal(checked) {
		t.Errorf("the retired row changed: status %q checked %v", c.Status, c.Checked)
	}
	if c := got["deck-shelf-8842-QK7P"]; c.Status != "new" || c.Checked != nil {
		t.Errorf("the retired row changed: status %q checked %v", c.Status, c.Checked)
	}
	// The active row is still writable, so the guard is about retirement only.
	if ok, err := s.UpdateCanaryStatus(ctx, a.ID, "deck-lane-8843-PQ7K", "live", later); err != nil || !ok {
		t.Errorf("UpdateCanaryStatus on the active row = %v, %v; want true, nil", ok, err)
	}
}
