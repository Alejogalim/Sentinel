package synth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tradequoteRows loads the real seed rows from the demo app's data file: the profile has to
// be learned from data an app really serves, not from a fixture shaped to pass.
func tradequoteRows(t *testing.T) []map[string]any {
	t.Helper()
	path := filepath.Join("..", "..", "demo", "tradequote", "seed", "materials.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("seed file: %v", err)
	}
	var doc struct {
		Materials []map[string]any `json:"materials"`
		Regions   []map[string]any `json:"regions"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	if len(doc.Materials) < 100 {
		t.Fatalf("seed file has %d materials", len(doc.Materials))
	}
	return doc.Materials
}

func TestLearnRealCatalogue(t *testing.T) {
	rows := tradequoteRows(t)
	p := Learn(rows)
	if len(p.Fields) != 8 {
		t.Fatalf("learned %d fields: %+v", len(p.Fields), p.Fields)
	}
	keys := make([]string, len(p.Fields))
	for i, f := range p.Fields {
		keys[i] = f.Key
	}
	// A decoded row is a map, so the profile's field order is sorted by key.
	want := []string{"basePrice", "brand", "category", "leadDays", "name", "sku", "stock", "unit"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("field order %v, want %v", keys, want)
	}
	if p.IDKey() != "sku" {
		t.Fatalf("id key %q, want sku", p.IDKey())
	}
	sku, _ := p.Field("sku")
	if sku.Kind != KindID || len(sku.Leads) == 0 {
		t.Fatalf("sku field %+v, want an id format with a lead", sku)
	}
	lo, hi := digitRange(sku.Digits)
	if lo < 4 || hi > 5 {
		t.Fatalf("sku digits %d..%d, want 4..5", lo, hi)
	}
	price, _ := p.Field("basePrice")
	if price.Kind != KindFloat || price.Decimals != 2 || price.Min <= 0 || price.Max <= price.Min {
		t.Fatalf("basePrice field %+v, want a 2-decimal float range", price)
	}
	if price.ZeroSeen {
		t.Fatal("basePrice reports a zero, but the real rows never show one")
	}
	stock, _ := p.Field("stock")
	if stock.Kind != KindInt {
		t.Fatalf("stock kind %v, want int", stock.Kind)
	}
	name, _ := p.Field("name")
	if name.Kind != KindString || name.Sep == "" || len(name.Segs) != 2 {
		t.Fatalf("name field %+v, want two segments and their separator", name)
	}
	if len(name.Groups) != len(p.GroupValues) || len(p.GroupValues) < 10 {
		t.Fatalf("name groups %d, want one per category (%d)", len(name.Groups), len(p.GroupValues))
	}
	unit, _ := p.Field("unit")
	if unit.Kind != KindString || !unit.Enum || len(unit.Samples) == 0 {
		t.Fatalf("unit field %+v, want its real values as an enumeration", unit)
	}
}

func TestRecordIsPlausible(t *testing.T) {
	p := Learn(tradequoteRows(t))
	realIDs := p.Used
	seen := make(map[string]bool, 1000)
	for i := range 1000 {
		seedBytes := []byte(fmt.Sprintf("session-%04d", i))
		rec, idKey, idVal := p.Record(seedBytes, fmt.Sprintf("canary-%04d", i))
		if err := p.Plausible(rec); err != nil {
			t.Fatalf("record %d is not plausible: %v\n%#v", i, err, rec)
		}
		if idKey != "sku" || idVal == "" || rec["sku"] != idVal {
			t.Fatalf("record %d: id %q=%q not in the record", i, idKey, idVal)
		}
		if realIDs[idVal] {
			t.Fatalf("record %d reuses a real id %q", i, idVal)
		}
		if seen[idVal] {
			t.Fatalf("record %d repeats id %q", i, idVal)
		}
		seen[idVal] = true
		if rec["name"] == "" || rec["brand"] == "" || rec["category"] == "" || rec["unit"] == "" {
			t.Fatalf("record %d has a blank string: %#v", i, rec)
		}
	}
}

func TestRecordIsDeterministic(t *testing.T) {
	p := Learn(tradequoteRows(t))
	a, _, idA := p.Record([]byte("s_abc"), "canary")
	b, _, idB := p.Record([]byte("s_abc"), "canary")
	if idA != idB {
		t.Fatalf("same seed gave %q then %q", idA, idB)
	}
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if string(ab) != string(bb) {
		t.Fatalf("same seed gave different records:\n%s\n%s", ab, bb)
	}
	if _, _, idC := p.Record([]byte("s_abd"), "canary"); idC == idA {
		t.Fatalf("two seeds share id %q", idA)
	}
}

func TestMakeIDMatchesRecord(t *testing.T) {
	p := Learn(tradequoteRows(t))
	_, _, id := p.Record([]byte("s_session"), "canary-1")
	key, again := p.MakeID([]byte("s_session"), "canary-1")
	if key != "sku" || again != id {
		t.Fatalf("MakeID = %q=%q, want sku=%q", key, again, id)
	}
}

func TestIDHintLandsInTheID(t *testing.T) {
	p := Learn(tradequoteRows(t))
	sku, _ := p.Field("sku")
	hints := make(map[string]bool, 64)
	for i := range 64 {
		hint := fmt.Sprintf("session-%02d", i)
		_, _, id := p.Record([]byte("seed"), hint)
		if hints[id] {
			t.Fatalf("hint %q repeated id %q", hint, id)
		}
		hints[id] = true
		if !hasLead(id, sku.Leads) {
			t.Fatalf("id %q has none of the real leads %v", id, sku.Leads)
		}
		if !hasTrail(id, sku.Trails) {
			t.Fatalf("id %q has none of the real trails %v", id, sku.Trails)
		}
	}
}

func TestPlausibleRejects(t *testing.T) {
	p := Learn(tradequoteRows(t))
	good, _, _ := p.Record([]byte("seed"), "hint")
	clone := func() map[string]any {
		out := make(map[string]any, len(good))
		for k, v := range good {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		name string
		rec  map[string]any
	}{
		{"blank name", func() map[string]any { r := clone(); r["name"] = ""; return r }()},
		{"zero price", func() map[string]any { r := clone(); r["basePrice"] = 0.0; return r }()},
		{"out of range stock", func() map[string]any { r := clone(); r["stock"] = int64(1 << 20); return r }()},
		{"missing field", func() map[string]any { r := clone(); delete(r, "unit"); return r }()},
		{"extra field", func() map[string]any { r := clone(); r["colour"] = "red"; return r }()},
		{"wrong kind", func() map[string]any { r := clone(); r["basePrice"] = "9.99"; return r }()},
		{"too many decimals", func() map[string]any { r := clone(); r["basePrice"] = 9.9912; return r }()},
		{"fractional int", func() map[string]any { r := clone(); r["stock"] = 12.5; return r }()},
		{"test word", func() map[string]any { r := clone(); r["name"] = "Test Panel"; return r }()},
		{"telemetry word", func() map[string]any { r := clone(); r["name"] = "Telemetry Sensor"; return r }()},
		{"fake id", func() map[string]any { r := clone(); r["sku"] = "XX-99-Z"; return r }()},
	}
	for _, c := range cases {
		if err := p.Plausible(c.rec); err == nil {
			t.Fatalf("%s was accepted: %#v", c.name, c.rec)
		}
	}
}

func TestPlausibleRejectsRealID(t *testing.T) {
	rows := tradequoteRows(t)
	p := Learn(rows)
	real, _ := rows[0]["sku"].(string)
	rec, _, _ := p.Record([]byte("seed"), "hint")
	rec["sku"] = real
	if err := p.Plausible(rec); err == nil {
		t.Fatalf("a real id %q was accepted", real)
	}
}

func TestNamesReuseRealVocabulary(t *testing.T) {
	rows := tradequoteRows(t)
	p := Learn(rows)
	name, _ := p.Field("name")
	// Every word a made name uses must come from the real names of the same category, which is
	// the rule that keeps a name from reading as invented text.
	for i := range 200 {
		rec, _, _ := p.Record([]byte(fmt.Sprintf("s-%d", i)), "")
		cat, _ := rec["category"].(string)
		st, ok := name.Groups[cat]
		if !ok {
			t.Fatalf("record %d category %q has no name pool", i, cat)
		}
		words := map[string]bool{}
		for _, seg := range st.Segs {
			for _, w := range seg.Words {
				words[w] = true
			}
		}
		got, _ := rec["name"].(string)
		if got == "" {
			t.Fatalf("record %d has no name", i)
		}
		for _, seg := range strings.Split(got, st.Sep) {
			for _, tok := range valueWords(seg) {
				if !words[tok] {
					t.Fatalf("name %q uses %q, which no real name of %q uses", got, tok, cat)
				}
			}
		}
	}
}

func TestLearnHandlesNestedAndLists(t *testing.T) {
	rows := []map[string]any{
		{"id": "A-100", "tags": []any{"alpha", "beta"}, "meta": map[string]any{"colour": "grey", "count": 2}},
		{"id": "A-101", "tags": []any{"gamma"}, "meta": map[string]any{"colour": "blue", "count": 4}},
		{"id": "A-102", "tags": []any{}, "meta": map[string]any{"colour": "grey", "count": 3}},
	}
	p := Learn(rows)
	if len(p.Fields) != 3 {
		t.Fatalf("fields %+v", p.Fields)
	}
	for i := range 20 {
		rec, idKey, _ := p.Record([]byte(fmt.Sprintf("s-%d", i)), "")
		if idKey != "id" {
			t.Fatalf("id key %q", idKey)
		}
		if err := p.Plausible(rec); err != nil {
			t.Fatalf("record %d: %v (%#v)", i, err, rec)
		}
	}
}

func TestEmptyProfile(t *testing.T) {
	p := Learn(nil)
	rec, idKey, idVal := p.Record([]byte("seed"), "hint")
	if len(rec) != 0 || idKey != "" || idVal != "" {
		t.Fatalf("empty profile gave %#v %q %q", rec, idKey, idVal)
	}
	if err := p.Plausible(rec); err == nil {
		t.Fatal("empty profile accepted a record")
	}
}

func TestForbiddenWordsInProfileValues(t *testing.T) {
	// A real row containing a forbidden word is a real row; a made one must never add one.
	rows := []map[string]any{
		{"id": "B-1", "name": "Oak Beam", "unit": "each"},
		{"id": "B-2", "name": "Pine Beam", "unit": "each"},
	}
	p := Learn(rows)
	for i := range 50 {
		rec, _, _ := p.Record([]byte(fmt.Sprintf("s-%d", i)), "")
		for _, v := range rec {
			s, ok := v.(string)
			if !ok {
				continue
			}
			if w := forbiddenWord(s); w != "" {
				t.Fatalf("record %d value %q contains %q", i, s, w)
			}
		}
	}
}

func TestRecordJSONRoundTrip(t *testing.T) {
	p := Learn(tradequoteRows(t))
	rec, idKey, idVal := p.Record([]byte("seed"), "hint")
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back[idKey] != idVal {
		t.Fatalf("id changed in round trip: %v -> %v", idVal, back[idKey])
	}
	if strings.Contains(string(raw), "null") {
		t.Fatalf("record has a null: %s", raw)
	}
	if err := p.Plausible(back); err != nil {
		t.Fatalf("round-tripped record: %v", err)
	}
}

// An id column that follows no literal format still has a shape, and a made id has to be inside it.
// A column of uuids beside an id of "id-4128" is the tell that gets a decoy row dropped.
func TestIdentityShapes(t *testing.T) {
	cases := []struct {
		name  string
		rows  []map[string]any
		key   string
		shape string
		check func(string) bool
	}{
		{
			name: "uuid v4",
			rows: []map[string]any{
				{"id": "9f8c2b1e-4a7d-4c3e-8f21-5b6c7d8e9f01", "n": 1},
				{"id": "1a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d", "n": 2},
				{"id": "0f1e2d3c-4b5a-4f6e-8d7c-1b2a3f4e5d6c", "n": 3},
			},
			key: "id", shape: idUUID, check: isUUID,
		},
		{
			name: "lowercase hex",
			rows: []map[string]any{
				{"id": "a1b2c3d4e5f6", "n": 1},
				{"id": "0f9e8d7c6b5a", "n": 2},
				{"id": "112233aabbcc", "n": 3},
			},
			key: "id", shape: idHex, check: isLowerHex,
		},
		{
			name: "plain digits",
			rows: []map[string]any{
				{"id": "48213", "n": 1},
				{"id": "90112", "n": 2},
				{"id": "30458", "n": 3},
			},
			key: "id", shape: idDigits, check: isDigitString,
		},
		{
			name: "slug",
			rows: []map[string]any{
				{"slug": "oak-wall-panel", "n": 1},
				{"slug": "pine-deck-board", "n": 2},
				{"slug": "cedar-fence-rail", "n": 3},
			},
			key: "slug", shape: idSlug, check: isSlug,
		},
	}
	for _, c := range cases {
		p := Learn(c.rows)
		f, ok := p.Field(c.key)
		if !ok || f.IDShape != c.shape {
			t.Fatalf("%s: shape = %q, want %q", c.name, f.IDShape, c.shape)
		}
		if p.IDKey() != c.key {
			t.Fatalf("%s: id key %q, want %q", c.name, p.IDKey(), c.key)
		}
		// Uniqueness across records is the caller's guarantee, through Clone + MarkUsed: that is
		// what a response does with the ids it has already served. The profile's own real ids are
		// never reused either way.
		seen := map[string]bool{}
		work := p.Clone()
		for i := range 20 {
			rec, key, id := work.Record([]byte(fmt.Sprintf("s-%d", i)), fmt.Sprintf("h-%d", i))
			if key != c.key || id == "" {
				t.Fatalf("%s: record %d has no id: %#v", c.name, i, rec)
			}
			if !c.check(id) {
				t.Fatalf("%s: id %q is outside the column's shape", c.name, id)
			}
			if seen[id] || p.Used[id] {
				t.Fatalf("%s: id %q repeated", c.name, id)
			}
			seen[id] = true
			work.MarkUsed(id)
			if err := p.Plausible(rec); err != nil {
				t.Fatalf("%s: %v (%#v)", c.name, err, rec)
			}
		}
	}
}

// A column whose ids have no shape this package can reproduce yields no record at all: the caller
// must not serve a row whose id belongs to no format.
func TestIdentityWithoutFormatIsDeclined(t *testing.T) {
	rows := []map[string]any{
		{"sku": "One Off Thing", "n": 1},
		{"sku": "Another Thing!", "n": 2},
		{"sku": "Third Thing?", "n": 3},
	}
	p := Learn(rows)
	rec, key, id := p.Record([]byte("s-1"), "h-1")
	if len(rec) != 0 || key != "" || id != "" {
		t.Fatalf("a formatless id column made a record: %#v %q %q", rec, key, id)
	}
	if k, v := p.MakeID([]byte("s-1"), "h-1"); k != "" || v != "" {
		t.Fatalf("MakeID made %q=%q with no format", k, v)
	}
	if err := p.Plausible(map[string]any{"sku": "id-4128", "n": 1}); err == nil {
		t.Fatal("an id no format explains was accepted")
	}
}

// The identity rule applies to the IDKey field whatever JSON kind its column decodes as: a digit id
// is a number on the wire and is still checked as the identity it is.
func TestIdentityCheckedWhateverTheKind(t *testing.T) {
	rows := []map[string]any{
		{"id": json.Number("48213"), "n": 1},
		{"id": json.Number("90112"), "n": 2},
		{"id": json.Number("30458"), "n": 3},
	}
	p := Learn(rows)
	if p.IDKey() != "id" {
		t.Fatalf("id key %q, want id", p.IDKey())
	}
	rec, key, id := p.Record([]byte("s-1"), "h-1")
	if key != "id" || id == "" {
		t.Fatalf("no id: %#v", rec)
	}
	if _, isNum := rec["id"].(int64); !isNum {
		t.Fatalf("id %#v is not a number, but the column decodes as numbers", rec["id"])
	}
	if err := p.Plausible(rec); err != nil {
		t.Fatalf("%v (%#v)", err, rec)
	}
	// An id outside the column's shape is rejected on the identity field, not on the number range.
	bad := map[string]any{"id": int64(7), "n": int64(2)}
	if err := p.Plausible(bad); err == nil {
		t.Fatal("an id of the wrong length was accepted")
	}
}

// A row must not carry a word that reads as test data, in any number: "samples" and "mocks" are the
// same tell as "sample" and "mock".
func TestForbiddenWordVariants(t *testing.T) {
	for _, word := range []string{
		"samples", "tests", "marks", "decoys", "traces", "examples", "mock", "mocks",
		"fixtures", "placeholders", "dummies", "markers", "beacons",
	} {
		if got := forbiddenWord("A " + word + " Row"); got == "" {
			t.Fatalf("%q is not caught", word)
		}
	}
}
