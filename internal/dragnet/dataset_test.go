package dragnet

import (
	"fmt"
	"strings"
	"testing"
)

// bigRecords returns a JS module exporting n uniform records, about 60 bytes each.
func bigRecords(n int) string {
	var b strings.Builder
	b.WriteString("export const rows = [\n")
	for i := range n {
		fmt.Fprintf(&b, "  { id: %d, name: \"item-%d\", region: \"eu-west\", score: 45 },\n", i, i)
	}
	b.WriteString("]\n")
	return b.String()
}

func TestDatasetEmbeddedFires(t *testing.T) {
	text := bigRecords(2000)
	if len(text) < datasetMinBytes {
		t.Fatalf("fixture too small: %d bytes", len(text))
	}
	fs := analyzeFile("src/data/rows.ts", text, KindCode, wireLoc)
	got := ruleWith(fs, "dataset.")
	if len(got) != 1 || got[0] != "dataset.embedded" {
		t.Fatalf("want one dataset.embedded finding, got %v", got)
	}
	for _, f := range fs {
		if f.Rule == "dataset.embedded" && f.Severity != Medium {
			t.Fatalf("2000 records should be Medium, got %v", f.Severity)
		}
	}
}

func TestDatasetEmbeddedNegatives(t *testing.T) {
	var mixed strings.Builder
	mixed.WriteString("export const rows = [\n")
	for i := range 2000 {
		if i%2 == 0 {
			fmt.Fprintf(&mixed, "  { id: %d, name: \"a\", region: \"eu\" },\n", i)
		} else {
			fmt.Fprintf(&mixed, "  { sku: %d, label: \"b\", weight: 2.5, tags: [] },\n", i)
		}
	}
	mixed.WriteString("]\n")

	var nums strings.Builder
	nums.WriteString("export const xs = [\n")
	for i := range 30000 {
		fmt.Fprintf(&nums, "  %d,\n", i)
	}
	nums.WriteString("]\n")

	var geo strings.Builder
	geo.WriteString("{\"type\":\"FeatureCollection\",\"features\":[")
	for i := range 3000 {
		if i > 0 {
			geo.WriteString(",")
		}
		fmt.Fprintf(&geo, "{\"id\":%d,\"name\":\"x\",\"score\":4}", i)
	}
	geo.WriteString("]}")

	cases := map[string]struct {
		rel, text string
	}{
		// Under 100 KiB: a small table is not a dataset finding.
		"small table": {"src/data/rows.ts", bigRecords(50)},
		// No single key shape covers 90% of the records.
		"mixed shapes": {"src/data/rows.ts", mixed.String()},
		// Numbers, not records.
		"number array": {"src/data/xs.ts", nums.String()},
		// Test fixtures and locale copy are out of scope.
		"test fixture": {"src/data/rows.test.ts", bigRecords(2000)},
		"locale file":  {"public/locales/rows.json", bigRecords(2000)},
		// GeoJSON is map data, not a dataset to hide.
		"geojson": {"src/data/map.json", geo.String()},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fs := analyzeFile(c.rel, c.text, KindCode, wireLoc)
			if got := ruleWith(fs, "dataset."); len(got) != 0 {
				t.Fatalf("want no dataset finding, got %v", got)
			}
		})
	}
}

func TestObjectKeysTopLevelOnly(t *testing.T) {
	got := objectKeys(`{ id: 1, meta: { inner: 2 }, "name": 'x', tags: [ { deep: 3 } ] }`)
	if got != "id,meta,name,tags" {
		t.Fatalf("objectKeys = %q, want %q", got, "id,meta,name,tags")
	}
}
