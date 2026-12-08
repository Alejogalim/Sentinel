package leakbench

import (
	"encoding/json"
	"os"
	"testing"
)

// TestVariantsRegistered keeps the code's variants and the pre-registered
// testdata/variants.json in lockstep: a variant added or re-split without a
// registry change fails here.
func TestVariantsRegistered(t *testing.T) {
	raw, err := os.ReadFile("testdata/variants.json")
	if err != nil {
		t.Fatal(err)
	}
	var reg []struct {
		ID    string `json:"id"`
		Tier  string `json:"tier"`
		Split string `json:"split"`
	}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatal(err)
	}
	registered := make(map[string]struct{ tier, split string }, len(reg))
	for _, r := range reg {
		registered[r.ID] = struct{ tier, split string }{r.Tier, r.Split}
	}
	all := allVariants()
	if len(all) != len(registered) {
		t.Fatalf("code has %d variants, registry has %d", len(all), len(registered))
	}
	for _, v := range all {
		r, ok := registered[v.ID]
		if !ok {
			t.Errorf("variant %s is not in testdata/variants.json", v.ID)
			continue
		}
		if r.tier != v.Tier || r.split != v.Split {
			t.Errorf("variant %s: code says tier=%s split=%s, registry says tier=%s split=%s",
				v.ID, v.Tier, v.Split, r.tier, r.split)
		}
	}
}
