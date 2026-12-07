package perimeter

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The config protect generates, loaded by LoadConfig and run as a gateway, stops the same
// 10-address rotation that TestCoverageStopsRotation measures on a hand-built budget.
func TestProtectGeneratedConfigStopsRotation(t *testing.T) {
	for _, k := range []string{"PERIMETER_LISTEN", "PERIMETER_UPSTREAM", "PERIMETER_ADMIN", "PERIMETER_MAZE", "PERIMETER_VOUCH_PUB", "PERIMETER_TRIPWIRE_LEDGER"} {
		t.Setenv(k, "")
	}
	t.Setenv("HOME", t.TempDir())
	upstream := coverageUpstream(t).URL
	out, err := GenerateConfig(GenOpts{Upstream: upstream})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	path := filepath.Join(t.TempDir(), "perimeter.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg.Tripwire.Ledger = "" // as testConfig: no ledger file in the tests

	g := testGateway(t, cfg, nil)
	got := make(map[string]struct{})
	page := 1
	for i := 0; i < 10; i++ {
		pageUntilRefused(t, g, fmt.Sprintf("198.51.100.%d:1234", 10+i), &page, got)
	}
	n := len(got)
	t.Logf("MEASURE: protect-generated config, 10-address rotation: %d of 2000 records", n)
	if n >= coverageCatalogue {
		t.Fatalf("rotation took %d of %d records under the protect-generated config, want fewer", n, coverageCatalogue)
	}
}
