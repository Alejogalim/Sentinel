package tripwire

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/store"
)

// DataDir follows the store's convention: $SENTINEL_DATA_DIR when set,
// otherwise the directory the database lives in.
func DataDir() string {
	if d := strings.TrimSpace(os.Getenv("SENTINEL_DATA_DIR")); d != "" {
		return d
	}
	return filepath.Dir(store.DefaultPath())
}

// PerimeterDir is where the core keeps a synced copy of each remote gateway's
// watermark ledger: <data dir>/perimeter/<target id>/ledger.jsonl.
func PerimeterDir() string {
	return filepath.Join(DataDir(), "perimeter")
}

// LedgerPaths returns every watermark ledger this install can read: the local
// gateway's ledger first ($PERIMETER_TRIPWIRE_LEDGER or the default), then the
// copy synced from each remote Perimeter target, sorted by target id.
//
// One gateway per server means one ledger per server. A comparison or a decode
// that only read the local file would give a copy served by a remote gateway a
// clean bill of health, so callers use this list rather than LedgerPath alone.
func LedgerPaths() []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	add(LedgerPath())

	entries, err := os.ReadDir(PerimeterDir())
	if err != nil {
		return out
	}
	dirs := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	for _, name := range dirs {
		add(filepath.Join(PerimeterDir(), name, "ledger.jsonl"))
	}
	return out
}
