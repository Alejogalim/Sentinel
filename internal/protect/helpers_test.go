package protect

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// copyDir copies a fixture tree into dst, so a test that applies a patch never
// writes into testdata/.
func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(src, p)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		body, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(target, body, 0o644)
	})
}

// fixedNowTime is fixedNow in the shared shape the plan tests use.
func fixedNowTime() time.Time { return fixedNow() }

// canarySet is a fixed Tripwire mark set: the shapes generation produces, one per
// kind, so a test can name what the patch writes.
func canarySet() []tripwire.Canary {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	return []tripwire.Canary{
		{Value: "ledgerAliasV7", Kind: "function", Where: "api/main.go", Created: now},
		{Value: "tenantCursor9", Kind: "field", Where: "api/main.go", Created: now},
		{Value: "/api/_v7/materials", Kind: "endpoint", Where: "api/main.go", Created: now},
		{Value: "TQ-8841-Q", Kind: "sku", Where: "api/main.go", Created: now},
	}
}

// draftTrapFor drafts one decoy the mux test can look for: templates, pinned
// rotation, a mark whose value is the string the test asserts on.
func draftTrapFor(t *testing.T, app App, prefix string) TrapFile {
	t.Helper()
	tf, problems, err := DraftTrap(context.Background(), nil, app,
		Settings{TrapPrefix: prefix}, []string{"trapDecoyMark", "secondMark"}, fixedNowTime())
	if err != nil {
		t.Fatalf("DraftTrap: %v", err)
	}
	for _, p := range problems {
		if p.Severity == "block" {
			t.Fatalf("DraftTrap blocked: %s", p.Detail)
		}
	}
	return tf
}
