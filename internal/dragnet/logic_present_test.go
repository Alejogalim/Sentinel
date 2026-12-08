package dragnet

import (
	"os"
	"path/filepath"
	"testing"
)

// pricingArithmetic computes a quote: the discount and the tax-inclusive total.
const pricingArithmetic = `export function quote(subtotal: number, freight: number, rate: number) {
  const discount = subtotal * rate
  const total = (subtotal + freight) * 1.0825
  return { discount, total }
}
`

// writeLogicTree writes each file under a fresh root and returns the root.
func writeLogicTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestLogicStillPresentFollowsTheRulesRemoved(t *testing.T) {
	root := writeLogicTree(t, map[string]string{"src/lib/pricing.ts": pricingArithmetic})
	present, err := LogicStillPresent(root, "src/lib/pricing.ts")
	if err != nil || !present {
		t.Fatalf("with pricing arithmetic: present=%v err=%v, want true", present, err)
	}

	types := "export type Row = { id: string; label: string }\n"
	if err := os.WriteFile(filepath.Join(root, "src/lib/pricing.ts"), []byte(types), 0o644); err != nil {
		t.Fatal(err)
	}
	present, err = LogicStillPresent(root, "src/lib/pricing.ts")
	if err != nil || present {
		t.Fatalf("after reducing to types: present=%v err=%v, want false", present, err)
	}
}

func TestLogicStillPresentFalseWhenDeleted(t *testing.T) {
	root := writeLogicTree(t, map[string]string{"src/lib/pricing.ts": pricingArithmetic})
	if err := os.Remove(filepath.Join(root, "src/lib/pricing.ts")); err != nil {
		t.Fatal(err)
	}
	present, err := LogicStillPresent(root, "src/lib/pricing.ts")
	if err != nil || present {
		t.Fatalf("deleted file: present=%v err=%v, want false and no error", present, err)
	}
}

// Server code never reaches a browser, so a scan drops its logic findings and the
// same arithmetic there is not present in the client sense.
func TestLogicStillPresentFalseUnderServer(t *testing.T) {
	root := writeLogicTree(t, map[string]string{
		"src/lib/pricing.ts": pricingArithmetic,
		"server/pricing.ts":  pricingArithmetic,
	})
	client, err := LogicStillPresent(root, "src/lib/pricing.ts")
	if err != nil || !client {
		t.Fatalf("client control: present=%v err=%v, want true", client, err)
	}
	server, err := LogicStillPresent(root, "server/pricing.ts")
	if err != nil || server {
		t.Fatalf("server/pricing.ts: present=%v err=%v, want false", server, err)
	}
}
