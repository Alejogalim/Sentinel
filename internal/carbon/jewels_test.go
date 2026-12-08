package carbon

import (
	"reflect"
	"strings"
	"testing"
)

func TestJewelFindsClientPricing(t *testing.T) {
	root := "testdata/scan/tradequote"
	p := Detect(root)
	jewels := FindCrownJewels(root, p)
	if len(jewels) == 0 {
		t.Fatal("FindCrownJewels found nothing in a tree whose pricing ships to the browser")
	}
	if len(jewels) > 20 {
		t.Fatalf("FindCrownJewels returned %d entries, cap is 20", len(jewels))
	}
	first := jewels[0]
	if first.File != "web/src/lib/pricing.ts" {
		t.Errorf("top jewel = %s:%d %s, want the client pricing module", first.File, first.Line, first.Name)
	}
	if !first.Client {
		t.Errorf("top jewel %s is marked server-side; pricing.ts ships in the bundle", first.File)
	}
	if first.Line < 1 {
		t.Errorf("top jewel has no line: %+v", first)
	}
	if strings.TrimSpace(first.Why) == "" || !strings.HasSuffix(first.Why, ".") {
		t.Errorf("jewel why is not one plain sentence: %q", first.Why)
	}
	seen := map[string]bool{}
	hasServer := false
	for _, j := range jewels {
		key := j.File + ":" + jewelTestItoa(j.Line) + ":" + j.Name
		if seen[key] {
			t.Errorf("duplicate jewel %s", key)
		}
		seen[key] = true
		if !j.Client {
			hasServer = true
		}
		if j.File == "" || j.Name == "" || j.Why == "" {
			t.Errorf("incomplete jewel %+v", j)
		}
	}
	if !hasServer {
		t.Error("no server-side jewel found; the Go copy of the pricing rules should be listed too")
	}
}

func TestJewelIsDeterministic(t *testing.T) {
	root := "testdata/scan/tradequote"
	p := Detect(root)
	a := FindCrownJewels(root, p)
	b := FindCrownJewels(root, p)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("FindCrownJewels is not deterministic for the same tree")
	}
}

func TestJewelCapsAndSkipsDependencies(t *testing.T) {
	root := t.TempDir()
	scanTestWriteFile(t, root, "package.json", `{"name":"wide","dependencies":{"vite":"^7"},"scripts":{"build":"vite build"}}`)
	scanTestWriteFile(t, root, "src/main.ts", `console.log("app")`)
	for i := range 30 {
		scanTestWriteFile(t, root, "src/lib/pricing"+jewelTestItoa(i)+".ts", `export function quotePrice`+jewelTestItoa(i)+`(basePrice: number, qty: number): number {
  const total = basePrice * qty
  return Math.round(total * 100) / 100
}`)
	}
	scanTestWriteFile(t, root, "node_modules/evil/pricing.js", `export function quotePrice(basePrice, qty) { return basePrice * qty }`)
	scanTestWriteFile(t, root, "dist/assets/app.js", `function quotePrice(basePrice, qty) { return basePrice * qty }`)

	jewels := FindCrownJewels(root, Detect(root))
	if len(jewels) != 20 {
		t.Fatalf("FindCrownJewels returned %d entries, want the cap of 20", len(jewels))
	}
	for _, j := range jewels {
		if strings.HasPrefix(j.File, "node_modules/") || strings.HasPrefix(j.File, "dist/") {
			t.Errorf("jewel points into dependencies or build output: %s", j.File)
		}
		if !j.Client {
			t.Errorf("jewel %s is not marked client-side, but it lives in src/", j.File)
		}
	}
}

// itoaTest is this file's integer formatting helper; the package keeps helpers
// prefixed by area so parallel builders never collide.
func jewelTestItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
