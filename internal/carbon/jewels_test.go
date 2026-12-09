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

func TestJewelTypesOnlyFileIsNeverAJewel(t *testing.T) {
	root := t.TempDir()
	scanTestWriteFile(t, root, "package.json", `{"name":"typed","dependencies":{"vite":"^7"},"scripts":{"build":"vite build"}}`)
	scanTestWriteFile(t, root, "src/lib/types.ts", `// Shared data shapes for the catalogue and quotes. Prices and pricing rules are
// computed by the server; the browser only displays totals.

export type Region = { id: string; name: string }

export type Material = {
  sku: string
  basePrice: number
  discount: number
  total: number
}

export interface Quote {
  listPrice: number
  unitPrice: number
  taxRate: number
}

export enum Tier {
  Free = "free",
  Pro = "pro",
}

export const DEFAULT_TAX_RATE = 0.2
`)
	scanTestWriteFile(t, root, "src/lib/pricing.ts", `export function priceLine(basePrice: number, qty: number): number {
  const total = basePrice * qty
  return Math.round(total * 100) / 100
}
`)
	jewels := FindCrownJewels(root, Detect(root))
	if len(jewels) == 0 {
		t.Fatal("no jewel found in a tree whose pricing ships to the browser")
	}
	foundPricing := false
	for _, j := range jewels {
		if j.File == "src/lib/types.ts" {
			t.Errorf("types-only module ranked as a crown jewel: %+v", j)
		}
		if j.File == "src/lib/pricing.ts" {
			foundPricing = true
		}
	}
	if !foundPricing {
		t.Errorf("the real pricing function was not listed: %+v", jewels)
	}
}

func TestJewelGoTypeOnlyFileIsNeverAJewel(t *testing.T) {
	root := t.TempDir()
	scanTestWriteFile(t, root, "go.mod", "module example.com/app\n\ngo 1.24\n")
	scanTestWriteFile(t, root, "api/types.go", `package api

// Quote is the shape the browser gets; pricing runs on the server.
type Quote struct {
	ID        int
	ListPrice int
	Discount  int
	Total     int
}

type PricingTable struct {
	Rates map[int]float64
}

const DefaultTaxRate = 0.2
`)
	scanTestWriteFile(t, root, "api/pricing.go", `package api

func PriceQuote(basePrice int, qty int) int {
	total := basePrice * qty
	return total
}
`)
	jewels := FindCrownJewels(root, Detect(root))
	if len(jewels) == 0 {
		t.Fatal("no jewel found in a tree with real server pricing logic")
	}
	for _, j := range jewels {
		if j.File == "api/types.go" {
			t.Errorf("types-only Go file ranked as a crown jewel: %+v", j)
		}
	}
}

// jewelTestWrapperAPI is a client data layer whose quote functions only call
// the server: the pricing rules moved behind the API, so nothing here decides
// a price.
const jewelTestWrapperAPI = `export type Quote = { id: string; total: number }

type Line = { sku: string; qty: number }

async function get<T>(path: string): Promise<T> {
  const res = await fetch(base + path)
  if (!res.ok) throw new Error('request failed')
  return res.json() as Promise<T>
}

async function post<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error('request failed')
  return res.json() as Promise<T>
}

export function listQuotes() {
  return get<Quote[]>('/api/quotes')
}

export function getQuote(id: string) {
  return get<Quote>(` + "`" + `/api/quotes/${id}` + "`" + `)
}

export function previewQuote(input: { region: string; items: Line[] }): Promise<Quote> {
  return post<Quote>('/api/quotes/preview', input)
}

export async function createQuote(input: {
  customer: string
  items: Line[]
}): Promise<Quote> {
  const res = await fetch('/api/quotes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }))
    throw new Error(body.error ?? 'could not create quote')
  }
  return res.json() as Promise<Quote>
}

// An expression-bodied arrow forwards just the same, without a return.
export const quoteCount = () => get<number>('/api/quotes/count')
`

func TestJewelFetchWrapperIsNotAJewel(t *testing.T) {
	root := t.TempDir()
	scanTestWriteFile(t, root, "package.json", `{"name":"wrapped","dependencies":{"react":"^19","vite":"^7"},"scripts":{"build":"vite build"}}`)
	scanTestWriteFile(t, root, "src/api.ts", jewelTestWrapperAPI)

	jewels := FindCrownJewels(root, Detect(root))
	for _, j := range jewels {
		if j.File != "src/api.ts" {
			continue
		}
		t.Errorf("request wrapper ranked as a crown jewel: %+v", j)
		if j.Client {
			t.Errorf("wrapper %s is marked client-side, so the plan would tell the owner to move it", j.Name)
		}
	}
	for _, j := range jewels {
		if j.Client {
			t.Errorf("client jewel %s:%d %s: only endpoint wrappers ship in this tree", j.File, j.Line, j.Name)
		}
	}
}

func TestJewelPricingBesideFetchWrapperIsStillAJewel(t *testing.T) {
	root := t.TempDir()
	scanTestWriteFile(t, root, "package.json", `{"name":"wrapped","dependencies":{"react":"^19","vite":"^7"},"scripts":{"build":"vite build"}}`)
	scanTestWriteFile(t, root, "src/api.ts", jewelTestWrapperAPI)
	scanTestWriteFile(t, root, "src/lib/pricing.ts", `export function lineTotal(basePrice: number, qty: number): number {
  const subtotal = basePrice * qty
  if (qty >= 100) return Math.round(subtotal * 0.93 * 100) / 100
  return Math.round(subtotal * 100) / 100
}
`)
	jewels := FindCrownJewels(root, Detect(root))
	found := false
	for _, j := range jewels {
		if j.File == "src/api.ts" {
			t.Errorf("request wrapper ranked as a crown jewel: %+v", j)
		}
		if j.File == "src/lib/pricing.ts" && j.Name == "lineTotal" {
			found = true
			if !j.Client {
				t.Errorf("lineTotal is not marked client-side, but pricing.ts ships in the bundle: %+v", j)
			}
		}
	}
	if !found {
		t.Errorf("real pricing next to a fetch wrapper was not listed: %+v", jewels)
	}
}
