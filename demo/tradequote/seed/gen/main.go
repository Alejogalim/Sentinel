// Command gen writes demo/tradequote/seed/materials.json.
//
//	cd demo/tradequote && go run ./seed/gen
//
// Deterministic: same seed -> same catalog, so the demo is stable and diffs
// stay readable. All brands and suppliers are invented; Tradequote is our app.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
)

type Region struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Multiplier float64 `json:"multiplier"`
	TaxRate    float64 `json:"taxRate"`
	Freight    float64 `json:"freight"`
}

type Material struct {
	SKU       string  `json:"sku"`
	Name      string  `json:"name"`
	Brand     string  `json:"brand"`
	Category  string  `json:"category"`
	Unit      string  `json:"unit"`
	BasePrice float64 `json:"basePrice"`
	Stock     int     `json:"stock"`
	LeadDays  int     `json:"leadDays"`
}

type Catalog struct {
	Generated string     `json:"generated"`
	Currency  string     `json:"currency"`
	Regions   []Region   `json:"regions"`
	Materials []Material `json:"materials"`
}

var regions = []Region{
	{ID: "west", Name: "West", Multiplier: 1.08, TaxRate: 0.0875, Freight: 145},
	{ID: "central", Name: "Central", Multiplier: 1.00, TaxRate: 0.0625, Freight: 95},
	{ID: "east", Name: "East", Multiplier: 1.05, TaxRate: 0.08, Freight: 120},
}

type family struct {
	category string
	unit     string
	brands   []string
	names    []string
	priceLo  float64
	priceHi  float64
	prefix   string
}

var families = []family{
	{"Tile", "sq ft", []string{"Basalt & Co", "Meridian Surfaces", "Quarry Works", "Corso Keramics"},
		[]string{"Seam Tile", "Field Tile", "Mosaic Sheet", "Paver", "Bullnose Trim", "Porcelain Slab", "Terrazzo Panel"},
		4.20, 38.00, "TL"},
	{"Stone", "sq ft", []string{"Basalt & Co", "Stonebrook", "Redstone Quarry", "Ashlar Group"},
		[]string{"Honed Slab", "Split Face Veneer", "Ledger Panel", "Ledge Stone", "Tumbled Travertine", "Bluestone Paver"},
		6.75, 74.00, "ST"},
	{"Lumber", "board ft", []string{"Timberline Mill", "Cedar & Salt", "Northwind Supply", "Ironwood Depot"},
		[]string{"Douglas Fir Beam", "SPF Stud", "Cedar Board", "LVL Header", "Plywood Sheathing", "Poplar Trim"},
		1.85, 26.00, "LB"},
	{"Drywall", "sheet", []string{"Northwind Supply", "Ironwood Depot", "Ashgrove Building"},
		[]string{"5/8 Type X", "1/2 Lightweight", "Moisture Board", "Cement Backer", "Shaft Liner"},
		9.40, 46.00, "DW"},
	{"Insulation", "sq ft", []string{"Ashgrove Building", "Brightwater Systems", "Northwind Supply"},
		[]string{"Mineral Wool Batt", "Closed Cell Spray", "Rigid Foam Panel", "Blown Ceiling Fill", "Acoustic Blanket"},
		0.95, 8.60, "IN"},
	{"Roofing", "square", []string{"Brightwater Systems", "Kestrel Materials", "Vulcan Roofing"},
		[]string{"Architectural Shingle", "Standing Seam Panel", "TPO Membrane", "Underlayment Roll", "Ridge Vent"},
		58.00, 640.00, "RF"},
	{"Concrete", "cu yd", []string{"Vulcan Concrete", "Meridian Surfaces", "Redstone Quarry"},
		[]string{"Ready Mix 4000 PSI", "Fiber Reinforced Mix", "Rapid Set Patch", "Self Leveling Topping", "Footing Mix"},
		132.00, 310.00, "CN"},
	{"Fixtures", "each", []string{"Harbor Line", "Copperfield Interiors", "Brightwater Systems"},
		[]string{"Undermount Sink", "Wall Mount Faucet", "Service Sink", "Floor Drain", "Towel Bar Set"},
		28.00, 890.00, "FX"},
	{"Hardware", "each", []string{"Ironwood Depot", "Kestrel Materials", "Copperfield Interiors"},
		[]string{"Heavy Strap Hinge", "Joist Hanger", "Structural Screw Box", "Concealed Slide Pair", "Door Closer"},
		1.20, 240.00, "HW"},
	{"Paint", "gallon", []string{"Copperfield Interiors", "Ashgrove Building", "Meridian Surfaces"},
		[]string{"Low Sheen Interior", "Exterior Elastomeric", "Primer Sealer", "Deck Stain", "Trim Enamel"},
		22.00, 96.00, "PT"},
	{"Flooring", "sq ft", []string{"Timberline Mill", "Corso Keramics", "Stonebrook", "Kestrel Materials"},
		[]string{"Engineered Oak Plank", "Luxury Vinyl Tile", "Woven Carpet", "Bamboo Plank", "Cork Underlayment"},
		1.45, 14.80, "FL"},
	{"Fencing", "linear ft", []string{"Cedar & Salt", "Timberline Mill", "Ironwood Depot"},
		[]string{"Cedar Privacy Panel", "Aluminum Picket Section", "Chain Link Kit", "Ornamental Steel Rail", "Gate Frame"},
		3.60, 88.00, "FN"},
	{"Lighting", "each", []string{"Brightwater Systems", "Harbor Line", "Vulcan Roofing"},
		[]string{"Recessed Downlight", "Linear Pendant", "Wall Sconce", "Bollard Light", "Emergency Exit Unit"},
		12.00, 465.00, "LT"},
	{"HVAC", "each", []string{"Brightwater Systems", "Northwind Supply", "Ashgrove Building"},
		[]string{"Duct Section", "Return Grille", "Mini Split Line Set", "Condensate Pump", "Flex Duct Run"},
		14.00, 1180.00, "HV"},
	{"Plumbing", "each", []string{"Harbor Line", "Ironwood Depot", "Copperfield Interiors"},
		[]string{"PEX Coil 100ft", "Cast Iron Fitting", "Water Heater Valve", "Backflow Preventer", "Floor Sink"},
		6.40, 520.00, "PL"},
	{"Electrical", "each", []string{"Vulcan Roofing", "Harbor Line", "Kestrel Materials"},
		[]string{"MC Cable 250ft", "Device Box", "AFCI Breaker", "Disconnect Switch", "Wire Nut Assortment"},
		2.90, 310.00, "EL"},
	{"Adhesives", "each", []string{"Corso Keramics", "Ashgrove Building", "Meridian Surfaces"},
		[]string{"Thin Set Mortar 50lb", "Grout Bag", "Construction Adhesive", "Sealant Tube", "Bonding Primer"},
		7.20, 62.00, "AD"},
	{"Sitework", "cu yd", []string{"Redstone Quarry", "Vulcan Concrete", "Quarry Works"},
		[]string{"Crushed Base", "Fill Sand", "Riprap", "Topsoil Screened", "Geotextile Roll"},
		18.00, 88.00, "SW"},
}

var modifiers = []string{
	"Classic", "Premier", "Signature", "Studio", "Pro", "Select", "Heritage",
	"Narrow", "Wide", "Heavy", "Light", "Matte", "Satin", "Textured",
	"Series 2", "Series 4", "Series 7", "Contract", "Reserve", "Coastal",
}

// Sizes are what makes a catalog look real: the same family ships in many
// dimensions, so the name space is combinations(modifier, base, size).
var sizes = []string{
	"12 in", "18 in", "24 in", "36 in", "48 in", "60 in",
	"1/2 in", "3/4 in", "1 in", "1-1/4 in",
	"24 x 48", "30 x 60", "4 x 8", "6 x 6",
	"2 ft", "4 ft", "8 ft", "10 ft",
}

type candidate struct {
	fam  family
	name string
}

// buildCandidates enumerates every (family, modifier, base, size) combination
// once. Sampling from a fixed pool keeps the run bounded and unique by
// construction, instead of rejecting duplicates forever.
func buildCandidates() []candidate {
	out := make([]candidate, 0, 16384)
	for _, f := range families {
		for _, mod := range modifiers {
			for _, base := range f.names {
				for _, sz := range sizes {
					out = append(out, candidate{f, mod + " " + base + " · " + sz})
				}
			}
		}
	}
	return out
}

func sku(prefix string, n int) string {
	// e.g. BM-7741-Q — letters/numbers look hand-assigned, not sequential.
	letters := "ABCDEFGHJKLMNPQRSTUVWXYZ"
	return fmt.Sprintf("%s-%04d-%c", prefix, n, letters[(n*7)%len(letters)])
}

func main() {
	out := flag.String("out", "seed/materials.json", "output file")
	target := flag.Int("n", 2000, "how many materials")
	seed := flag.Int64("seed", 20261205, "rng seed")
	flag.Parse()

	rng := rand.New(rand.NewSource(*seed))
	used := make(map[string]bool)
	materials := make([]Material, 0, *target)

	pool := buildCandidates()
	if *target > len(pool) {
		fmt.Fprintf(os.Stderr, "target %d exceeds %d candidates\n", *target, len(pool))
		os.Exit(1)
	}
	rng.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })

	for _, c := range pool {
		if len(materials) >= *target {
			break
		}
		f := c.fam
		s := sku(f.prefix, 1000+rng.Intn(8999)+len(materials))
		for used[s] {
			s = sku(f.prefix, 1000+rng.Intn(8999)+len(materials))
		}
		used[s] = true

		// Log-ish distribution: lots of cheap stock, a few expensive pieces.
		u := rng.Float64()
		price := f.priceLo + (f.priceHi-f.priceLo)*(u*u)

		materials = append(materials, Material{
			SKU:       s,
			Name:      c.name,
			Brand:     f.brands[rng.Intn(len(f.brands))],
			Category:  f.category,
			Unit:      f.unit,
			BasePrice: float64(int(price*100+0.5)) / 100,
			Stock:     rng.Intn(1400),
			LeadDays:  1 + rng.Intn(21),
		})
	}

	sort.Slice(materials, func(i, j int) bool { return materials[i].SKU < materials[j].SKU })

	cat := Catalog{
		Generated: "2026-12-05",
		Currency:  "USD",
		Regions:   regions,
		Materials: materials,
	}

	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cat); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d materials to %s\n", len(materials), *out)
}
