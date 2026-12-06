package tripwire

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// Canary is one mark planted for a deployment: a value shaped like the app's
// own naming, where the patch (or Perimeter) puts it, and when it was made.
type Canary struct {
	Value   string    `json:"value"`
	Kind    string    `json:"kind"`  // function | field | endpoint | sku
	Where   string    `json:"where"` // suggested file or route
	Created time.Time `json:"created"`
}

// Generate makes n canaries for app. The names read like the app's own code:
// when app.Root holds a folder, the identifiers, route paths and SKU prefixes
// come from that source, otherwise from the app's name. Values are ASCII and
// include a version-like suffix and a random part, so they are unique-looking
// enough that finding one in a clone is evidence rather than coincidence.
//
// Generate is pure: it neither reads the store nor writes the app. Callers
// persist the result (the core's generate route replaces the stored set).
func Generate(app store.App, n int) []Canary {
	if n <= 0 {
		return []Canary{}
	}
	return generateFrom(inspectApp(app), n, time.Now())
}

// List returns the stored active canaries for an app, oldest first.
func List(ctx context.Context, st *store.Store, appID int64) ([]Canary, error) {
	rows, err := st.ListCanaries(ctx, appID)
	if err != nil {
		return nil, err
	}
	return fromStore(rows), nil
}

// ListForDecode returns every canary the app ever held, retired ones included.
// Decode uses it so a mark planted before Regenerate still names its session.
func ListForDecode(ctx context.Context, st *store.Store, appID int64) ([]Canary, error) {
	rows, err := st.ListCanariesForDecode(ctx, appID)
	if err != nil {
		return nil, err
	}
	return fromStore(rows), nil
}

// fromStore converts the storage shape to the package's.
func fromStore(rows []store.Canary) []Canary {
	out := make([]Canary, 0, len(rows))
	for _, c := range rows {
		out = append(out, Canary{Value: c.Value, Kind: c.Kind, Where: c.Where, Created: c.Created})
	}
	return out
}

// toStore converts the package's shape to the storage one.
func toStore(cans []Canary) []store.Canary {
	rows := make([]store.Canary, 0, len(cans))
	for _, c := range cans {
		rows = append(rows, store.Canary{Value: c.Value, Kind: c.Kind, Where: c.Where, Created: c.Created})
	}
	return rows
}

// SaveCanaries replaces appID's active canary set with cans. The set it
// replaces is retired in the store, not deleted: its marks stay decodable.
func SaveCanaries(ctx context.Context, st *store.Store, appID int64, cans []Canary) error {
	return st.SaveCanaries(ctx, appID, toStore(cans))
}

// ForMaze orders canary values the way maze.DraftFromTemplates reads them: the
// endpoint decoy takes the first, the page the second and the row the third.
// A row is a product record, so the value it carries has to be a SKU: an
// endpoint path in a price row would read as a mistake, not a mark.
func ForMaze(cans []Canary) []string {
	byK := map[string][]string{}
	for _, c := range cans {
		byK[c.Kind] = append(byK[c.Kind], c.Value)
	}
	take := func(kind string) (string, bool) {
		if len(byK[kind]) == 0 {
			return "", false
		}
		v := byK[kind][0]
		byK[kind] = byK[kind][1:]
		return v, true
	}
	var out []string
	for _, kind := range []string{"endpoint", "function", "sku"} {
		if v, ok := take(kind); ok {
			out = append(out, v)
		}
	}
	// Anything left (a second field, a second SKU) still travels, but after the
	// three slots the templates read.
	for _, kind := range canaryKinds {
		out = append(out, byK[kind]...)
	}
	return out
}

// LedgerPath is where Perimeter writes its watermark ledger: $PERIMETER_TRIPWIRE_LEDGER,
// else ~/.local/share/sentinel/tripwire-ledger.jsonl. The core reads the same
// file Perimeter writes, resolved the same way, so the two never disagree.
//
// Perimeter also honours a YAML `tripwire.ledger` value, but the core cannot read
// Perimeter's config. A YAML-only override therefore leaves the core on the
// default path; set PERIMETER_TRIPWIRE_LEDGER too (the same value) to keep both
// processes on one ledger.
func LedgerPath() string {
	if p := strings.TrimSpace(os.Getenv("PERIMETER_TRIPWIRE_LEDGER")); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "share", "sentinel", "tripwire-ledger.jsonl")
	}
	return ""
}

// Values returns just the canary strings, the form Witness and Maze take.
func Values(cans []Canary) []string {
	out := make([]string, 0, len(cans))
	for _, c := range cans {
		out = append(out, c.Value)
	}
	return out
}

// Ensure returns the app's stored canaries, generating and storing a set of at
// least min when it has fewer. It is what the routes use: a first run invents
// marks, and a later run reuses them so a Witness bundle and a Maze draft name
// the same values. The whole check-and-replace runs in one store transaction,
// so two concurrent first runs cannot overwrite each other.
func Ensure(ctx context.Context, st *store.Store, app store.App, min int) ([]Canary, error) {
	rows, err := st.EnsureCanaries(ctx, app.ID, min, func() []store.Canary {
		return toStore(Generate(app, atLeastFullSet(min)))
	})
	if err != nil {
		return nil, err
	}
	return fromStore(rows), nil
}

// DefaultCount is how many canaries a deployment gets: six is one per kind plus
// a second SKU and endpoint, the smallest useful set for Witness and Maze.
const DefaultCount = 6

// atLeastFullSet returns n, but never fewer than a full set.
func atLeastFullSet(n int) int {
	if n < DefaultCount {
		return DefaultCount
	}
	return n
}

// canaryKinds is the rotation Generate follows, so a set always has every shape
// the patch and Perimeter plant.
var canaryKinds = []string{"function", "field", "endpoint", "sku"}

// generateFrom is the whole generator: naming vocabulary in, marks out.
func generateFrom(v vocab, n int, now time.Time) []Canary {
	now = now.UTC().Truncate(time.Second)
	rng := newRNG()
	out := make([]Canary, 0, n)
	for i := range n {
		kind := canaryKinds[i%len(canaryKinds)]
		var value, where string
		switch kind {
		case "function":
			value = v.functionName(rng, i)
			where = v.helper
		case "field":
			value = v.fieldName(rng, i)
			where = v.fields
		case "endpoint":
			value = v.endpointName(rng, i)
			where = v.endpointWhere
		default:
			value = v.skuName(rng, i)
			where = v.skuWhere
		}
		out = append(out, Canary{Value: value, Kind: kind, Where: where, Created: now})
	}
	return out
}

// errNoCanaries is the answer when a patch is asked for an app with no marks:
// a plant with nothing to plant is a bug in the caller, not an empty patch.
var errNoCanaries = fmt.Errorf("tripwire: no canaries for this app; generate them first")
