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

// Canary is one mark for a deployment: a value shaped like the app's own text,
// data or code, where it goes, and how it got there.
//
// Where is the bare file the patch edits (or the wire, for an app with no
// source); Placement is the sentence a person reads, naming the file and the
// spot inside it. Origin records whether a model proposed the mark ("ai") or a
// template made it ("template"), and Status is what the last Check found:
// "new", "in_source", "shipped", "live" or "missing".
type Canary struct {
	Value     string     `json:"value"`
	Kind      string     `json:"kind"` // one of the kinds in markKinds
	Where     string     `json:"where"`
	Created   time.Time  `json:"created"`
	Placement string     `json:"placement"`
	Origin    string     `json:"origin"`
	Status    string     `json:"status"`
	Checked   *time.Time `json:"checked,omitempty"`
	// Body is the record a `record` mark plants, as compact JSON: the object
	// that goes into the app's own data file, with Value as its id. It is empty
	// for every other kind.
	Body string `json:"body,omitempty"`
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
		out = append(out, Canary{
			Value:     c.Value,
			Kind:      c.Kind,
			Where:     c.Where,
			Created:   c.Created,
			Placement: c.Placement,
			Origin:    c.Origin,
			Status:    c.Status,
			Checked:   c.Checked,
			Body:      c.Body,
		})
	}
	return out
}

// toStore converts the package's shape to the storage one.
func toStore(cans []Canary) []store.Canary {
	rows := make([]store.Canary, 0, len(cans))
	for _, c := range cans {
		rows = append(rows, store.Canary{
			Value:     c.Value,
			Kind:      c.Kind,
			Where:     c.Where,
			Created:   c.Created,
			Placement: c.Placement,
			Origin:    c.Origin,
			Status:    c.Status,
			Checked:   c.Checked,
			Body:      c.Body,
		})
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
	// Anything left (a second field, a second SKU, an app-visible mark) still
	// travels, but after the three slots the templates read. The order is the
	// package's own kind list, so two runs over one set agree.
	for _, kind := range markKinds {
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
	rows, err := st.EnsureCanaries(ctx, app.ID, min, func(existing []string) []store.Canary {
		return toStore(GenerateAvoiding(app, atLeastFullSet(min), existing))
	})
	if err != nil {
		return nil, err
	}
	return fromStore(rows), nil
}

// DefaultCount is how many marks a deployment gets: fifteen, in the mix the v3
// contract sets. Four of them are whole catalogue records, which is the mark a
// clone cannot drop because the page it renders needs the row; the rest are the
// visible sentences, displayed values, the storage key and style name a
// render-and-rebuild copy keeps, closing with the code kinds and decoy route
// Perimeter and Maze use. See docs/archive/superpowers/specs/2026-12-08-tripwire-v3-design.md.
const DefaultCount = 15

// canaryKinds is the order a set is generated in. It is the package's kind
// list; kept as a variable because other code in this package reads it as the
// rotation order, and because a set always has every shape the app can carry.
var canaryKinds = markKinds

// atLeastFullSet returns n, but never fewer than a full set.
func atLeastFullSet(n int) int {
	if n < DefaultCount {
		return DefaultCount
	}
	return n
}

// errNoCanaries is the answer when a patch is asked for an app with no marks:
// a plant with nothing to plant is a bug in the caller, not an empty patch.
var errNoCanaries = fmt.Errorf("tripwire: no canaries for this app; generate them first")
