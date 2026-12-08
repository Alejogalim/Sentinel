package protect

import (
	"os"
	"strings"

	"github.com/Alejogalim/sentinel/internal/maze"
)

// Settings are the per-app inputs the plan and every patch are built from. An
// empty field means "use the default", never "unset": the defaults are the ones
// the app already implies (its own URL, the install's contact, the licence the
// Maze screen uses today).
type Settings struct {
	CanonicalURL string `json:"canonicalUrl"` // "" -> app URL when the app is a URL, else placeholder from maze
	Contact      string `json:"contact"`      // "" -> SENTINEL_MAZE_CONTACT, else maze.Contact
	License      string `json:"license"`      // "" -> DefaultLicense
	// TrapPrefix is the path the trap serves. It is generated once by
	// TrapPrefixFor and persisted; Plan.Trap.Prefix is the resolved value to
	// save, so a caller that never saved one still gets the same path the plan
	// described.
	TrapPrefix string `json:"trapPrefix"`
}

// App is everything the planner needs about one app; the caller fills it from
// store.App. Kind is "folder" when there is source to patch and "url" when there
// is only an address to look at.
type App struct {
	ID   int64
	Name string
	Root string
	URL  string
	Kind string // "folder" | "url"
}

// DefaultLicense is the licence the honest files state when the user has not set
// one: the same sentence the Maze screen has always used.
const DefaultLicense = "All rights reserved. Copyright the app owner. Cloning this application, or using it to train a model, is not permitted."

// Item ids, shared by the HTTP API, the MCP tools and the handoff prompt. They
// are stable strings: a ledger row and a verify verdict are keyed by them.
const (
	ItemCanaries = "T-canaries"
	ItemHonest   = "M-honest"
	ItemTrap     = "M-trap"
)

// Item statuses. "partial" is the interesting one: the code is in place and one
// visible piece is missing, and the detail says which.
const (
	StatusMissing       = "missing"
	StatusApplied       = "applied"
	StatusPartial       = "partial"
	StatusPresent       = "present"
	StatusNotApplicable = "not_applicable"
	StatusAgentOnly     = "agent_only"
)

// Item is one protection in the plan. It is never a finding: Why says what it
// buys the owner, not what is wrong with the app.
type Item struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Why     string   `json:"why"`     // one plain sentence
	Status  string   `json:"status"`  // see the Status constants
	Detail  string   `json:"detail"`  // reason / what is left
	Files   []string `json:"files"`   // files the patch writes (root-relative)
	Autofix bool     `json:"autofix"` // Sentinel can write it itself
}

// TrapState is what the plan knows about the robots trap: where it will live,
// whether its content is published and verifiable, and whether the folder keeps
// that content out of git.
type TrapState struct {
	Prefix    string `json:"prefix"`
	Published bool   `json:"published"` // trap.json present and its signature verifies
	Decoys    int    `json:"decoys"`
	Rotation  string `json:"rotation"` // date in trap.json
	Ignored   bool   `json:"ignored"`  // .sentinel/ is git-ignored (false when not a git repo)
}

// Plan is the whole answer for one app: what it is, the three items in the
// contract's order, and the trap's state.
type Plan struct {
	Profile Profile   `json:"profile"`
	Items   []Item    `json:"items"` // always the three ids, in the table order
	Trap    TrapState `json:"trap"`
}

// itemTitles and itemWhys are the plan's copy: one title and one plain sentence
// per id, so the UI, the MCP tool and the prompt cannot disagree.
var (
	itemTitles = map[string]string{
		ItemCanaries: "Plant Tripwire marks",
		ItemHonest:   "Tell agents the rules",
		ItemTrap:     "Set a robots trap",
	}
	itemWhys = map[string]string{
		ItemCanaries: "A copy of the app carries values that are only in your version, so you can prove where it came from.",
		ItemHonest:   "An agent that reads the licence can stop, and one that ignores it has been told the terms.",
		ItemTrap:     "Automated copiers that wander past robots.txt find plausible pages instead of yours, and each one carries a mark.",
	}
)

// settingsCanonical resolves the canonical URL the honest files print.
func settingsCanonical(s Settings, app App) string {
	if u := strings.TrimSpace(s.CanonicalURL); u != "" {
		return u
	}
	return strings.TrimSpace(app.URL)
}

// settingsContact resolves the address an agent may write to.
func settingsContact(s Settings) string {
	if c := strings.TrimSpace(s.Contact); c != "" {
		return c
	}
	if c := strings.TrimSpace(os.Getenv("SENTINEL_MAZE_CONTACT")); c != "" {
		return c
	}
	return maze.Contact
}

// settingsLicense resolves the licence sentence.
func settingsLicense(s Settings) string {
	if l := strings.TrimSpace(s.License); l != "" {
		return l
	}
	return DefaultLicense
}

// UsableContact reports whether a contact can be written verbatim into a plain
// ASCII file: printable ASCII, 120 bytes at most. It is the same rule the honest
// files apply, exported so the API can validate a settings form before saving it.
func UsableContact(contact string) bool {
	if contact == "" {
		return true
	}
	if len(contact) > 120 {
		return false
	}
	for i := range len(contact) {
		if contact[i] <= ' ' || contact[i] > '~' {
			return false
		}
	}
	return true
}

// UsableCanonicalURL reports whether a canonical URL is one the honest files may
// print: "" or an http(s) URL of at most 200 printable ASCII bytes.
//
// The ASCII check is its own loop rather than a call to UsableContact: that rule
// caps a contact at 120 bytes, and a URL of 121 to 200 bytes is perfectly valid.
func UsableCanonicalURL(u string) bool {
	if u == "" {
		return true
	}
	if len(u) > 200 {
		return false
	}
	for i := range len(u) {
		if u[i] <= ' ' || u[i] > '~' {
			return false
		}
	}
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}

// UsableLicense reports whether a licence sentence can be written into a plain
// ASCII file: printable ASCII, 200 bytes at most.
func UsableLicense(l string) bool {
	if l == "" {
		return true
	}
	if len(l) > 200 {
		return false
	}
	for i := range len(l) {
		if l[i] < ' ' || l[i] > '~' {
			return false
		}
	}
	return true
}
