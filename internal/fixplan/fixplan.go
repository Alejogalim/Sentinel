// Package fixplan turns what Sentinel found into an ordered list of fixes an
// agent can work through. It invents nothing: a risk is "unknown" because the
// change risk is not measured, and an instruction is the finding's own text.
package fixplan

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/protect"
)

// Schema names this plan format. Additions are allowed; removals bump the version.
const Schema = "sentinel.fixplan/v1"

// Plan is one ordered fix list for one app.
//
// Protections is additive and out of the fix list on purpose: Fortify's items are
// not findings. They carry no severity, take no priority, are never counted in
// Exposure, and are not cut by maxItems — an agent working them needs the whole
// set, not the worst ten. The schema stays v1 because nothing was removed.
type Plan struct {
	Schema      string         `json:"schema"`
	AppID       int64          `json:"appId"`
	Target      string         `json:"target"`
	GeneratedAt time.Time      `json:"generatedAt"`
	Items       []Item         `json:"items"`
	Protections []protect.Item `json:"protections"`
}

// Item is one fix: one leak or weakness, with where it is and how to prove it closed.
type Item struct {
	ItemID       string       `json:"itemId"`
	Source       string       `json:"source"`
	FindingIDs   []string     `json:"findingIds"`
	Fingerprint  string       `json:"fingerprint"`
	Title        string       `json:"title"`
	Severity     string       `json:"severity"`
	Category     string       `json:"category"`
	Confidence   string       `json:"confidence"`
	Locations    []Location   `json:"locations"`
	RootCause    string       `json:"rootCause"`
	Patch        Patch        `json:"patch"`
	Verification Verification `json:"verification"`
	Risk         Risk         `json:"risk"`
	Priority     int          `json:"priority"`
	Status       string       `json:"status"`
}

// Patch says what kind of change fixes the item. Shape is the category's
// change; Kind and TouchesFiles are set only when Dragnet can apply the fix
// itself, and Autofix says so.
type Patch struct {
	Shape        string   `json:"shape"`
	Kind         string   `json:"kind,omitempty"`
	Autofix      bool     `json:"autofix"`
	Instructions []string `json:"instructions"`
	TouchesFiles []string `json:"touchesFiles"`
}

// Verification is how the fix is proven: re-run verify_fix and expect closed.
type Verification struct {
	Tool     string `json:"tool"`
	Expected string `json:"expected"`
}

// Location is where the leak or weakness is, as a URL or a path (with a line when known).
type Location struct {
	URL  string `json:"url,omitempty"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// Risk is what the change could break. Not measured yet, so always unknown.
type Risk struct {
	Level          string `json:"level"`
	BreakingChange bool   `json:"breakingChange"`
}

// RedTeamFinding is the Red Team row a plan item is built from. Location is the
// stored text: a URL, optionally followed by " [param]", or "file:line".
type RedTeamFinding struct {
	Fingerprint, Severity, Category, Title, Location, Fix string
}

// Shape enum values. The set is part of the fixplan/v1 contract.
const (
	ShapeMoveSecretServerSide = "move_secret_server_side"
	ShapeMoveLogicServerSide  = "move_logic_server_side"
	ShapeDisableSourcemaps    = "disable_sourcemaps"
	ShapeStripDebug           = "strip_debug"
	ShapeWireGateway          = "wire_gateway"
	ShapeConfigChange         = "config_change"
	ShapeAddAuthzCheck        = "add_authz_check"
	ShapeParameterizeQuery    = "parameterize_query"
	ShapeEncodeOutput         = "encode_output"
	ShapeRefactor             = "refactor"
)

const (
	defaultMaxItems = 10
	capMaxItems     = 25
)

// dragnetShape maps a Dragnet category to the change that fixes it.
var dragnetShape = map[dragnet.Category]string{
	dragnet.CatSecret:    ShapeMoveSecretServerSide,
	dragnet.CatSourcemap: ShapeDisableSourcemaps,
	dragnet.CatDebug:     ShapeStripDebug,
	dragnet.CatLogic:     ShapeMoveLogicServerSide,
	dragnet.CatPrompt:    ShapeMoveLogicServerSide,
	dragnet.CatEndpoints: ShapeWireGateway,
}

// redTeamShape maps a Red Team category to the change that fixes it.
var redTeamShape = map[string]string{
	"headers":    ShapeConfigChange,
	"cookies":    ShapeConfigChange,
	"cors":       ShapeConfigChange,
	"tls":        ShapeConfigChange,
	"methods":    ShapeConfigChange,
	"authz":      ShapeAddAuthzCheck,
	"injection":  ShapeParameterizeQuery,
	"stored_xss": ShapeEncodeOutput,
}

// dragnetLabel says what a Dragnet category means, in words for a title.
var dragnetLabel = map[dragnet.Category]string{
	dragnet.CatSecret:    "Secret in the client bundle",
	dragnet.CatLogic:     "Logic that belongs on the server",
	dragnet.CatSourcemap: "Source map exposed",
	dragnet.CatEndpoints: "Endpoint map exposed",
	dragnet.CatPrompt:    "Prompt shipped to the client",
	dragnet.CatDebug:     "Debug artifact shipped",
}

// DragnetTitle is the one-line title of a Dragnet finding. Callers that list
// findings use it too, so a row and its plan item read the same.
func DragnetTitle(f dragnet.Finding) string {
	label, ok := dragnetLabel[f.Category]
	if !ok {
		label = string(f.Category)
	}
	if loc := f.Location.String(); loc != "" {
		return label + " at " + loc
	}
	return label
}

// DragnetItemID is the stable id of a Dragnet item: "D-" and the fingerprint.
func DragnetItemID(f dragnet.Finding) string {
	return "D-" + dragnet.Fingerprint(f)
}

// RedTeamItemID is the stable id of a Red Team item: "R-" and the first 12
// characters of its fingerprint.
func RedTeamItemID(fingerprint string) string {
	if len(fingerprint) > 12 {
		fingerprint = fingerprint[:12]
	}
	return "R-" + fingerprint
}

// FromDragnet turns a folder or URL report into items. fixes is what
// dragnet.Suggest returned for the same report; a finding with a fix in it is
// autofix, and takes the fix's kind and files.
func FromDragnet(rep dragnet.Report, fixes []dragnet.Fix) []Item {
	byFinding := map[string]dragnet.Fix{}
	for _, fx := range fixes {
		if _, dup := byFinding[fx.FindingID]; !dup {
			byFinding[fx.FindingID] = fx
		}
	}
	items := make([]Item, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		fp := dragnet.Fingerprint(f)
		shape, ok := dragnetShape[f.Category]
		if !ok {
			shape = ShapeRefactor
		}
		patch := Patch{Shape: shape, Instructions: nonEmpty(f.Fix), TouchesFiles: []string{}}
		if fx, found := byFinding[f.ID]; found {
			patch.Autofix = true
			patch.Kind = fx.Kind
			patch.TouchesFiles = append([]string{}, fx.Files...)
		}
		items = append(items, Item{
			ItemID:       DragnetItemID(f),
			Source:       "dragnet",
			FindingIDs:   []string{f.ID},
			Fingerprint:  fp,
			Title:        DragnetTitle(f),
			Severity:     string(f.Severity),
			Category:     string(f.Category),
			Confidence:   "confirmed",
			Locations:    []Location{{URL: f.Location.URL, File: f.Location.File, Line: f.Location.Line}},
			RootCause:    f.Why,
			Patch:        patch,
			Verification: verification(),
			Risk:         unknownRisk(),
		})
	}
	return items
}

// FromRedTeam turns open Red Team findings into items.
func FromRedTeam(fs []RedTeamFinding) []Item {
	items := make([]Item, 0, len(fs))
	for _, f := range fs {
		shape, ok := redTeamShape[f.Category]
		if !ok {
			shape = ShapeRefactor
		}
		instructions := nonEmpty(f.Fix)
		if len(instructions) == 0 {
			instructions = nonEmpty(f.Title)
		}
		items = append(items, Item{
			ItemID:       RedTeamItemID(f.Fingerprint),
			Source:       "redteam",
			FindingIDs:   []string{},
			Fingerprint:  f.Fingerprint,
			Title:        f.Title,
			Severity:     f.Severity,
			Category:     f.Category,
			Locations:    parseLocation(f.Location),
			RootCause:    f.Title,
			Patch:        Patch{Shape: shape, Instructions: instructions, TouchesFiles: []string{}},
			Verification: verification(),
			Risk:         unknownRisk(),
		})
	}
	return items
}

// Build orders items and cuts the plan to maxItems. Order: severity (critical
// first), then autofix before manual, then item id. maxItems 0 means 10 and
// the cap is 25. Priority is the 1-based position; every item starts open.
func Build(appID int64, target string, items []Item, maxItems int, now time.Time) Plan {
	if maxItems <= 0 {
		maxItems = defaultMaxItems
	}
	if maxItems > capMaxItems {
		maxItems = capMaxItems
	}
	sorted := append([]Item{}, items...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if a.Patch.Autofix != b.Patch.Autofix {
			return a.Patch.Autofix
		}
		return a.ItemID < b.ItemID
	})
	if len(sorted) > maxItems {
		sorted = sorted[:maxItems]
	}
	for i := range sorted {
		sorted[i].Priority = i + 1
		sorted[i].Status = "open"
	}
	if sorted == nil {
		sorted = []Item{}
	}
	return Plan{
		Schema:      Schema,
		AppID:       appID,
		Target:      target,
		GeneratedAt: now,
		Items:       sorted,
		Protections: []protect.Item{},
	}
}

// SeverityRank orders severities: critical 0 up to low 3, anything else 4.
func SeverityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func verification() Verification {
	return Verification{Tool: "verify_fix", Expected: "closed"}
}

func unknownRisk() Risk {
	return Risk{Level: "unknown", BreakingChange: false}
}

func nonEmpty(s string) []string {
	if strings.TrimSpace(s) == "" {
		return []string{}
	}
	return []string{s}
}

// parseLocation reads a stored Red Team location: "https://host/path [param]",
// "https://host/path", or "path:line". Anything else is a file.
func parseLocation(s string) []Location {
	s = strings.TrimSpace(s)
	if s == "" {
		return []Location{}
	}
	if i := strings.Index(s, " ["); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return []Location{{URL: s}}
	}
	if i := strings.LastIndex(s, ":"); i > 0 {
		if n, err := strconv.Atoi(s[i+1:]); err == nil {
			return []Location{{File: s[:i], Line: n}}
		}
	}
	return []Location{{File: s}}
}
