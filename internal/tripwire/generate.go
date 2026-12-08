package tripwire

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// Generate makes n canaries for app: the four code marks the patch plants, plus
// the app-visible marks a copying agent actually carries (visible copy, a sample
// record, a route, a response field, a style name, a page tag, a storage key, an
// error sentence, a shown version).
//
// The names read like the app's own, because the words come from its own
// identifiers, routes, style names and copy (see Sample), not from a fixed
// lexicon. Values are ASCII and carry a random base32 tail, so finding one in a
// clone is evidence rather than coincidence.
//
// Generate is pure: it neither reads the store nor writes the app. Callers
// persist the result (the core's generate route replaces the stored set).
func Generate(app store.App, n int) []Canary {
	if n <= 0 {
		return []Canary{}
	}
	v := inspectApp(app)
	// The sample also has to clear the same source search Validate does, so a
	// generated value is never a string the app already carried under a
	// different spelling; the sample's own buckets are what it already reads.
	return generateFrom(v, n, time.Now())
}

// generateFrom is the whole template generator: one inspected app in, exactly n
// marks out. Slots follow kindsFor, so a set always has everything the
// deterministic patch plants and spreads across the app-visible kinds. A slot
// whose kind the app cannot carry (no stylesheet for a css mark) is skipped, and
// a value that fails Validate is retried with different words before the slot is
// given up on: a word that reads as a destructive verb is a coin flip, not a
// reason to lose the mark.
func generateFrom(v vocab, n int, now time.Time) []Canary {
	now = now.UTC().Truncate(time.Second)
	rng := newRNG()
	kinds := v.kindsFor()
	if len(kinds) == 0 || n <= 0 {
		return []Canary{}
	}
	out := make([]Canary, 0, n)
	seen := map[string]bool{}
	app := store.App{Name: v.name, Root: v.root}
	for i := 0; len(out) < n && i < n*12+24; i++ {
		kind := kinds[i%len(kinds)]
		for attempt := range 6 {
			c, ok := v.markFor(rng, kind, i+attempt)
			if !ok || c.Value == "" || seen[c.Value] || validateAgainst(v, app, c, Values(out)) != nil {
				continue
			}
			c.Created = now
			c.Origin = OriginTemplate
			c.Status = StatusNew
			seen[c.Value] = true
			out = append(out, c)
			break
		}
	}
	return out
}

// Origin and status values a mark carries. The UI shows origin so a person can
// tell a model-written set from a template one, and status so the screen can
// say what the last check found.
const (
	OriginAI       = "ai"
	OriginTemplate = "template"

	StatusNew      = "new"
	StatusInSource = "in_source"
	StatusShipped  = "shipped"
	StatusLive     = "live"
	StatusMissing  = "missing"
)

// kindsFor is the generation order: the four code kinds first, so any set of
// four or more has everything the deterministic patch plants, then the
// app-visible kinds a copying agent keeps. A twelve-mark set therefore has all
// four code marks and eight app-visible ones.
func (v *vocab) kindsFor() []string {
	code := []string{KindFunction, KindField, KindEndpoint, KindSKU}
	hasWeb := v.lang == "ts" || v.indexHTML != "" || len(v.sample.Screens) > 0
	hasServer := v.lang == "go" || len(v.routes) > 0 || v.sample.ServerFile != ""
	switch {
	case v.root == "":
		// A URL-only app has no source: every mark travels on the wire, through
		// Perimeter's decoy rows and Maze's pages, so only the wire kinds apply.
		// Adding the source folder is what unlocks the rest.
		return code
	case hasWeb && hasServer:
		return append(code, KindCopy, KindSeed, KindCSS, KindMeta, KindRoute,
			KindResponseField, KindError, KindConfig, KindStorage)
	case hasWeb:
		return append(code, KindCopy, KindSeed, KindCSS, KindMeta, KindError,
			KindStorage, KindConfig)
	case hasServer:
		return append(code, KindCopy, KindRoute, KindResponseField, KindError,
			KindSeed, KindConfig)
	}
	return code
}

// markFor builds one mark of the given kind, with its suggested file and the
// sentence a person reads. ok is false when the app cannot carry the kind (no
// stylesheet to append to, no route table to register in).
func (v *vocab) markFor(rng rngSource, kind string, i int) (Canary, bool) {
	switch kind {
	case KindFunction:
		return Canary{Value: v.functionName(rng, i), Kind: kind,
			Where:     v.helper,
			Placement: v.placement(v.helper, "a helper the app's own diagnostics call")}, true
	case KindField:
		return Canary{Value: v.fieldName(rng, i), Kind: kind,
			Where:     v.fields,
			Placement: v.placement(v.fields, "an exported value kept beside the labels it belongs to")}, true
	case KindEndpoint:
		return Canary{Value: v.endpointName(rng, i), Kind: kind,
			Where:     v.endpointWhere,
			Placement: v.placement(v.endpointWhere, "registered in the route table and answered with a small JSON object")}, true
	case KindSKU:
		return Canary{Value: v.skuName(rng, i), Kind: kind,
			Where:     v.skuWhere,
			Placement: v.placement(v.skuWhere, "the product code of one extra row the decoy route serves")}, true
	case KindCopy:
		return Canary{Value: v.copyText(rng), Kind: kind,
			Where:     v.copyFile(),
			Placement: v.placement(v.copyFile(), "the empty-state paragraph, where a reader actually sees it")}, true
	case KindSeed:
		file := v.seedFile()
		return Canary{Value: v.seedID(rng), Kind: kind,
			Where:     file,
			Placement: v.placement(file, "one extra sample record, with the mark as its id")}, true
	case KindCSS:
		if v.stylesheet == "" {
			return Canary{}, false
		}
		return Canary{Value: v.cssName(rng), Kind: kind,
			Where:     v.stylesheet,
			Placement: v.placement(v.stylesheet, "a custom property in :root and the class rule that names it")}, true
	case KindMeta:
		if v.indexHTML == "" {
			return Canary{}, false
		}
		return Canary{Value: v.metaValue(rng), Kind: kind,
			Where:     v.indexHTML,
			Placement: v.placement(v.indexHTML, "a meta tag in <head>")}, true
	case KindRoute:
		file := v.muxFile
		if file == "" {
			file = v.helper
		}
		return Canary{Value: v.routeName(rng), Kind: kind,
			Where:     file,
			Placement: v.placement(file, "registered in the app's own route table and answered 200")}, true
	case KindResponseField:
		return Canary{Value: v.responseFieldName(rng), Kind: kind,
			Where:     v.serverFile(),
			Placement: v.placement(v.serverFile(), "a key the handler that serves the records already emits")}, true
	case KindStorage:
		return Canary{Value: v.storageKey(rng), Kind: kind,
			Where:     v.storageFile(),
			Placement: v.placement(v.storageFile(), "the key the app writes its own records under")}, true
	case KindError:
		return Canary{Value: v.errorText(rng), Kind: kind,
			Where:     v.serverFile(),
			Placement: v.placement(v.serverFile(), "the message shown when the list cannot load")}, true
	case KindConfig:
		return Canary{Value: v.configValue(rng), Kind: kind,
			Where:     v.configFile(),
			Placement: v.placement(v.configFile(), "the version string the footer prints")}, true
	}
	return Canary{}, false
}

// placement renders the human sentence the screen shows: the file and the spot
// in it. A mark with no file (a wire-only app) names the wire instead.
func (v *vocab) placement(file, spot string) string {
	if strings.TrimSpace(file) == "" {
		return spot
	}
	return file + " - " + spot
}

// copyFile is the screen a copy mark goes on: a real screen file when the app
// has one, else the entry, else a name the agent resolves itself.
func (v *vocab) copyFile() string {
	if len(v.sample.Screens) > 0 {
		return v.sample.Screens[0]
	}
	if v.indexHTML != "" {
		return v.indexHTML
	}
	if v.entryFile != "" {
		return v.entryFile
	}
	// A Go API with no frontend of its own: the sentence goes on the page the
	// server serves, which is the route table's own file.
	if v.muxFile != "" {
		return v.muxFile
	}
	return ""
}

// seedFile is the data file a seed mark joins: the one the scan found, else a
// conventional location beside the server or the helpers.
func (v *vocab) seedFile() string {
	if v.sample.SeedFile != "" {
		return v.sample.SeedFile
	}
	if v.lang == "go" && v.muxFile != "" {
		dir := path.Dir(v.muxFile)
		if dir == "." {
			dir = ""
		}
		return path.Join(dir, "seed", "records.json")
	}
	if v.helper != "" {
		return path.Join(path.Dir(v.helper), "data", "samples.json")
	}
	return ""
}

// serverFile is the handler file a response field or an error sentence lands in.
func (v *vocab) serverFile() string {
	if v.muxFile != "" {
		return v.muxFile
	}
	return v.helper
}

// storageFile is where the app keeps its client-side records.
func (v *vocab) storageFile() string {
	for _, cand := range []string{"src/lib/db.ts", "src/lib/storage.ts", "src/store.ts", "src/lib/store.ts"} {
		if _, ok := readText(v.root, cand); ok {
			return cand
		}
	}
	if v.helper != "" {
		return v.helper
	}
	return v.entryFile
}

// configFile is where a shown version constant lives.
func (v *vocab) configFile() string {
	for _, cand := range []string{"src/config.ts", "src/lib/config.ts", "src/version.ts", "src/lib/version.ts"} {
		if _, ok := readText(v.root, cand); ok {
			return cand
		}
	}
	if v.entryFile != "" {
		return v.entryFile
	}
	return v.helper
}

// appWord is a word from the app's own sample, falling back to the fixed lexicon
// only when the app offers nothing usable.
func (v *vocab) appWord(rng rngSource, skip ...string) string {
	pool := v.sample.Words
	if len(pool) == 0 {
		pool = v.words
	}
	for range 12 {
		if len(pool) == 0 {
			return "ledger"
		}
		w := pool[rng.IntN(len(pool))]
		bad := false
		for _, s := range skip {
			if w == s || strings.EqualFold(w, s) {
				bad = true
				break
			}
		}
		if !bad && len(w) >= 3 {
			return w
		}
	}
	if len(pool) > 0 {
		return pool[0]
	}
	return "ledger"
}

// copyText is one short sentence in the app's voice with a rare token: the app's
// own words plus a base32 tail, so it reads like something the app would say and
// a search for it finds only the app (or its copy). The tail is what makes the
// sentence evidence; the words are what make it plausible.
func (v *vocab) copyText(rng rngSource) string {
	a := v.appWord(rng)
	b := v.appWord(rng, a)
	tail := randToken(rng, 4)
	forms := []string{
		fmt.Sprintf("Every %s in this %s is synced under build %s.", a, b, tail),
		fmt.Sprintf("Nothing else queued - the %s %s sync ran as %s.", a, b, tail),
		fmt.Sprintf("This device only: %s %s records, build %s.", a, b, tail),
		fmt.Sprintf("The %s rail keeps the last %s set, build %s.", a, b, tail),
		fmt.Sprintf("Sorted by %s, then by the %s slot, build %s.", a, b, tail),
		fmt.Sprintf("Showing the %s %s from this session, build %s.", a, b, tail),
	}
	return forms[rng.IntN(len(forms))]
}

// errorText is the sentence a failed request shows, with a code token an agent
// copies as faithfully as the words around it.
func (v *vocab) errorText(rng rngSource) string {
	a := v.appWord(rng)
	tail := randToken(rng, 4)
	forms := []string{
		fmt.Sprintf("The %s list could not be loaded (ref %s).", a, tail),
		fmt.Sprintf("This %s is not available right now (ref %s).", a, tail),
		fmt.Sprintf("Could not reach the %s service (ref %s).", a, tail),
	}
	return forms[rng.IntN(len(forms))]
}

// seedID is the id of one extra sample record: the app's words, a number and a
// base32 tail, so it reads like the app's own ids and cannot collide.
func (v *vocab) seedID(rng rngSource) string {
	a := v.appWord(rng)
	b := v.appWord(rng, a)
	return fmt.Sprintf("%s-%s-%04d-%s", a, b, 1000+rng.IntN(9000), randToken(rng, 4))
}

// routeName is a route below the app's own API prefix: the real prefix, the
// app's own words and the tail that makes it evidence.
func (v *vocab) routeName(rng rngSource) string {
	a := v.appWord(rng)
	b := v.appWord(rng, a)
	base := v.apiBase
	if base == "" {
		base = "/api"
	}
	return base + "/" + a + "-" + b + "-" + randToken(rng, 4)
}

// responseFieldName is a compound camelCase key with a tail: a short field name
// is the one mark that collides by coincidence, so it carries the tail too.
func (v *vocab) responseFieldName(rng rngSource) string {
	a := v.appWord(rng)
	b := v.appWord(rng, a)
	return a + title(b) + "V" + strconv.Itoa(2+rng.IntN(8)) + randToken(rng, 4)
}

// cssName is a custom property in the app's own voice: --<slug>-<word>-<tail>.
func (v *vocab) cssName(rng rngSource) string {
	w := v.appWord(rng)
	return "--" + v.slug + "-" + w + "-" + randToken(rng, 4)
}

// cssClass is the class name that pairs with a css mark's value.
func cssClass(value string) string {
	return strings.TrimPrefix(value, "--")
}

// metaValue is the content of the page tag: the app's slug, a word and a tail.
func (v *vocab) metaValue(rng rngSource) string {
	w := v.appWord(rng)
	return v.slug + "-" + w + "-" + randToken(rng, 4)
}

// storageKey is the key a client-side store writes under:
// <slug>.<word>.v<N>, the same shape the app's own keys use.
func (v *vocab) storageKey(rng rngSource) string {
	slug := strings.ReplaceAll(v.slug, "-", "")
	w := v.appWord(rng)
	return slug + "." + w + ".v" + strconv.Itoa(2+rng.IntN(5))
}

// configValue is a version the UI prints, built from the app's real version so
// it reads as the release it claims to be.
func (v *vocab) configValue(rng rngSource) string {
	base := strings.TrimSpace(v.sample.PackageVersion)
	if !versionRe.MatchString(base) {
		base = fmt.Sprintf("%d.%d.%d", 1+rng.IntN(3), rng.IntN(9), rng.IntN(9))
	}
	return base + "-" + randToken(rng, 4)
}

// versionRe matches a semver-shaped version with no pre-release tail.
var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
