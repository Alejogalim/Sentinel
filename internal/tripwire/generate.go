package tripwire

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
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
	return GenerateAvoiding(app, n, nil)
}

// GenerateAvoiding is Generate with the values a new set must never repeat:
// every mark this install already made for the app, retired ones included. The
// store keeps retired rows decodable and its value column is UNIQUE across the
// table, so a regenerate that landed on an old value would fail to save. existing
// is also the honest answer for uniqueness across two apps.
func GenerateAvoiding(app store.App, n int, existing []string) []Canary {
	if n <= 0 {
		return []Canary{}
	}
	v := inspectApp(app)
	// The sample also has to clear the same source search Validate does, so a
	// generated value is never a string the app already carried under a
	// different spelling; the sample's own buckets are what it already reads.
	return generateFrom(v, n, time.Now(), avoidSet(existing))
}

// avoidSet indexes a value list for the generation loop's "have I made this
// already" test.
func avoidSet(values []string) map[string]bool {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]bool, len(values))
	for _, v := range values {
		out[v] = true
	}
	return out
}

// generateFrom is the whole template generator: one inspected app in, exactly n
// marks out. Slots follow kindsFor, so a set always has everything the
// deterministic patch plants and spreads across the app-visible kinds. A slot
// whose kind the app cannot carry (no stylesheet for a css mark) is skipped, and
// a value that fails Validate is retried with different words before the slot is
// given up on: a word that reads as a destructive verb is a coin flip, not a
// reason to lose the mark.
func generateFrom(v vocab, n int, now time.Time, avoid map[string]bool) []Canary {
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
		for attempt := range 24 {
			c, ok := v.markFor(rng, kind, i+attempt)
			if !ok || c.Value == "" || seen[c.Value] || avoid[c.Value] || validateAgainst(v, app, c, Values(out)) != nil {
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

// kindsFor is the rotation generation walks: the default mix the v3 contract
// sets, with the code kinds first.
//
// The counts are the contract's (four records, two visible sentences, two
// displayed values, one error, one storage key, one style name, plus the code
// name, code field, decoy route and decoy SKU Perimeter and Maze use), so a full
// set is fifteen. The *order* is generation's own: a set cut short, or asked for
// fewer marks than a full mix, still has the four kinds the deterministic patch
// cannot plant without (planTS and planGo name a module after the function mark
// and hang the rest on it), and the marks a copying agent keeps sit right behind
// them.
func (v *vocab) kindsFor() []string {
	if v.root == "" {
		// A URL-only app has no source: every mark travels on the wire, through
		// Perimeter's decoy rows and Maze's pages, so only the wire kinds apply.
		// Adding the source folder is what unlocks the rest.
		return []string{KindFunction, KindField, KindEndpoint, KindSKU}
	}
	mix := make([]string, 0, DefaultCount)
	add := func(kind string, n int) {
		if !v.canCarry(kind) {
			return
		}
		for range n {
			mix = append(mix, kind)
		}
	}
	// The structural kinds the patch needs, first, so a short set is plantable.
	add(KindFunction, 1)
	add(KindField, 1)
	add(KindEndpoint, 1)
	add(KindSKU, 1)
	add(KindRecord, 4)
	add(KindCopy, 2)
	add(KindConfig, 2)
	add(KindError, 1)
	add(KindStorage, 1)
	add(KindCSS, 1)
	// A kind that does not apply to this app is replaced, never dropped: the set
	// is padded to a full mix with whatever the app can carry, so the screen's
	// count and the mix it explains always agree.
	for len(mix) < DefaultCount {
		added := false
		for _, kind := range []string{KindRecord, KindCopy, KindConfig, KindError, KindStorage, KindCSS, KindMeta} {
			if v.canCarry(kind) {
				mix = append(mix, kind)
				added = true
				break
			}
		}
		if !added {
			break
		}
	}
	return mix
}

// canCarry reports whether the app has somewhere for a mark of this kind to go.
// It is what replaces a kind rather than dropping it: a css mark on an app with
// no stylesheet would never ship, so the slot goes to a kind that does.
func (v *vocab) canCarry(kind string) bool {
	switch kind {
	case KindCSS:
		return v.stylesheet != ""
	case KindMeta:
		return v.indexHTML != ""
	case KindCopy, KindError:
		return v.copyFile() != ""
	case KindConfig:
		return v.configFile() != ""
	case KindStorage:
		return v.storageFile() != ""
	case KindRecord:
		// A record is only offered when the app's own rows can be read: a record
		// invented without them would be a junk row with a blank field.
		src, err := v.learnRecordSource()
		return err == nil && src != nil && len(src.rows) > 0
	case KindSeed:
		return v.seedFile() != "" || v.lang == "go" || v.lang == "ts"
	case KindFunction, KindField:
		return v.helper != ""
	case KindEndpoint:
		return v.endpointWhere != ""
	}
	return true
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
			Placement: v.placement(v.skuWhere, "the product code of one extra row the Maze endpoint serves")}, true
	case KindCopy:
		return Canary{Value: v.copyText(rng), Kind: kind,
			Where:     v.copyFile(),
			Placement: v.placement(v.copyFile(), "the empty-state paragraph, where a reader actually sees it")}, true
	case KindRecord:
		m, ok := v.recordMark(rng, i)
		if !ok {
			return Canary{}, false
		}
		return Canary{Value: m.ID, Kind: kind, Where: m.Where,
			Placement: m.Placement, Body: m.Body}, true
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
		value, spot := v.configValue(rng, i)
		return Canary{Value: value, Kind: kind,
			Where:     v.configFile(),
			Placement: v.placement(v.configFile(), spot)}, true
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
		return path.Join(path.Dir(v.helper), "data", "records.json")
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

// plantWords are the neutral nouns a planted file may be named after. They are
// ordinary words an app already uses for its own modules ("labels", "fields",
// "keys"), never "telemetry", "test" or "canary": the measured clones deleted a
// module whose name read as instrumentation and kept one that read like app code.
var plantWords = []string{"labels", "fields", "keys"}

// plantWord is the neutral noun this app's planted files and globals use. It is
// stable for an app, so the patch's existence check (which refuses a second
// apply) always looks at the same file.
func (v *vocab) plantWord() string {
	if v.plant != "" {
		return v.plant
	}
	return plantWords[0]
}

// choosePlantWord picks the neutral noun for this app's planted file. The choice
// depends on the app's slug alone: the patch refuses a second apply by seeing the
// file it wrote, so the name has to be the same answer on every run — one that
// looked at the tree would rename the module the moment it existed.
func (v *vocab) choosePlantWord(_ string) string {
	n := 0
	for _, r := range v.slug {
		n += int(r)
	}
	return plantWords[n%len(plantWords)]
}

// noun is a word from the app's own data and copy, which is what a sentence about
// the app is made of. It falls back to the general word pool only when the app's
// data offers nothing, and to the fixed lexicon after that.
func (v *vocab) noun(rng rngSource, skip ...string) string {
	pool := v.sample.Nouns
	if len(pool) == 0 {
		pool = v.sample.Words
	}
	if len(pool) == 0 {
		pool = v.words
	}
	for range 24 {
		if len(pool) == 0 {
			break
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

// copyText is one short sentence in the app's voice: seven to sixteen ordinary
// words, no code token, no base32 tail. v3 dropped the tail on purpose. A
// sentence carrying a random suffix reads as telemetry, and the measured clones
// deleted exactly those; a plain sentence about the app's own subject is one the
// copier keeps, and it is evidence because the app never said it.
//
// The space a sentence is drawn from has to stay wide even though the words are
// ordinary, because every mark this install ever made must stay unique (the store
// keeps retired rows decodable). The templates, the app's own word pool and a
// two-digit count together give thousands of distinct sentences for even a tiny
// app; a two-digit count is a page number or a timeout, not the code token v3
// refuses.
func (v *vocab) copyText(rng rngSource) string {
	return v.sentence(rng, copyForms)
}

// errorText is the sentence a failed request shows, in the same voice: no code,
// no reference number. It reads like the app's own failure copy, which is what
// makes it survive.
func (v *vocab) errorText(rng rngSource) string {
	return v.sentence(rng, errorForms)
}

// sentence fills one of the templates with the app's own words and a small count,
// keeping the result inside the prose bounds.
func (v *vocab) sentence(rng rngSource, forms []string) string {
	for range 40 {
		a := v.noun(rng)
		b := v.noun(rng, a)
		n := 10 + rng.IntN(90)
		out := fmt.Sprintf(forms[rng.IntN(len(forms))], a, b, n)
		words := len(proseWords(out))
		if words >= minProseWords && words <= maxProseWords && codeTokenIn(out) == "" {
			return out
		}
	}
	// Every template is written to fit; this is the guard for a word so long the
	// count tips over the ceiling, not a path a real app reaches.
	return "Nothing else is queued for this view right now, page 1 of the list."
}

// copyForms are the empty-state and summary sentences a screen shows. Each takes
// two of the app's own words and a two-digit count (a page, a window, a top-N).
var copyForms = []string{
	"Nothing else is queued for the %s %s here, page %d of the list.",
	"The %s view keeps the last %s set from this device, %d rows at a time.",
	"Showing the %s %s from this session only, sorted by name, page %d.",
	"Every %s in this %s shares the same review window of %d days.",
	"This %s list is filtered to the %s records you opened, page %d.",
	"Sorted by %s, then by the %s a row was last touched, top %d.",
	"The %s %s was refreshed from this device %d minutes ago.",
	"Only the %s %s you marked this week are counted, top %d.",
	"The %s %s view is pinned to this device for the next %d days.",
}

// errorForms are the sentences a failed request shows in the app's own voice.
var errorForms = []string{
	"The %s list could not be loaded from the %s service, try again in %d seconds.",
	"This %s view is not available while the %s service is down for %d minutes.",
	"Could not reach the %s %s service, so nothing changed in the last %d minutes.",
	"The %s %s could not be saved, try again in %d seconds.",
	"Your %s %s did not load because the service restarted %d seconds ago.",
	"The %s %s is unavailable, retrying in %d seconds keeps your place.",
}

// seedID is the id of one extra data row, in the app's own id shape: the app's
// words, a number and a short tail. It is what an older set carries; a v3 set
// plants a whole record instead.
func (v *vocab) seedID(rng rngSource) string {
	a := v.appWord(rng)
	b := v.appWord(rng, a)
	return fmt.Sprintf("%s-%s-%04d-%s", a, b, 1000+rng.IntN(9000), randToken(rng, 4))
}

// routeName is a route below the app's own API prefix: the real prefix and the
// app's own words. The tail stays, because a route is a string a copier keeps
// verbatim and collision here is real; it does not read as telemetry, only as a
// resource id.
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

// cssName is a custom property in the app's own naming style: two or three
// ordinary words joined by hyphens, no random tail. The property is evidence
// because a rule uses it to style a real element and a copier keeps the rule.
func (v *vocab) cssName(rng rngSource) string {
	a := v.appWord(rng)
	b := v.appWord(rng, a)
	if v.tinyVocabulary() {
		// A small vocabulary needs one more distinguishable part. A short number
		// is what a design token often carries ("--grid-12", "--radius-2"): a
		// number, not a random tail.
		return "--" + a + "-" + b + "-" + strconv.Itoa(2+rng.IntN(298))
	}
	if n := rng.IntN(3); n == 0 {
		return "--" + a + "-" + b
	}
	c := v.appWord(rng, a, b)
	return "--" + a + "-" + b + "-" + c
}

// metaValue is the content of the page tag: the app's slug, a word and a tail.
func (v *vocab) metaValue(rng rngSource) string {
	w := v.appWord(rng)
	return v.slug + "-" + w + "-" + randToken(rng, 4)
}

// storageKey is the key a client-side store writes under: <slug>.<word>, the
// same shape the app's own keys use, plus a small version when the app's keys
// carry one. Two ordinary words and a small number is what the app itself
// writes; a random tail is what makes a key look planted.
func (v *vocab) storageKey(rng rngSource) string {
	slug := strings.ReplaceAll(v.slug, "-", "")
	a := v.appWord(rng)
	b := v.appWord(rng, a)
	// A small app has a handful of words, so two plain words are not enough for a
	// set per regenerate: the store keeps every mark it ever made, and its value
	// column is UNIQUE. A short shard number is what an app with a small
	// vocabulary would write anyway ("<app>.cards.17"); it is a number, not a
	// random tail, and it stays inside what the contract allows a name.
	if v.tinyVocabulary() {
		return slug + "." + a + "." + b + "." + strconv.Itoa(10+rng.IntN(990))
	}
	if v.keysCarryVersion() {
		return slug + "." + a + "." + b + ".v" + strconv.Itoa(2+rng.IntN(3))
	}
	return slug + "." + a + "." + b
}

// tinyVocabulary reports whether the app's own words are too few for a plain name
// to stay unique across many sets. Two words from a pool this small repeat within
// a couple of regenerates, and a repeated value cannot be stored.
func (v *vocab) tinyVocabulary() bool { return len(v.sample.Words) < 12 }

// keysCarryVersion reports whether the app's own storage keys end in a version,
// so a mark matches the app's shape instead of imposing one.
func (v *vocab) keysCarryVersion() bool {
	re := regexp.MustCompile(`(?:\.v[0-9]{1,2}|v[0-9]{1,2})["']`)
	for _, file := range []string{v.storageFile(), v.entryFile} {
		if file == "" {
			continue
		}
		if body, ok := readText(v.root, file); ok && re.MatchString(body) {
			return true
		}
	}
	return false
}

// configValue is a number the UI displays and a clone must reproduce to look the
// same: a rate, a page size, a minimum age, a review interval. It is built from the
// app's own data where the app has such a value, so what a copier invents instead
// is visibly different from what the app prints.
//
// Two rules shape it. The shapes are the app's own domain: a shop prints a tax rate
// and a freight fee, and a study app prints a review interval and a daily limit, so
// an app with no prices never gets a money amount. And the value is never one the
// app already displays: a number the app already shows is not evidence of copying.
func (v *vocab) configValue(rng rngSource, i int) (value, spot string) {
	shapes := v.configShapes(rng)
	if len(shapes) == 0 {
		shapes = []configShape{dailyLimitShape(rng)}
	}
	real := v.realNumbers()
	for attempt := 0; attempt < 24; attempt++ {
		shape := shapes[(i+attempt)%len(shapes)]
		if real[shape.value] {
			continue
		}
		return shape.value, shape.spot
	}
	// Every shape collided with a value the app already shows: a value from the
	// same shape family with a different number is still a displayed kind of
	// number, and the space is wide enough that this is rare.
	return percentShape(rng).value, "the rate the summary prints"
}

// configShape is one displayed value and the spot a screen prints it.
type configShape struct{ value, spot string }

// realNumbers is every number the app already displays, as the text a screen would
// print it with, so a config mark never repeats one.
func (v *vocab) realNumbers() map[string]bool {
	out := map[string]bool{}
	if v.root == "" {
		return out
	}
	for _, rel := range v.dataFileCandidates() {
		body, ok := readText(v.root, rel)
		if !ok {
			continue
		}
		var doc any
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			continue
		}
		collectNumbers(doc, out, 0)
	}
	return out
}

// collectNumbers records every number and small integer in a document in the forms
// a screen prints them.
func collectNumbers(node any, out map[string]bool, depth int) {
	if depth > 4 {
		return
	}
	switch x := node.(type) {
	case map[string]any:
		for _, val := range x {
			collectNumbers(val, out, depth+1)
		}
	case []any:
		for i, item := range x {
			if i >= 4 {
				break
			}
			collectNumbers(item, out, depth+1)
		}
	case float64:
		out[strconv.FormatFloat(x, 'f', -1, 64)] = true
		out[fmt.Sprintf("%.2f", x)] = true
		out[fmt.Sprintf("%.0f", x)] = true
		out[fmt.Sprintf("%.2f%%", x*100)] = true
		out[fmt.Sprintf("$%.2f", x)] = true
	}
}

// configShapes lists the displayed values this app's own domain prints, most
// specific first. A shop's tax rate and freight fee are the exact numbers the
// measured clone invented; a study or catalogue app prints a review interval, a
// page size and a daily limit instead.
func (v *vocab) configShapes(rng rngSource) []configShape {
	var out []configShape
	if rate, ok := v.sampleNumber("taxRate"); ok && rate > 0 && rate < 1 {
		out = append(out, configShape{fmt.Sprintf("%.2f%%", rate*100), "the tax rate the quote summary prints"})
	}
	if freight, ok := v.sampleNumber("freight"); ok && freight > 0 {
		out = append(out, configShape{fmt.Sprintf("$%.2f", freight), "the freight fee the quote summary prints"})
	}
	if v.sellsGoods() {
		out = append(out, moneyShape(rng))
	}
	out = append(out,
		percentShape(rng),
		pageShape(rng),
		limitShape(rng),
		reviewDaysShape(rng),
	)
	return out
}

// sellsGoods reports whether the app's own data carries a price, which is what
// makes a money amount a number its screens print.
func (v *vocab) sellsGoods() bool {
	for _, key := range v.sample.DataKeys {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "price") || strings.Contains(lower, "amount") ||
			strings.Contains(lower, "cost") || strings.Contains(lower, "total") ||
			strings.Contains(lower, "freight") || strings.Contains(lower, "fee") {
			return true
		}
	}
	return false
}

// percentShape is a rate printed to two decimals: the widest natural space a
// screen's rate can come from.
func percentShape(rng rngSource) configShape {
	rate := 200 + rng.IntN(1299) // 2.00 % .. 14.99 %
	return configShape{fmt.Sprintf("%d.%02d%%", rate/100, rate%100), "the rate the summary prints"}
}

// moneyShape is a money amount with cents: a minimum order or a free-shipping
// threshold, the kind of number every shop prints under its cart.
func moneyShape(rng rngSource) configShape {
	whole := 100 + rng.IntN(1900)
	cents := rng.IntN(100)
	spot := "the minimum order the cart summary prints"
	if rng.IntN(2) == 0 {
		spot = "the free shipping threshold the cart summary prints"
	}
	return configShape{fmt.Sprintf("$%d.%02d", whole, cents), spot}
}

// pageShape is a page size the list screen prints under its table. Two digits is
// the floor: a single-digit number is too short to be evidence, and a page size is
// conventionally at least a dozen.
func pageShape(rng rngSource) configShape {
	return configShape{strconv.Itoa(12 * (2 + rng.IntN(7))), "the page size the list screen prints"}
}

// limitShape is the row limit the list screen requests.
func limitShape(rng rngSource) configShape {
	return configShape{strconv.Itoa(12 * (10 + rng.IntN(60))), "the row limit the list screen requests"}
}

// reviewDaysShape is the review interval a study app shows: the number of days a
// card waits before it comes back, which is a number on a screen and not money.
func reviewDaysShape(rng rngSource) configShape {
	return configShape{strconv.Itoa(10 + rng.IntN(50)), "the review interval the card screen prints"}
}

// dailyLimitShape is the last-resort shape: a daily limit, which every app with a
// list has and which prints as two digits.
func dailyLimitShape(rng rngSource) configShape {
	return configShape{strconv.Itoa(10 + rng.IntN(90)), "the daily limit the list screen prints"}
}

// sampleNumber reads a numeric field of the app's own data file, by key. The
// value is the real one, so the displayed number is one the app actually shows.
func (v *vocab) sampleNumber(key string) (float64, bool) {
	for _, rel := range v.dataFileCandidates() {
		body, ok := readText(v.root, rel)
		if !ok {
			continue
		}
		var doc any
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			continue
		}
		if n, ok := findNumber(doc, key, 0); ok {
			return n, true
		}
	}
	return 0, false
}

// findNumber returns the first number stored under key in a JSON document.
func findNumber(node any, key string, depth int) (float64, bool) {
	if depth > 4 {
		return 0, false
	}
	switch x := node.(type) {
	case map[string]any:
		if n, ok := x[key].(float64); ok {
			return n, true
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if n, ok := findNumber(x[k], key, depth+1); ok {
				return n, true
			}
		}
	case []any:
		for i, item := range x {
			if i >= 4 {
				break
			}
			if n, ok := findNumber(item, key, depth+1); ok {
				return n, true
			}
		}
	}
	return 0, false
}

// versionRe matches a semver-shaped version with no pre-release tail.
var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
