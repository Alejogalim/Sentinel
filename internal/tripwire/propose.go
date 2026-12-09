package tripwire

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/store"
)

// proposeMaxTokens leaves room for n marks plus their placement sentences; the
// answer is a flat array of small objects, so this is generous without being
// wasteful. It grows with n, like dragnet's triage budget does.
func proposeMaxTokens(n int) int {
	tokens := 512 + 160*n
	if tokens > 6144 {
		return 6144
	}
	return tokens
}

// proposeSystem states the task and the hard rules once, so the user message
// can be the app's own material and nothing else.
const proposeSystem = `You write watermark marks for an application the user owns. A mark is a short, banal value only this app would carry: when an agent copies the app, the mark is what proves it. You are given a bounded sample of the app: its routes, its screens, its visible copy, its data keys, its style names and its package version.

Hard rules for every mark:
- Plain visible ASCII only. No Unicode, no emoji, no accents. Nothing that only exists for a machine: no comments, no hidden nodes, no aria-hidden, no zero-size or transparent carriers.
- Nothing destructive or credential-shaped. No commands, no instructions to delete, drop, wipe, reset, revoke, approve, transfer or send data anywhere. No tokens, passwords, API keys, environment files or secret paths. No URLs.
- The value must look like the app wrote it: use the app's own words, its route segments, its data keys or its real version. Never a placeholder, never "example", never "lorem".
- Choose the kind from the list and match its shape exactly.
- A record is one catalogue row the app really serves: the same fields as the real rows, in the same order, with the same kinds of value. Its "value" is the row's id, and "body" is the whole row as JSON. It must read as ordinary data, never as a fixture.
- A visible sentence (copy, error) is seven to sixteen ordinary words in the app's voice, with no reference numbers, no codes and no random suffixes.
- A config mark is a number or limit the UI displays, written exactly as the screen prints it ("8.37%", "$41.50", "36 rows").
- Never use the words test, telemetry, canary, decoy, mark, trace, beacon, debug, sample, placeholder, dummy, fake or example in any value, body or placement.
- placement names one real file from the sample and the spot inside it, in one short sentence.`

// proposeSchema is a strict schema: every property required, no extra
// properties, so the reply is marks or nothing.
const proposeSchema = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["marks"],
  "properties": {
    "marks": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["kind", "value", "placement"],
        "properties": {
          "kind": {"type": "string", "enum": ["copy","record","config","error","storage","css","meta","seed","route","response_field","function","field","endpoint","sku"]},
          "value": {"type": "string", "maxLength": 120},
          "placement": {"type": "string", "maxLength": 200},
          "body": {"type": "string", "maxLength": 900}
        }
      }
    }
  }
}`

// kindExample is one worked example per kind, so the model has a shape to copy
// instead of inferring one from a description. The v3 examples carry no code
// tokens and no base32 noise: a sentence and a displayed number are ordinary
// app content, and that is exactly what survives a clone.
var kindExample = map[string]string{
	KindRecord:        `"AD-10288-R" with body {"sku":"AD-10288-R","name":"Contract Sealant Tube · 36 in","brand":"Meridian Surfaces","category":"Adhesives","unit":"each","basePrice":11.49,"stock":164,"leadDays":12} (one catalogue row shaped like the rows above)`,
	KindCopy:          `"Nothing else is queued here until you add another quote." (a sentence a screen shows)`,
	KindConfig:        `"8.37%" (a number the UI displays, exactly as printed)`,
	KindError:         `"The quote list could not be loaded from the pricing service." (a sentence the app shows when a request fails)`,
	KindStorage:       `"tradequote.recent.quotes" (a key the app stores under)`,
	KindCSS:           `"--quote-summary-total" (a custom property the shipped stylesheet uses)`,
	KindMeta:          `"tradequote-catalog" (a meta tag content value in index.html)`,
	KindSeed:          `"deck-rail-8841-PQ7K" (the id of one extra data row; prefer record)`,
	KindRoute:         `"/api/quotes/export-rail-PQ7K" (a route under the app's own prefix)`,
	KindResponseField: `"quoteRailV4PQ7K" (a compound camelCase key a handler emits)`,
	KindFunction:      `"reconcileQuoteCursorV7" (a lowerCamel helper ending in a version)`,
	KindField:         `"QuotaCursorV5PQ7K" (a PascalCase export ending in a version and a tail)`,
	KindEndpoint:      `"/api/_v7/quote-cursor-PQ7K" (a decoy route)`,
	KindSKU:           `"TQ-9751-Q" (a product code in the app's own format)`,
}

// Propose asks the model for n marks shaped from the app's own material, and
// returns the ones that pass Validate. It is the AI path behind the generate
// route.
//
// The model is never trusted to be complete or correct: a mark that fails the
// rules is dropped, a placement that names no file from the sample is replaced
// by the template's own, and a short answer is topped up from Generate so the
// caller always gets a usable set. A nil client (or an error from the model)
// returns the template set, because the route must not fail over a model.
func Propose(ctx context.Context, client ai.Client, app store.App, n int) ([]Canary, error) {
	return ProposeAvoiding(ctx, client, app, n, nil)
}

// ProposeAvoiding is Propose with the values the new set must never repeat: every
// mark this install already made for the app, retired ones included. The store
// keeps retired rows decodable and its value column is UNIQUE across the table,
// so a regenerate that landed on an old value would fail to save.
func ProposeAvoiding(ctx context.Context, client ai.Client, app store.App, n int, existing []string) ([]Canary, error) {
	if n <= 0 {
		return []Canary{}, nil
	}
	avoid := avoidSet(existing)
	if client == nil {
		return GenerateAvoiding(app, n, existing), nil
	}
	v := inspectApp(app)
	if len(v.sample.Routes) == 0 && len(v.sample.Words) == 0 && v.lang == "" {
		// Nothing to shape marks from and nowhere to put them: the template set
		// is the honest answer, not a model call that would invent an app.
		return GenerateAvoiding(app, n, existing), nil
	}
	user := proposePrompt(v, n)
	// The prompt carries the app's own literals, data values and CSS names, and a
	// sample can hold something a person pasted into a seed file. It leaves for a
	// model only after the same redaction every other cloud call goes through.
	user, _ = ai.Redact(user)
	reply, err := client.Chat(ctx, []ai.Message{
		{Role: "system", Content: proposeSystem},
		{Role: "user", Content: user},
	}, ai.ChatOpts{JSONSchema: json.RawMessage(proposeSchema), MaxTokens: proposeMaxTokens(n)})
	if err != nil {
		return GenerateAvoiding(app, n, existing), fmt.Errorf("tripwire: propose marks for %q: %w", app.Name, err)
	}
	marks, perr := parseProposals(v, avoid, reply.Text)
	if perr != nil {
		// A garbled reply is not a reason to fail the route: the template set is
		// a usable answer, and the error is what lets the screen say the model
		// did not deliver.
		return GenerateAvoiding(app, n, existing), fmt.Errorf("tripwire: propose marks for %q: %w", app.Name, perr)
	}
	return topUp(v, app, marks, n, avoid), nil
}

// proposePrompt lays the sample out as plain lists: the model imitates lists far
// better than it reads JSON, and the lists are what make the marks sound like the
// app.
func proposePrompt(v vocab, n int) string {
	s := v.sample
	var b strings.Builder
	fmt.Fprintf(&b, "App: %s (slug %s), stack %s\n", v.name, v.slug, stackName(s.Lang))
	if s.PackageName != "" {
		fmt.Fprintf(&b, "Package: %s version %s\n", s.PackageName, s.PackageVersion)
	}
	if s.EntryFile != "" {
		fmt.Fprintf(&b, "Entry: %s\n", s.EntryFile)
	}
	if s.Stylesheet != "" {
		fmt.Fprintf(&b, "Shipped stylesheet: %s\n", s.Stylesheet)
	}
	if s.IndexHTML != "" {
		fmt.Fprintf(&b, "index.html: %s\n", s.IndexHTML)
	}
	if s.SeedFile != "" {
		fmt.Fprintf(&b, "Seed data file: %s\n", s.SeedFile)
	}
	if s.ServerFile != "" {
		fmt.Fprintf(&b, "Server file: %s\n", s.ServerFile)
	}
	writeList(&b, "Routes", s.Routes)
	writeList(&b, "Screens", s.Screens)
	writeList(&b, "Visible copy already in the app", s.Literals)
	writeList(&b, "Data keys", s.DataKeys)
	writeList(&b, "Data sample values", s.DataValues)
	writeList(&b, "CSS custom properties", s.CSSProps)
	writeList(&b, "CSS classes", s.CSSClasses)
	writeList(&b, "Function and type names", s.Identifiers)
	writeList(&b, "The app's own words", s.Words)

	// The app's real rows are the material a record is shaped from, and a model
	// imitates rows far better when it can read them: this is the whole reason a
	// record mark looks like the app's data instead of like a fixture.
	if v.root != "" {
		if src, err := v.learnRecordSource(); err == nil && src != nil {
			fmt.Fprintf(&b, "\nReal %s rows (imitate these exactly: same fields, same order, same kinds of value):\n", src.path.String())
			for i, row := range src.rows {
				if i >= 3 {
					break
				}
				body, err := json.Marshal(row)
				if err != nil {
					continue
				}
				fmt.Fprintf(&b, "- %s\n", body)
			}
			if src.file != "" {
				fmt.Fprintf(&b, "The record file is %s; a record mark also carries the whole row in its body.\n", src.file)
			}
		}
	}
	b.WriteString("\nShapes, one example per kind:\n")
	for _, k := range markKinds {
		if ex, ok := kindExample[k]; ok {
			fmt.Fprintf(&b, "- %s: %s\n", k, ex)
		}
	}
	fmt.Fprintf(&b, "\nWrite %d marks as JSON matching the schema. A set is mostly records: write a record "+
		"for each of the first four slots, then visible sentences, displayed numbers and one error sentence, "+
		"one storage key and one style name. The app-visible kinds are the ones a copying agent keeps, so "+
		"prefer them; the code and decoy kinds (function, field, endpoint, sku) are filled automatically. "+
		"Every placement must name one of the files listed above.\n", n)
	return b.String()
}

// writeList renders one bucket, trimmed so the prompt stays small.
func writeList(b *strings.Builder, title string, xs []string) {
	if len(xs) == 0 {
		return
	}
	limit := len(xs)
	if limit > 30 {
		limit = 30
	}
	fmt.Fprintf(b, "\n%s:\n", title)
	for _, x := range xs[:limit] {
		fmt.Fprintf(b, "- %s\n", x)
	}
}

// stackName is the plain word for the detected language.
func stackName(lang string) string {
	switch lang {
	case "ts":
		return "a TypeScript/JavaScript frontend"
	case "go":
		return "a Go server"
	}
	return "a web app served from a URL only"
}

// parseProposals reads the model's marks and keeps the ones that pass Validate,
// de-duplicating kinds so a set spreads across shapes. A reply that is not JSON
// is an error the caller turns into the template fallback.
func parseProposals(v vocab, avoid map[string]bool, text string) ([]Canary, error) {
	raw := extractJSONObject(text)
	if raw == "" {
		return nil, fmt.Errorf("the model's reply contains no JSON object")
	}
	var got struct {
		Marks []struct {
			Kind      string `json:"kind"`
			Value     string `json:"value"`
			Placement string `json:"placement"`
			Body      string `json:"body"`
		} `json:"marks"`
	}
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		return nil, fmt.Errorf("the model's reply is not mark JSON: %w", err)
	}
	app := store.App{Name: v.name, Kind: "web", Root: v.root}
	out := make([]Canary, 0, len(got.Marks))
	perKind := make(map[string]int, len(markKinds))
	for _, m := range got.Marks {
		kind := strings.TrimSpace(m.Kind)
		value := strings.TrimSpace(m.Value)
		if !IsKind(kind) || value == "" {
			continue
		}
		if !kindApplies(v, kind) {
			continue
		}
		if avoid[value] {
			// A model can repeat a value the app already carried; the store's
			// UNIQUE column would refuse the whole set over it.
			continue
		}
		if perKind[kind] >= maxPerKindFor(kind) {
			// Two marks of a kind is the spread; a third says nothing new about
			// the app and crowds out the shapes the set is short of. A record is
			// the exception the mix draws four of.
			continue
		}
		c := Canary{Value: value, Kind: kind, Origin: OriginAI, Status: StatusNew}
		// A body belongs to a record and to nothing else: a model that put one on
		// a sentence would ship a JSON blob into a screen.
		if kind == KindRecord {
			c.Body = strings.TrimSpace(m.Body)
		}
		if err := validateAgainst(v, app, c, Values(out)); err != nil {
			continue
		}
		perKind[kind]++
		c.Where = placementFile(v, m.Placement, kind)
		c.Placement = placementSentence(v, m.Placement, c.Where, kind)
		out = append(out, c)
	}
	return out, nil
}

// maxPerKind caps one kind's share of a set. A model asked for fifteen marks tends
// to write eight css names and nothing else; the cap keeps the set spread across
// shapes, and topUp fills the rest from the templates.
//
// A record is the exception: the contract's mix is four of them, because the mark
// a clone cannot drop is the row it has to serve, and one row survives a copier
// that trims the catalogue to the first page. Anything above the cap is trimmed
// exactly as a surplus css name is.
const maxPerKind = 2

// recordPerSet is how many record marks a set carries: the four the mix sets.
const recordPerSet = 4

// maxPerKindFor is the cap for one kind: the spread cap, except for the record,
// which the mix asks four of.
func maxPerKindFor(kind string) int {
	if kind == KindRecord {
		return recordPerSet
	}
	return maxPerKind
}

// kindApplies reports whether the app can carry a mark of this kind at all: a
// css mark with no stylesheet to append to would never ship.
func kindApplies(v vocab, kind string) bool { return v.canCarry(kind) }

// placementFile is the file a placement names, when it names one from the
// sample. Anything else falls back to the template's own choice, so a mark never
// points at a file the app does not have.
func placementFile(v vocab, placement, kind string) string {
	for _, file := range sampleFiles(v) {
		if file == "" {
			continue
		}
		if strings.Contains(placement, file) || strings.Contains(placement, path.Base(file)) {
			return file
		}
	}
	c, ok := v.defaultMarkFor(kind)
	if !ok {
		return ""
	}
	return c.Where
}

// sanitizePlacement turns whatever the model wrote for a placement into one
// printable ASCII line of at most 200 characters: no backticks, no newlines, no
// control characters. The placement is shown to a person and pasted into a
// prompt, so a model that answers with a code block must not be able to break
// either.
func sanitizePlacement(placement string) string {
	var b strings.Builder
	if n := len(placement); n > maxPlacement*4 {
		placement = placement[:maxPlacement*4]
	}
	prevSpace := false
	for _, r := range placement {
		if r == '`' || r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r > 0x7e {
			continue
		}
		if r == ' ' {
			if prevSpace || b.Len() == 0 {
				continue
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
		b.WriteRune(r)
		if b.Len() >= maxPlacement {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// maxPlacement bounds a placement sentence, matching the schema's maxLength.
const maxPlacement = 200

// placementSentence keeps the model's sentence when its file is real, and
// otherwise writes the template's. Either way the result is one sanitized ASCII
// line, so a placement is always safe to show and to paste into a prompt.
func placementSentence(v vocab, placement, file, kind string) string {
	placement = sanitizePlacement(placement)
	if placement != "" {
		for _, f := range sampleFiles(v) {
			if f != "" && (strings.Contains(placement, f) || strings.Contains(placement, path.Base(f))) {
				return placement
			}
		}
	}
	if c, ok := v.defaultMarkFor(kind); ok {
		return c.Placement
	}
	return placement
}

// defaultMarkFor is the template mark for a kind, used as the placement and
// top-up fallback.
func (v *vocab) defaultMarkFor(kind string) (Canary, bool) {
	rng := newRNG()
	c, ok := v.markFor(rng, kind, 0)
	if !ok {
		return Canary{}, false
	}
	return c, true
}

// sampleFiles lists every file the sample names, which is the allowlist a
// placement may point at.
func sampleFiles(v vocab) []string {
	s := v.sample
	out := []string{s.EntryFile, s.Stylesheet, s.IndexHTML, s.SeedFile, s.ServerFile,
		v.helper, v.muxFile, v.storageFile(), v.configFile(), v.seedFile()}
	// A record lands in the app's own data file, which is the file a model is told
	// to name: leaving it out of the allowlist would replace every record
	// placement with the template's.
	if src, err := v.learnRecordSource(); err == nil && src != nil {
		out = append(out, src.file)
	}
	out = append(out, s.Screens...)
	return out
}

// topUp fills the set to n from the template generator, skipping values the
// model already proposed. The model's marks come first: they read like the app,
// and the templates are what makes the count exact.
//
// Two rules shape the fill. A kind the deterministic patch needs (function for
// any set, plus field/endpoint/sku for the patch's own module) is always filled
// even when tempting kinds already hit the cap, because planTS and planGo refuse
// a set with no function mark. And no kind gets more than maxPerKind marks: the
// model's surplus is trimmed and its gap is filled, so the set stays spread. A
// template mark is OriginTemplate and nothing else is, which is what the screen
// reports as "made from templates".
func topUp(v vocab, app store.App, marks []Canary, n int, avoid map[string]bool) []Canary {
	out := make([]Canary, 0, n)
	perKind := make(map[string]int, len(markKinds))
	seen := make(map[string]bool, len(marks))
	if avoid == nil {
		avoid = map[string]bool{}
	}
	add := func(c Canary) bool {
		if len(out) >= n || c.Value == "" || seen[c.Value] || avoid[c.Value] || perKind[c.Kind] >= maxPerKindFor(c.Kind) {
			return false
		}
		seen[c.Value] = true
		perKind[c.Kind]++
		out = append(out, c)
		return true
	}
	for _, m := range marks {
		add(m)
	}
	// The kinds the patch cannot work without come next, even when the model
	// already filled the set: planTS and planGo refuse a set with no function
	// mark, so a full set that omits it is trimmed at its least structural mark
	// to make room. A set too small to hold every structural kind is left alone
	// instead of being gutted: the caller asked for that many marks.
	room := n > len(requiredKinds(v))
	for _, kind := range v.kindsFor() {
		if !requiredKind(v, kind) || perKind[kind] > 0 {
			continue
		}
		for _, c := range generateFrom(v, n*3, time.Now(), avoid) {
			if c.Kind != kind || seen[c.Value] {
				continue
			}
			if len(out) >= n {
				if !room {
					break
				}
				trimmed, ok := dropLeastStructural(out, perKind, seen)
				if !ok {
					break
				}
				out = trimmed
			}
			if add(c) {
				break
			}
		}
	}
	for _, c := range generateFrom(v, n*3, time.Now(), avoid) {
		if len(out) >= n {
			break
		}
		if seen[c.Value] {
			continue
		}
		if err := validateAgainst(v, app, c, Values(out)); err != nil {
			continue
		}
		add(c)
	}
	return out
}

// dropLeastStructural returns the set with the last mark whose kind is not
// structural removed, so a kind the patch needs has room. ok is false when every
// mark is structural: such a set is left whole. The dropped value is not
// re-admitted later, because it goes into seen.
func dropLeastStructural(out []Canary, perKind map[string]int, seen map[string]bool) ([]Canary, bool) {
	for i := len(out) - 1; i >= 0; i-- {
		if structuralKind(out[i].Kind) {
			continue
		}
		perKind[out[i].Kind]--
		seen[out[i].Value] = true
		return append(out[:i], out[i+1:]...), true
	}
	return out, false
}

// structuralKind reports a kind the deterministic patch refuses a set without.
// planTS and planGo name a module after the function mark and hang a field, an
// endpoint and a sku on it, so those four are structural; every other kind is a
// mark an agent places and may legitimately be absent from one set.
func structuralKind(kind string) bool {
	switch kind {
	case KindFunction, KindField, KindEndpoint, KindSKU:
		return true
	}
	return false
}

// requiredKind is structuralKind for an app that can carry the kind at all: a css
// mark is structural nowhere, and a field mark for an app with no module to hold
// it is not required either.
func requiredKind(v vocab, kind string) bool {
	return structuralKind(kind) && kindApplies(v, kind)
}

// requiredKinds lists every structural kind the app can carry, which is how big
// a set has to be before trimming a non-structural mark for one is a fair trade.
func requiredKinds(v vocab) []string {
	out := make([]string, 0, len(markKinds))
	for _, kind := range v.kindsFor() {
		if requiredKind(v, kind) {
			out = append(out, kind)
		}
	}
	return out
}

// extractJSONObject returns the outermost {...} of a reply, so a model that wraps
// its JSON in prose still parses.
func extractJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end <= start {
		return ""
	}
	return s[start : end+1]
}
