package tripwire

import (
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/store"
)

// Sample is the bounded picture of an app that both the model prompt and the
// template generator work from: the routes it serves, the words it puts on a
// screen, the data keys its seed files hold, the style names it ships, and
// where the files that ship are. Every bucket is capped, so a large tree still
// costs one bounded walk and the prompt stays a few kilobytes.
//
// Nothing in here is a mark. It is the material a mark is shaped from, which is
// what makes a template mark read like the app's own text instead of the same
// thirteen decoy words on every app.
type Sample struct {
	Routes      []string `json:"routes"`      // the app's own API paths, <=30
	Screens     []string `json:"screens"`     // screen/component files, <=30
	Literals    []string `json:"literals"`    // visible copy in source, <=80
	DataKeys    []string `json:"dataKeys"`    // keys of seed/data JSON, <=40
	DataValues  []string `json:"dataValues"`  // sample values, <=20
	CSSProps    []string `json:"cssProps"`    // custom property names incl. "--", <=30
	CSSClasses  []string `json:"cssClasses"`  // class names, <=30
	Identifiers []string `json:"identifiers"` // function/type names in source, <=40
	Words       []string `json:"words"`       // lowercase stems drawn from the above
	// Nouns are the ordinary nouns the app's own data carries (a category, a
	// brand, a product word), which is what a sentence about the app is made of.
	// Code identifiers are excluded: a screen's copy never says "jsonb".
	Nouns []string `json:"nouns"`

	// Where things are, root-relative. Empty when the app has no such file.
	PackageName    string `json:"packageName"`
	PackageVersion string `json:"packageVersion"`
	EntryFile      string `json:"entryFile"`
	Stylesheet     string `json:"stylesheet"`
	IndexHTML      string `json:"indexHTML"`
	SeedFile       string `json:"seedFile"`
	ServerFile     string `json:"serverFile"`
	Lang           string `json:"lang"` // "ts" | "go" | ""
}

// Sample caps. They keep one very large project from turning generation into a
// multi-second scan, and keep the prompt small enough for a model to read.
const (
	maxSampleRoutes   = 30
	maxSampleScreens  = 30
	maxSampleLiterals = 80
	maxSampleDataKeys = 40
	maxSampleDataVals = 20
	maxSampleCSS      = 30
	maxSampleIdents   = 40
	maxSampleWords    = 120
	minLiteralLen     = 12
	maxLiteralLen     = 80
)

// SampleFor returns the bounded sample of an app: the same one Generate,
// Propose and Validate work from. It is exported so the Wire layer can show
// what the marks were shaped from without re-walking the tree.
func SampleFor(app store.App) Sample {
	return inspectApp(app).sample
}

var (
	cssPropRe  = regexp.MustCompile(`--([a-z][a-z0-9-]{1,40})\s*:`)
	cssClassRe = regexp.MustCompile(`\.([a-z][a-z0-9_-]{2,40})\s*[,{ :]`)
	stringRe   = regexp.MustCompile(`"([^"\\\n]{12,90})"|'([^'\\\n]{12,90})'|` + "`" + `([^` + "`" + `\\\n${]{12,90})` + "`")
)

// sampleBuilder collects the sample buckets during the one walk inspectApp
// already does, so adding the sample does not add a second scan.
type sampleBuilder struct {
	s       Sample
	seenLit map[string]bool
	seenId  map[string]bool
	seenPr  map[string]bool
	seenCl  map[string]bool
	seenKey map[string]bool
	seenVal map[string]bool
}

func newSampleBuilder() *sampleBuilder {
	return &sampleBuilder{
		seenLit: map[string]bool{},
		seenId:  map[string]bool{},
		seenPr:  map[string]bool{},
		seenCl:  map[string]bool{},
		seenKey: map[string]bool{},
		seenVal: map[string]bool{},
	}
}

// addCSSrecords the custom properties and class names of one stylesheet.
func (b *sampleBuilder) addCSS(text string) {
	for _, m := range cssPropRe.FindAllStringSubmatch(text, -1) {
		if b.seenPr[m[1]] || len(b.s.CSSProps) >= maxSampleCSS {
			continue
		}
		b.seenPr[m[1]] = true
		b.s.CSSProps = append(b.s.CSSProps, "--"+m[1])
	}
	for _, m := range cssClassRe.FindAllStringSubmatch(text, -1) {
		if b.seenCl[m[1]] || len(b.s.CSSClasses) >= maxSampleCSS {
			continue
		}
		b.seenCl[m[1]] = true
		b.s.CSSClasses = append(b.s.CSSClasses, m[1])
	}
}

// addJSON records the key names and a few values of one data file. The keys are
// what a response_field mark imitates; the values are what a seed mark is
// shaped from.
func (b *sampleBuilder) addJSON(text string) {
	var doc any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return
	}
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		if depth > 3 {
			return
		}
		switch x := node.(type) {
		case map[string]any:
			names := make([]string, 0, len(x))
			for k := range x {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				if !b.seenKey[k] && len(b.s.DataKeys) < maxSampleDataKeys {
					b.seenKey[k] = true
					b.s.DataKeys = append(b.s.DataKeys, k)
				}
				walk(x[k], depth+1)
			}
		case []any:
			for i, item := range x {
				if i >= 3 {
					break
				}
				walk(item, depth+1)
			}
		case string:
			if x == "" || len(x) > 40 || b.seenVal[x] || len(b.s.DataValues) >= maxSampleDataVals {
				return
			}
			if !isPrintableASCII(x) {
				return
			}
			b.seenVal[x] = true
			b.s.DataValues = append(b.s.DataValues, x)
		}
	}
	walk(doc, 0)
}

// addLiterals records the visible copy of one source file: the string literals
// long enough to be a sentence and short enough to be one line. A literal that
// looks like code (a module path, a template with braces) is not copy.
func (b *sampleBuilder) addLiterals(text string) {
	for _, m := range stringRe.FindAllStringSubmatch(text, -1) {
		lit := m[1] + m[2] + m[3]
		if lit == "" || b.seenLit[lit] || len(b.s.Literals) >= maxSampleLiterals {
			continue
		}
		if len(lit) < minLiteralLen || len(lit) > maxLiteralLen || !isPrintableASCII(lit) {
			continue
		}
		if !looksLikeCopy(lit) {
			continue
		}
		b.seenLit[lit] = true
		b.s.Literals = append(b.s.Literals, lit)
	}
}

// looksLikeCopy reports a literal that a person could read on a screen: it has
// spaces or a capital, and it is not a path, an import or a format string.
func looksLikeCopy(lit string) bool {
	if strings.HasPrefix(lit, "./") || strings.HasPrefix(lit, "/") ||
		strings.HasPrefix(lit, "http") || strings.HasPrefix(lit, "@") {
		return false
	}
	if strings.ContainsAny(lit, "{}<>=&|\\") {
		return false
	}
	if strings.HasSuffix(lit, ".ts") || strings.HasSuffix(lit, ".tsx") || strings.HasSuffix(lit, ".css") ||
		strings.HasSuffix(lit, ".js") || strings.HasSuffix(lit, ".json") || strings.HasSuffix(lit, ".svg") {
		return false
	}
	return strings.Contains(lit, " ")
}

// addIdentifier records one function, type or component name.
func (b *sampleBuilder) addIdentifier(name string) {
	if name == "" || b.seenId[name] || len(b.s.Identifiers) >= maxSampleIdents {
		return
	}
	b.seenId[name] = true
	b.s.Identifiers = append(b.s.Identifiers, name)
}

// addScreen records a component file, which is where a copy mark goes.
func (b *sampleBuilder) addScreen(rel string) {
	if len(b.s.Screens) >= maxSampleScreens {
		return
	}
	for _, s := range b.s.Screens {
		if s == rel {
			return
		}
	}
	b.s.Screens = append(b.s.Screens, rel)
}

// finish fills the words bucket: the app's own vocabulary, ranked so an
// identifier segment beats a copy word and the fixed lexicon only fills what the
// app does not provide.
func (b *sampleBuilder) finish(v *vocab) {
	b.s.Words = sampleWords(&b.s)
	b.s.Nouns = sampleNouns(&b.s)
}

// sampleNouns is the vocabulary a prose mark draws its nouns from: words that
// appear in the app's own data (categories, brands, product names) and in its
// visible copy, never in its identifiers. A sentence that says "adhesives" and
// "meridian" reads like the app; one that says "jsonb" and "hook" reads like the
// source it was scraped from.
func sampleNouns(s *Sample) []string {
	seen := map[string]bool{}
	var out []string
	add := func(w string) {
		w = strings.ToLower(strings.TrimSpace(w))
		if len(w) < 3 || len(w) > 16 || seen[w] || genericWords[w] {
			return
		}
		for _, r := range w {
			if (r < 'a' || r > 'z') && r != '-' {
				return
			}
		}
		if strings.Contains(w, "-") {
			return
		}
		if forbiddenWordIn(w) != "" || destructiveVerbs.MatchString(w) || isCredentialToken(w) {
			return
		}
		seen[w] = true
		out = append(out, w)
	}
	for _, val := range s.DataValues {
		for _, w := range splitWords(val) {
			add(w)
		}
	}
	for _, key := range s.DataKeys {
		for _, w := range splitWords(key) {
			add(w)
		}
	}
	for _, lit := range s.Literals {
		for _, w := range splitWords(lit) {
			add(w)
		}
	}
	if len(out) > maxSampleWords {
		out = out[:maxSampleWords]
	}
	return out
}

// sampleWords is the vocabulary template marks draw from. A StudyForge mark
// says "deck" and "review"; a Tradequote mark says "quote" and "region". That is
// the fix for the complaint that every app's marks read like the same author.
func sampleWords(s *Sample) []string {
	seen := map[string]bool{}
	var out []string
	add := func(w string) {
		w = strings.ToLower(strings.TrimSpace(w))
		if len(w) < 3 || len(w) > 16 || seen[w] {
			return
		}
		for _, r := range w {
			if r < 'a' || r > 'z' {
				return
			}
		}
		if genericWords[w] {
			return
		}
		// A word that reads as a destructive instruction or as a credential name
		// can never appear in a mark (rule 2), so it must never enter the pool
		// either: keeping it there only makes generation retry.
		if destructiveVerbs.MatchString(w) || isCredentialToken(w) {
			return
		}
		// A word a cleanup pass reads as a placeholder can never appear in a mark
		// either, so it must never enter the pool.
		for _, bad := range forbiddenWords {
			if w == bad {
				return
			}
		}
		seen[w] = true
		out = append(out, w)
	}
	for _, ident := range s.Identifiers {
		for _, w := range splitWords(ident) {
			add(w)
		}
	}
	for _, route := range s.Routes {
		for _, seg := range strings.FieldsFunc(route, func(r rune) bool {
			return r == '/' || r == '-' || r == '_' || r == '.' || r == ':'
		}) {
			for _, w := range splitWords(seg) {
				add(w)
			}
		}
	}
	for _, prop := range s.CSSProps {
		for _, w := range splitWords(strings.TrimPrefix(prop, "--")) {
			add(w)
		}
	}
	for _, cls := range s.CSSClasses {
		for _, w := range splitWords(cls) {
			add(w)
		}
	}
	for _, name := range s.Screens {
		base := strings.TrimSuffix(path.Base(filepath.ToSlash(name)), path.Ext(name))
		for _, w := range splitWords(base) {
			add(w)
		}
	}
	for _, lit := range s.Literals {
		for _, w := range splitWords(lit) {
			add(w)
		}
	}
	if len(out) > maxSampleWords {
		out = out[:maxSampleWords]
	}
	return out
}

// genericWords are the words a mark must not be named after: they appear in
// every app, so a name built from them is the generic look the sample exists to
// avoid. They are still fine inside a copy sentence.
var genericWords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "this": true, "that": true,
	"from": true, "your": true, "you": true, "are": true, "was": true, "has": true,
	"have": true, "not": true, "but": true, "all": true, "any": true, "can": true,
	"export": true, "default": true, "const": true, "function": true, "return": true,
	"import": true, "string": true, "number": true, "boolean": true, "props": true,
	"react": true, "div": true, "span": true, "className": true, "true": true, "false": true,
	"null": true, "undefined": true, "interface": true, "type": true, "http": true,
	"error": true, "json": true, "data": true, "value": true, "name": true, "id": true,
}

// packageInfo reads the app's package.json name and version, if it has one.
func (v *vocab) packageInfo() (name, version string) {
	for _, cand := range []string{"package.json", "web/package.json", "app/package.json",
		"client/package.json", "frontend/package.json", "ui/package.json"} {
		body, ok := readText(v.root, cand)
		if !ok {
			continue
		}
		var pkg struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal([]byte(body), &pkg); err != nil {
			continue
		}
		return strings.TrimSpace(pkg.Name), strings.TrimSpace(pkg.Version)
	}
	return "", ""
}

// isPrintableASCII reports text made only of visible ASCII, which is what a mark
// must be.
func isPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// inAppSource reports whether value already appears in the app's own material.
// A mark the app already carried is not evidence of copying, and planting it
// again would only duplicate what is there. It reads the sample the caller has
// already inspected, so a set of marks costs one scan of the tree.
func inAppSource(v vocab, value string) bool {
	if v.root == "" {
		return false
	}
	s := v.sample
	lower := strings.ToLower(value)
	for _, lit := range s.Literals {
		if strings.EqualFold(lit, value) || strings.Contains(strings.ToLower(lit), lower) {
			return true
		}
	}
	for _, ident := range s.Identifiers {
		if ident == value {
			return true
		}
	}
	for _, prop := range s.CSSProps {
		if prop == value {
			return true
		}
	}
	for _, cls := range s.CSSClasses {
		if cls == value || "."+cls == value {
			return true
		}
	}
	for _, route := range s.Routes {
		if route == value {
			return true
		}
	}
	for _, dk := range s.DataKeys {
		if dk == value {
			return true
		}
	}
	for _, dv := range s.DataValues {
		if len(value) >= 12 && strings.Contains(strings.ToLower(dv), lower) {
			return true
		}
	}
	return false
}

// sharesWindow reports whether a sentence reuses a run of five consecutive words
// from one of the app's own sampled literals. A whole-sentence match is caught by
// inAppSource; this catches the near-copy, where only an adjective changed, which
// is the case a copier produces when it "rewrites" the text.
func sharesWindow(value string, lits []string) bool {
	const window = 5
	words := proseWords(value)
	if len(words) < window {
		return false
	}
	for _, lit := range lits {
		ref := proseWords(lit)
		if len(ref) < window {
			continue
		}
		for i := 0; i+window <= len(words); i++ {
			for j := 0; j+window <= len(ref); j++ {
				if equalWords(words[i:i+window], ref[j:j+window]) {
					return true
				}
			}
		}
	}
	return false
}

// equalWords is a case-insensitive, order-sensitive comparison of two word runs.
func equalWords(a, b []string) bool {
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

// sampleText is every sampled string joined, for a cheap "does the app already
// contain this word" test.
func sampleText(s Sample) string {
	all := make([]string, 0, len(s.Literals)+len(s.Identifiers)+len(s.CSSClasses)+len(s.Words))
	all = append(all, s.Literals...)
	all = append(all, s.Identifiers...)
	all = append(all, s.CSSClasses...)
	all = append(all, s.DataValues...)
	return strings.Join(all, "\n")
}

// isCredentialToken reports a word that names a credential store, which a mark
// may never do.
func isCredentialToken(w string) bool {
	for _, tok := range credentialTokens {
		if strings.EqualFold(w, strings.TrimPrefix(tok, ".")) || strings.Contains(tok, w) {
			return true
		}
	}
	return false
}
