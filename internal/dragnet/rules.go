package dragnet

import (
	"encoding/base64"
	"math"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// promptRe matches a role instruction embedded in shipped code: "You are" or
// "You act as", then an article or a Name's, then the rest of the sentence. It
// does not require quotes: prompts routinely contain apostrophes ("StudyForge's").
var promptRe = regexp.MustCompile(`\b(?i:you (?:are|act as)) (?:(?i:an?|the) |[A-Z][\w-]*'s )[^"\n]{15,300}`)

// promptUIRe matches interface copy that opens like a role but states a status.
var promptUIRe = regexp.MustCompile(`(?i)^you (?:are|act as) (?:(?:an?|the) )?(?:not|now|currently|about|offline|signed|logged|all set|already|viewing|using|being)\b`)

// promptCueRe is what makes a role line an instruction to the model: a directive
// word, a prompt identifier, or a system message role.
var promptCueRe = regexp.MustCompile(`(?i:\b(?:never|always|must|do not|respond\w*|answer\w*|only)\b)|SYSTEM|PROMPT|[a-z]+(?:Prompt|System)|_(?:prompt|system)|role\s*:\s*['"]system['"]`)

// sourcemapRe finds the production sourcemap pointer.
var sourcemapRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=(\S+)`)

var (
	endpointRe = regexp.MustCompile(`["'](/(?:api|v\d|graphql|rest)/[A-Za-z0-9_\-/{}.:?=&]*)["']`)
	debugRes   = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"console.log in shipped code", regexp.MustCompile(`console\.log\(`)},
		{"debugger statement", regexp.MustCompile(`\bdebugger\s*;`)},
	}
)

// logicGroup is one clause of a logic signal: at least min distinct words from
// words must appear in the file. A zero min means one.
type logicGroup struct {
	words []string
	min   int
}

func (g logicGroup) need() int {
	if g.min < 1 {
		return 1
	}
	return g.min
}

// logicSignals are the "this belongs on the server" signals we can see without
// a model: a decision table or pricing maths living in client code. Words are
// matched whole (see wordIndex), never as substrings of other identifiers.
// A needsMath signal also needs one of its words on a line that computes with
// it (see computesWith): a type or enum that names the words declares them and
// is not a rule.
var logicSignals = []struct {
	name      string
	all       []logicGroup // every group must reach its minimum
	needsMath bool
	why       string
	fix       string
}{
	{
		name: "spaced-repetition scheduling",
		all: []logicGroup{
			{words: []string{`again`, `hard`, `good`, `easy`}, min: 3},
			{words: []string{`ease`, `easiness`, `ef`}},
			{words: []string{`interval`, `intervals`}},
		},
		needsMath: true,
		why:       "The scheduling rules are your product's core; a copier can lift them and skip the work.",
		fix:       "Move scheduling behind an API that returns the next due date.",
	},
	{
		name: "pricing engine",
		all: []logicGroup{
			{words: []string{`discount`}},
			{words: []string{`freight`, `tax`}},
		},
		needsMath: true,
		why:       "Pricing rules in the bundle let a competitor read your margins and copy your quoting.",
		fix:       "Compute prices on the server and send only the totals to the client.",
	},
}

// ContentKind says what a body is, because the rules that apply differ: a
// README is not shipped to a visitor, and prose that mentions "discount" is not
// a pricing engine. Only secrets are worth looking for in docs.
type ContentKind int

const (
	KindCode ContentKind = iota
	KindMarkup
	KindDoc
)

// analyzeText runs the text rules for a file or asset whose path is unknown.
// loc builds a Location for a given 1-based line.
func analyzeText(text string, kind ContentKind, loc func(line int) Location) []Finding {
	return analyzeFile("", text, kind, loc)
}

// analyzeFile runs every text rule over one file. rel is the slash path
// relative to the scanned root, or "" for a bundle fetched from a URL.
func analyzeFile(rel, text string, kind ContentKind, loc func(line int) Location) []Finding {
	var out []Finding
	lines := strings.Split(text, "\n")
	doc := kind == KindDoc
	checkSecrets := !isLockfile(rel)
	checkPrompts := promptRulesApply(rel)
	secretAt := map[Location]bool{}
	promptLocs := map[Location]bool{}

	for i, line := range lines {
		prev, next := "", ""
		if i > 0 {
			prev = lines[i-1]
		}
		if i+1 < len(lines) {
			next = lines[i+1]
		}
		if checkSecrets {
			var fs []Finding
			if doc {
				fs, _ = scanNamedSecrets(line, prev, loc(i+1))
			} else {
				fs, _ = scanSecrets(line, prev, loc(i+1))
			}
			for _, f := range fs {
				secretAt[f.Location] = true
			}
			out = append(out, fs...)
		}
		if doc {
			continue
		}
		m := ""
		if checkPrompts {
			m = promptAt(prev, line, next)
		}
		if m != "" {
			promptLocs[loc(i+1)] = true
			out = append(out, Finding{
				Severity: High,
				Category: CatPrompt,
				Rule:     "prompt.role",
				Location: loc(i + 1),
				Evidence: redactEvidence(m),
				Why:      "Your system prompt ships with the app; anyone can reuse or jailbreak it.",
				Fix:      "Move prompt assembly to the server and send only the user's text.",
				Autofix:  false,
				Atoms:    promptAtoms(prev, line, next),
			})
		}
		for _, d := range debugRes {
			for _, ix := range d.re.FindAllStringIndex(line, -1) {
				out = append(out, Finding{
					Severity: Low,
					Category: CatDebug,
					Location: loc(i + 1),
					Evidence: redactEvidence(snippetAt(line, line[ix[0]:ix[1]], 40)),
					Why:      "Debug output leaks internals and slows the bundle down.",
					Fix:      "Strip debug statements for production builds.",
					Autofix:  true,
				})
			}
		}
	}
	if !doc && checkPrompts {
		for _, f := range promptShapeFindings(text, loc) {
			if !promptLocs[f.Location] {
				promptLocs[f.Location] = true
				out = append(out, f)
			}
		}
	}
	if len(promptLocs) == 0 {
		out = append(out, promptFileFindings(rel, text, loc)...)
	}

	if !doc {
		if checkSecrets && (rel == "" || classifyPath(rel) == ClassClient) {
			out = append(out, decodedSecretFindings(text, loc)...)
		}
		out = append(out, sourcemapFindings(text, loc)...)
		// Browser-exposure rules (public env vars, browser LLM clients, desktop shell flags)
		// only mean something in code that reaches a browser or webview: a server proxy
		// that calls a provider with its key is the FIX, not the leak. rel "" is a URL bundle.
		if rel == "" || classifyPath(rel) == ClassClient {
			for _, f := range exposureFindings(rel, text, kind, loc) {
				if f.Category == CatSecret && secretAt[f.Location] {
					continue
				}
				out = append(out, f)
			}
			if logicApplies(rel) {
				out = append(out, entitlementFindings(rel, text, loc)...)
			}
			out = append(out, datasetFindings(rel, text, loc)...)
		}
		out = append(out, endpointFinding(text, loc)...)
		if logicApplies(rel) {
			out = append(out, logicFindings(text, loc)...)
		}
	}
	out = scopeSecrets(out, rel)
	return suppressFindings(out, text, lines, loc)
}

// promptAt returns the instruction evidence on line, or "" when the line is not
// one. UI copy such as "You are offline" never counts; an instruction needs a
// cue on this line or a neighbouring one.
func promptAt(prev, line, next string) string {
	m := promptRe.FindString(line)
	if m == "" || promptUIRe.MatchString(m) {
		return ""
	}
	if promptCueRe.MatchString(line) || promptCueRe.MatchString(prev) || promptCueRe.MatchString(next) {
		return m
	}
	return ""
}

// promptSkipExts are data and translation formats: their strings are copy, not
// instructions to a model.
var promptSkipExts = map[string]bool{".json": true, ".yaml": true, ".yml": true, ".po": true}

// promptRulesApply reports whether the prompt rule may read a file.
func promptRulesApply(rel string) bool {
	return !promptSkipExts[strings.ToLower(path.Ext(rel))] && !expIsLocalePath(rel)
}

// logicClientExts are the files whose code ships to the browser.
var logicClientExts = map[string]bool{".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true, ".vue": true, ".svelte": true, ".html": true}

// logicApplies reports whether the business-logic rules may read a file: client
// script or markup, or a bundle fetched from a URL (rel "").
func logicApplies(rel string) bool {
	return rel == "" || logicClientExts[strings.ToLower(path.Ext(rel))]
}

// sourcemapFindings reports the production sourcemap pointer. An inline data:
// map is left to exposureFindings, which also checks what the map contains.
func sourcemapFindings(text string, loc func(line int) Location) []Finding {
	for _, m := range sourcemapRe.FindAllStringSubmatch(text, -1) {
		if strings.HasPrefix(m[1], "data:") {
			continue
		}
		return []Finding{{
			Severity: High,
			Category: CatSourcemap,
			Location: loc(lineOf(text, m[0])),
			Evidence: redactEvidence(m[0]),
			Why:      "With a source map, your original source is one devtools click away.",
			Fix:      "Build production without sourcemaps, or upload them privately.",
			Autofix:  true,
			Atoms:    []Atom{sourcemapAtom(m[1])},
		}}
	}
	return nil
}

// testFileNote is added to a secret found in a test, fixture or example file.
const testFileNote = "Found in a test or example file: still check it was never real."

// scopeSecrets drops secrets in lockfiles, where digests look like keys, and
// caps secrets in test and example files at Medium, where values are often
// fake. Such a secret is never offered for an automatic move into env: a
// fixture's key is a review item, not a leak to patch.
func scopeSecrets(out []Finding, rel string) []Finding {
	lock, testy := isLockfile(rel), isTestOrExamplePath(rel)
	if !lock && !testy {
		return out
	}
	kept := out[:0]
	for _, f := range out {
		if f.Category == CatSecret {
			if lock {
				continue
			}
			f.Severity = capTestSecretSeverity(f.Severity)
			f.Autofix = false
			f.Why += " " + testFileNote
		}
		kept = append(kept, f)
	}
	return kept
}

// capTestSecretSeverity caps a secret's severity at Medium: Critical and High
// become Medium, while Medium and Low stay as they are.
func capTestSecretSeverity(s Severity) Severity {
	if s == Critical || s == High {
		return Medium
	}
	return s
}

// ignoreKey starts a comment that silences findings: "sentinel:ignore <token>
// <reason>". The token is a category or "all", and the reason is required. The
// comment covers its own line and the line after it.
const ignoreKey = "sentinel:ignore"

var ignoreTokens = map[string]bool{"secret": true, "logic_in_client": true, "sourcemap": true, "endpoint_map": true, "prompt_leak": true, "debug_artifact": true, "all": true}

// ignoreToken returns the token of the first sentinel:ignore on line that has a
// known token and a reason, or "" when the line silences nothing.
func ignoreToken(line string) string {
	i := strings.Index(line, ignoreKey)
	if i < 0 {
		return ""
	}
	fields := strings.Fields(line[i+len(ignoreKey):])
	if len(fields) < 2 || !ignoreTokens[fields[0]] {
		return ""
	}
	for _, f := range fields[1:] {
		if strings.IndexFunc(f, isAlnumRune) >= 0 {
			return fields[0]
		}
	}
	return ""
}

func isAlnumRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// suppressFindings drops the findings a sentinel:ignore comment names.
func suppressFindings(out []Finding, text string, lines []string, loc func(line int) Location) []Finding {
	if !strings.Contains(text, ignoreKey) {
		return out
	}
	silenced := map[Location][]string{}
	for i, line := range lines {
		tok := ignoreToken(line)
		if tok == "" {
			continue
		}
		for n := i + 1; n <= i+2 && n <= len(lines); n++ {
			silenced[loc(n)] = append(silenced[loc(n)], tok)
		}
	}
	kept := out[:0]
	dropped := 0
	for _, f := range out {
		if silencedBy(silenced[f.Location], f.Category) {
			dropped++
			continue
		}
		kept = append(kept, f)
	}
	inlineSuppressed.Add(int64(dropped))
	return kept
}

// silencedBy reports whether one of tokens covers category c.
func silencedBy(tokens []string, c Category) bool {
	for _, t := range tokens {
		if t == "all" || t == string(c) {
			return true
		}
	}
	return false
}

// endpointFinding lists the API surface a bundle reveals, as one finding.
func endpointFinding(text string, loc func(line int) Location) []Finding {
	matches := endpointRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var paths []string
	for _, m := range matches {
		if !seen[m[1]] {
			seen[m[1]] = true
			paths = append(paths, m[1])
		}
	}
	sort.Strings(paths)
	ev := strings.Join(paths, ", ")
	if len(ev) > 160 {
		ev = ev[:157] + "…"
	}
	return []Finding{{
		Severity: endpointSeverity(paths),
		Category: CatEndpoints,
		Location: loc(lineOf(text, matches[0][0])),
		Evidence: ev,
		Why:      "The bundle hands a copier the route map: what exists and what to call.",
		Fix:      "Serve data through coarse, authenticated endpoints and keep admin routes off the client.",
		Autofix:  false,
	}}
}

// sensitiveRouteSegments mark routes a copier should not get for free. A route
// is sensitive when one of its segments is listed here, so "/api/admin/users"
// counts and "/api/adminpanel" does not.
var sensitiveRouteSegments = map[string]bool{"admin": true, "internal": true, "debug": true, "export": true, "secret": true, "billing": true, "actuator": true, "swagger": true}

// endpointSeverity is Medium when any revealed route has a sensitive segment,
// Low otherwise. It reads the full route list, not the truncated evidence.
func endpointSeverity(paths []string) Severity {
	for _, p := range paths {
		for _, seg := range strings.Split(strings.ToLower(p), "/") {
			if sensitiveRouteSegments[seg] || strings.HasPrefix(seg, "__") {
				return Medium
			}
		}
	}
	return Low
}

// logicFindings flags business rules visible in the code.
func logicFindings(text string, loc func(line int) Location) []Finding {
	idx := wordIndex(text)
	var out []Finding
	for _, s := range logicSignals {
		first := -1 // byte offset of the earliest matched word in the first group
		ok := true
		for gi, g := range s.all {
			n := 0
			for _, w := range g.words {
				off, hit := idx[w]
				if !hit {
					continue
				}
				n++
				if gi == 0 && (first < 0 || off < first) {
					first = off
				}
			}
			if n < g.need() {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if s.needsMath && !computesWith(text, s.all) {
			continue
		}
		out = append(out, Finding{
			Severity: High,
			Category: CatLogic,
			Location: loc(lineAt(text, first)),
			Evidence: s.name,
			Why:      s.why,
			Fix:      s.fix,
			Autofix:  false,
			Atoms:    logicAtoms(text),
		})
	}
	return out
}

// computesWith reports whether a line of text that holds a word from groups
// computes with it. Each line is read with comments and literal contents
// removed, so prose and strings never count, and the word must sit in that
// code. A number assigned to a field that repeats across records (ease: 2.36 in
// seed cards) is data, not a rule, and does not count. Two passes over the text,
// run only once the groups have matched.
func computesWith(text string, groups []logicGroup) bool {
	fields := recordFieldCounts(text)
	var sc codeScanner
	var code []byte
	for start := 0; start <= len(text); {
		end := strings.IndexByte(text[start:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += start
		}
		line := text[start:end]
		code = sc.strip(code[:0], line)
		if hasGroupWord(code, groups) && computes(code) && !isRecordField(line, fields) {
			return true
		}
		start = end + 1
	}
	return false
}

// recordFieldRe is a line that only assigns a number to a field: `ease: 2.36,`.
var recordFieldRe = regexp.MustCompile(`^\s*([\w$]+)\s*:\s*-?\d+(?:\.\d+)?\s*,?\s*(?://.*)?$`)

// recordFieldCounts counts, per field name, the lines that only assign it a
// number. A name that does so on three or more lines is a record field.
func recordFieldCounts(text string) map[string]int {
	var counts map[string]int
	for start := 0; start < len(text); {
		end := strings.IndexByte(text[start:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += start
		}
		if m := recordFieldRe.FindStringSubmatch(text[start:end]); m != nil {
			if counts == nil {
				counts = map[string]int{}
			}
			counts[m[1]]++
		}
		start = end + 1
	}
	return counts
}

// isRecordField reports a field-only line whose name repeats as a record field.
func isRecordField(line string, counts map[string]int) bool {
	if len(counts) == 0 {
		return false
	}
	m := recordFieldRe.FindStringSubmatch(line)
	return m != nil && counts[m[1]] >= 3
}

// Markers of computation, matched on code with comments and literals removed.
var (
	// mathOpRe is *, % or ** with an operand on each side, both spaced or both
	// unspaced. Pointer types (x *T) and dereferences (*p) have one side empty.
	mathOpRe = regexp.MustCompile(`[\w$)\]](?:\*\*|[*%])[\w$(]|[\w$)\]] +(?:\*\*|[*%]) +[\w$(]`)
	// divRe is a division. JSX closers (</b>) and self-closing tags (/>) have
	// no operand before or after the slash, so they do not match.
	divRe      = regexp.MustCompile(`[\w$)\]] *\/ *[\w$(]`)
	mathCallRe = regexp.MustCompile(`\b[Mm]ath\.\w+\(`)
	// decimalRe is a decimal literal such as a rate. A currency amount ($0.00)
	// is a displayed value, not a constant the code computes with.
	decimalRe = regexp.MustCompile(`(?:^|[^$\w.])\d+\.\d+`)
	// importRe matches an import or re-export line, whose * is not arithmetic.
	importRe = regexp.MustCompile(`^\s*(?:import\b|export\s*\*)`)
)

// computes reports whether code, one line with comments and literals removed,
// does arithmetic: an operator, a division, a Math call, or a decimal literal
// such as a rate.
func computes(code []byte) bool {
	if importRe.Match(code) {
		return false
	}
	return mathOpRe.Match(code) || divRe.Match(code) || mathCallRe.Match(code) || decimalRe.Match(code)
}

// hasGroupWord reports whether code contains a word from any of groups, read as
// a value. A word read off an object (line.discount, quote?.tax) is a field the
// code fetched, not a rule written here, so it does not count; see propertyAccess.
func hasGroupWord(code []byte, groups []logicGroup) bool {
	found := false
	eachWord(code, func(w []byte, off int) {
		if found || propertyAccess(code, off) {
			return
		}
		for _, g := range groups {
			for _, x := range g.words {
				if string(w) == x {
					found = true
					return
				}
			}
		}
	})
	return found
}

// propertyAccess reports whether the identifier holding the word at off is read
// off an object: a dot, or ?., sits before it, with optional blanks between. A
// spread (...word) is not a read off an object.
func propertyAccess(code []byte, off int) bool {
	i := off
	for i > 0 && isWordByte(code[i-1]) {
		i--
	}
	for i > 0 && (code[i-1] == ' ' || code[i-1] == '\t') {
		i--
	}
	if i == 0 || code[i-1] != '.' {
		return false
	}
	return i < 3 || string(code[i-3:i]) != "..."
}

// codeScanner removes comments and literal contents from source one line at a
// time. A block comment or a template literal may span lines, so its state
// carries from one line to the next. Literal contents become a space, which
// keeps the words on either side apart.
type codeScanner struct {
	block  bool    // inside /* ... */
	frames []frame // open template literals and ${ } holes, innermost last
}

type frame struct {
	template bool // the body of a template literal (false: a ${ } hole)
	depth    int  // braces opened inside a hole
}

// strip appends the code in line to dst and returns it.
func (s *codeScanner) strip(dst []byte, line string) []byte {
	for i := 0; i < len(line); {
		if s.block {
			if strings.HasPrefix(line[i:], "*/") {
				s.block = false
				i += 2
			} else {
				i++
			}
			continue
		}
		if n := len(s.frames); n > 0 && s.frames[n-1].template {
			switch line[i] {
			case '\\':
				i += 2
			case '`':
				s.frames = s.frames[:n-1]
				i++
			case '$':
				if i+1 < len(line) && line[i+1] == '{' {
					s.frames = append(s.frames, frame{})
					i += 2
				} else {
					i++
				}
			default:
				i++
			}
			continue
		}
		c := line[i]
		switch {
		case strings.HasPrefix(line[i:], "//"):
			return dst
		case strings.HasPrefix(line[i:], "/*"):
			s.block = true
			i += 2
		case c == '"' || c == '\'':
			for i++; i < len(line) && line[i] != c; i++ {
				if line[i] == '\\' {
					i++
				}
			}
			i++
			dst = append(dst, ' ')
		case c == '/' && startsRegex(dst):
			i = regexEnd(line, i)
			dst = append(dst, ' ')
		case c == '`':
			s.frames = append(s.frames, frame{template: true})
			i++
		case c == '}' && len(s.frames) > 0 && s.frames[len(s.frames)-1].depth == 0:
			s.frames = s.frames[:len(s.frames)-1]
			dst = append(dst, ' ')
			i++
		default:
			if n := len(s.frames); n > 0 {
				switch c {
				case '{':
					s.frames[n-1].depth++
				case '}':
					s.frames[n-1].depth--
				}
			}
			dst = append(dst, c)
			i++
		}
	}
	return dst
}

// startsRegex reports whether a "/" that follows the code dst starts a regex
// literal rather than dividing. A division follows an operand (a name, a
// number, a closing bracket); a regex follows an operator, an opening bracket,
// a keyword such as return, or nothing at all.
func startsRegex(dst []byte) bool {
	j := len(dst)
	for j > 0 && dst[j-1] == ' ' {
		j--
	}
	if j == 0 {
		return true
	}
	c := dst[j-1]
	if !isWordByte(c) {
		return c != ')' && c != ']'
	}
	k := j
	for k > 0 && isWordByte(dst[k-1]) {
		k--
	}
	switch string(dst[k:j]) {
	case "return", "typeof", "case", "in", "of", "void", "delete", "throw", "else", "do", "yield", "await":
		return true
	}
	return false
}

// regexEnd returns the index just past the regex literal that opens at line[i].
// A "/" inside a character class does not close it. A literal that never closes
// ends with the line.
func regexEnd(line string, i int) int {
	inClass := false
	for j := i + 1; j < len(line); j++ {
		switch c := line[j]; {
		case c == '\\':
			j++
		case c == '[':
			inClass = true
		case c == ']':
			inClass = false
		case c == '/' && !inClass:
			j++
			for j < len(line) && isWordByte(line[j]) {
				j++
			}
			return j
		}
	}
	return len(line)
}

// isWordByte reports whether c can be part of an identifier or number.
func isWordByte(c byte) bool {
	return isASCIILetter(c) || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

// wordIndex maps each lowercase word in text to the byte offset of its first
// occurrence. A word is a run of ASCII letters, split at camelCase and
// PascalCase boundaries: easeFactor reads as ease and factor, setInterval as
// set and interval, while release stays one word and syntax is not tax.
// Digits, underscores and punctuation separate words. One pass over the text;
// a word string is allocated only the first time it is seen.
func wordIndex(text string) map[string]int {
	idx := make(map[string]int)
	eachWord(text, func(w []byte, off int) {
		if _, seen := idx[string(w)]; !seen {
			idx[string(w)] = off
		}
	})
	return idx
}

// eachWord calls fn with the lowercase bytes and the start offset of each word
// in text, in order. The word slice is reused between calls, so fn must not
// keep it. Word boundaries are those of wordIndex.
func eachWord[T string | []byte](text T, fn func(word []byte, off int)) {
	var buf []byte
	for i := 0; i < len(text); {
		if !isASCIILetter(text[i]) {
			i++
			continue
		}
		start := i
		buf = buf[:0]
		for i < len(text) && isASCIILetter(text[i]) && (i == start || !wordBreakAt(text, i)) {
			buf = append(buf, toLowerASCII(text[i]))
			i++
		}
		fn(buf, start)
	}
}

// wordBreakAt reports whether a new word starts at text[i] inside a letter run:
// an upper-case letter after a lower-case one (easeFactor), or the last upper
// of an acronym that precedes a lower-case letter (HTMLParser).
func wordBreakAt[T string | []byte](text T, i int) bool {
	if !isUpperASCII(text[i]) {
		return false
	}
	if isLowerASCII(text[i-1]) {
		return true
	}
	return isUpperASCII(text[i-1]) && i+1 < len(text) && isLowerASCII(text[i+1])
}

func isASCIILetter(c byte) bool { return isUpperASCII(c) || isLowerASCII(c) }
func isUpperASCII(c byte) bool  { return 'A' <= c && c <= 'Z' }
func isLowerASCII(c byte) bool  { return 'a' <= c && c <= 'z' }

func toLowerASCII(c byte) byte {
	if isUpperASCII(c) {
		return c + ('a' - 'A')
	}
	return c
}

// lineAt returns the 1-based line containing the byte offset off.
func lineAt(text string, off int) int {
	return strings.Count(text[:off], "\n") + 1
}

// lineOf returns the 1-based line number containing substr.
func lineOf(text, substr string) int {
	i := strings.Index(text, substr)
	if i < 0 {
		return 0
	}
	return strings.Count(text[:i], "\n") + 1
}

// snippetAt returns a short window around match inside line, so evidence shows
// the identifier a leak sits next to rather than an entire minified line.
func snippetAt(line, match string, radius int) string {
	i := strings.Index(line, match)
	if i < 0 {
		return match
	}
	start, end := i-radius, i+len(match)+radius
	if start < 0 {
		start = 0
	}
	if end > len(line) {
		end = len(line)
	}
	return strings.TrimSpace(line[start:end])
}

// entropyOf is Shannon entropy in bits per character; used to catch
// credential-shaped values that no named rule claims.
func entropyOf(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	for _, r := range s {
		freq[r]++
	}
	n := float64(len([]rune(s)))
	var h float64
	for _, c := range freq {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// Entropy secret detection: a credential with no recognised prefix. The named
// rules above only know provider shapes, so a key minted by an internal service
// ("/api/v1/keys" -> "q7Kd…/0=") sails past them. The hard part is not finding
// random strings — a bundle is full of them — but staying silent about the ones
// that are not secrets, so every threshold below is chosen to be quiet.
const (
	// entropyMinLen is the shortest literal worth measuring. Provider keys and
	// service tokens are 20+ characters; UI words and CSS values are shorter.
	entropyMinLen = 20
	// entropyMaxLen caps the window so a prompt, a JSON blob or a whole template
	// literal is never mistaken for one value.
	entropyMaxLen = 120
	// entropyMinBits is bits per character. English prose sits around 3.5–4.2
	// (a whole sentence measures ~4.4 only because of its spaces and capitals,
	// which the alphabet rule rejects first), identifier chains around 3.9, and
	// a random token 4.7+. 4.2 splits them without guessing.
	entropyMinBits = 4.2
	// entropyMinClasses is how many of upper / lower / digit / symbol a value
	// must mix. Text and identifiers show one or two; a key shows at least two
	// and usually three.
	entropyMinClasses = 2
	// entropyAnchorChars is how far back a credential name may sit. It includes
	// the tail of the previous line because prettier formats
	// `export const OPENAI_API_KEY =` and its value on separate lines.
	entropyAnchorChars = 64
	// maxEntropyPerLine keeps a minified bundle from producing a wall of
	// unverifiable findings: one line, one value, and that value's line number
	// is what the user needs anyway.
	maxEntropyPerLine = 1
	// entropySymbols is the symbol set a credential is drawn from. Deliberately
	// narrow: space, comma, quotes, braces, #, %, @, ; and : are what prose,
	// CSS, JSON, lists, emails and URLs are made of.
	entropySymbols = "+/=_-."
)

var (
	// entropyAlphabetRe is the first filter: a credential is letters, digits and
	// entropySymbols only. Anything else is prose, CSS, markup, JSON, a list or a
	// URL with a scheme, and never a key.
	entropyAlphabetRe = regexp.MustCompile(`^[A-Za-z0-9+/=_.-]+$`)
	// entropyHexRe matches hex digests, hex ids and hex colour codes: 0-9a-f
	// only, any case, so a sha256 or a Git blob id never looks random.
	entropyHexRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	// entropyUUIDRe matches the dashed UUID shape (also a v4 id with a variant).
	entropyUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// entropyHashPrefixRe matches a hash that says so: npm lockfile integrity
	// strings ("sha512-<base64>") are the highest-entropy text in a normal repo
	// and are the single biggest source of entropy false positives.
	entropyHashPrefixRe = regexp.MustCompile(`(?i)^(?:sha\d{3}|sha1|md5|integrity)[-:]`)
	// entropyIdentRe matches a bare identifier or snake_case chain.
	entropyIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// entropyAnchorRe names the words a developer writes next to a secret. Kept
	// short on purpose: the longer this list, the more lines gain "context" they
	// do not really have. There is no leading word boundary so a camelCase name
	// counts too (clientSecret, signingKey), and the trailing one keeps
	// "tokenizer" or "secretive" from anchoring anything.
	entropyAnchorRe = regexp.MustCompile(`(?i)(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|pwd|credential|bearer|private[_-]?key|access[_-]?key|signing[_-]?key)\b`)
)

// entropyFileExts are suffixes that make a literal a file name, not a key.
var entropyFileExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".map": true,
	".json": true, ".ts": true, ".tsx": true, ".jsx": true, ".vue": true,
	".svelte": true, ".html": true, ".md": true, ".txt": true, ".go": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".ico": true, ".woff": true, ".woff2": true, ".wasm": true,
}

// literal is one quoted string found on a line, with where its content starts.
type literal struct {
	start int
	value string
}

// literalsOn appends to dst every quoted literal on one line. It is a character
// scan rather than a regex because minified code is full of \" and \' escapes:
// a regex that ignores them pairs the wrong quotes and reports the code between
// two strings as if it were a value.
func literalsOn(line string, dst []literal) []literal {
	for i := 0; i < len(line); i++ {
		quote := line[i]
		if quote != '"' && quote != '\'' && quote != '`' {
			continue
		}
		start := i + 1
		end := start
		for end < len(line) {
			if line[end] == '\\' {
				end += 2 // escaped character: it cannot close the literal
				continue
			}
			if line[end] == quote {
				break
			}
			end++
		}
		if end >= len(line) {
			// Unterminated on this line: a multi-line template or a stray quote.
			// Nothing after it can be trusted as a literal.
			return dst
		}
		if n := end - start; n >= entropyMinLen && n <= entropyMaxLen {
			dst = append(dst, literal{start: start, value: line[start:end]})
		}
		i = end
	}
	return dst
}

// entropyShape is what a value is made of, counted in one pass.
type entropyShape struct{ upper, lower, digit, symbol bool }

func shapeOf(s string) entropyShape {
	var sh entropyShape
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			sh.digit = true
		case r >= 'A' && r <= 'Z':
			sh.upper = true
		case r >= 'a' && r <= 'z':
			sh.lower = true
		case strings.ContainsRune(entropySymbols, r):
			sh.symbol = true
		}
	}
	return sh
}

// classes is how many character kinds the value mixes.
func (s entropyShape) classes() int {
	n := 0
	if s.upper {
		n++
	}
	if s.lower {
		n++
	}
	if s.digit {
		n++
	}
	if s.symbol {
		n++
	}
	return n
}

// strong is "high entropy with digits and symbols": the shape of a generated
// token, which is enough to report even when no credential word names it.
func (s entropyShape) strong() bool { return s.digit && s.symbol }

// entropySecretFindings reports at most one entropy-based secret per line, from
// literals already extracted by literalsOn. The caller has checked that no
// named rule claimed this line.
func entropySecretFindings(line, prev string, lits []literal, at Location) []Finding {
	if len(lits) == 0 {
		return nil
	}
	var out []Finding
	for _, lit := range lits {
		v := lit.value
		sh := shapeOf(v)
		if sh.classes() < entropyMinClasses || entropyOf(v) < entropyMinBits {
			continue
		}
		if suppressEntropyValue(v, sh) != "" {
			continue
		}
		// Build output is not skipped: a bundle can hold a real key. But an
		// unanchored value then has to look generated (digits and symbols), not
		// merely long.
		if !sh.strong() && !entropyAnchorRe.MatchString(anchorBefore(prev, line, lit.start)) {
			continue
		}
		out = append(out, Finding{
			Severity: Medium,
			Category: CatSecret,
			Location: at,
			Evidence: entropyEvidence(line, v),
			Why:      "A random-looking literal with no recognised prefix may still be a credential: anyone who reads the bundle can try it.",
			Fix:      "If it is a key, rotate it and move the call behind your server; if it is not, give it a readable name.",
			Autofix:  false,
		})
		if len(out) >= maxEntropyPerLine {
			break
		}
	}
	return out
}

// suppressEntropyValue reports why v must not be reported, or "" when it is a
// plausible credential. Every rule names a shape that is common, benign and
// entropy-rich; each one is a false positive this scan has actually seen.
func suppressEntropyValue(v string, sh entropyShape) string {
	switch {
	case !entropyAlphabetRe.MatchString(v):
		return "not a credential alphabet (prose, CSS, JSON, a list)"
	case entropyHexRe.MatchString(v):
		return "hex digest, id or colour"
	case entropyUUIDRe.MatchString(v):
		return "uuid"
	case entropyHashPrefixRe.MatchString(v):
		return "a hash that labels itself"
	case mostlyLowercase(v) && strings.ContainsAny(v, "/."):
		return "path, url, hostname or import path"
	case entropyFileExt(v) != "":
		return "file name"
	case entropyIdentRe.MatchString(v) && !sh.digit:
		return "identifier chain (camelCase/snake_case, no digits)"
	case mostlyLowercase(v) && entropyWordChain(v):
		return "word chain (DOM id, CSS class or property name)"
	case base64OfText(v):
		return "base64 of readable text"
	}
	return ""
}

// entropyWordChain reports whether v is words joined by -, _ or .: a DOM id, a
// CSS-module class, a property path. The rules above already name the credential
// shapes that look like this (a UUID, a provider key), and a key that is mere
// words has no entropy to report anyway. At least two parts have to be pure
// words, so a hyphenated token with a random tail ("acme-8f3a2c9e4b1d6f0a")
// still counts as a possible secret.
func entropyWordChain(v string) bool {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	if len(parts) < 2 {
		return false
	}
	words := 0
	for _, p := range parts {
		pure := p != ""
		for _, r := range p {
			if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
				pure = false
				break
			}
		}
		if pure {
			words++
		}
	}
	return words >= 2 && words*2 >= len(parts)
}

// mostlyLowercase is true when fewer than one letter in seven is upper case.
// Paths, URLs, hostnames and import paths are written in words; a base64
// credential mixes case within a few characters, so the two never overlap.
func mostlyLowercase(v string) bool {
	upper, lower := 0, 0
	for _, r := range v {
		switch {
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= 'a' && r <= 'z':
			lower++
		}
	}
	return upper*6 <= lower
}

// entropyFileExt returns the lower-cased suffix of v when it is a known file
// extension, so asset names ("index-BUdQhDau.js") are never secrets.
func entropyFileExt(v string) string {
	i := strings.LastIndexByte(v, '.')
	if i < 0 || i == len(v)-1 {
		return ""
	}
	ext := strings.ToLower(v[i:])
	if entropyFileExts[ext] {
		return ext
	}
	return ""
}

// base64OfText decodes v as base64 and reports whether the bytes are mostly
// printable ASCII. That is a value with words in it — an inline SVG, an encoded
// sentence — while a key decodes to noise: random bytes are printable barely a
// third of the time.
func base64OfText(v string) bool {
	if len(v) < 16 {
		return false
	}
	trimmed := strings.TrimRight(v, "=")
	enc := base64.RawStdEncoding
	if strings.ContainsAny(trimmed, "-_") {
		enc = base64.RawURLEncoding
	}
	dec, err := enc.DecodeString(trimmed)
	if err != nil || len(dec) < 8 {
		return false
	}
	printable := 0
	for _, b := range dec {
		if b >= 32 && b < 127 {
			printable++
		}
	}
	return printable*5 >= len(dec)*4
}

// anchorBefore returns the text that could name a literal: the characters just
// before it, plus the tail of the previous line.
func anchorBefore(prev, line string, start int) string {
	if start > entropyAnchorChars {
		return line[start-entropyAnchorChars : start]
	}
	head := line[:start]
	if prev == "" {
		return head
	}
	if len(prev) > entropyAnchorChars {
		prev = prev[len(prev)-entropyAnchorChars:]
	}
	return prev + " " + head
}

// entropyEvidence shows the assignment that anchors the value, never the value:
// the literal becomes the same [SECRET_n] placeholder ai.Redact emits, so the UI
// can display it and a cloud call can send it.
func entropyEvidence(line, value string) string {
	snippet := strings.Replace(snippetAt(line, value, 30), value, "[SECRET_1]", 1)
	return redactEvidence(snippet)
}
