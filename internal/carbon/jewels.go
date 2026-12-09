package carbon

// Crown-jewel heuristics: the code a copier most wants — pricing, quotes,
// scoring, licensing, gating and proprietary algorithms — found from the tree,
// deterministically, so the plan can cite a real file and line before any model
// has an opinion. Client is true when the file is part of what ships to the
// user (browser bundle, Electron renderer), which is the copy a copier reads.

import (
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// jewelTerms are the business words that mark sensitive logic: money, access
// and scoring. Case-insensitive.
var jewelTerms = []string{
	"pricing", "price", "quote", "discount", "score", "license",
	"plan", "tier", "entitlement", "algorithm", "multiplier", "royalty", "commission",
}

// jewelMoneyRes are the shapes of arithmetic on money or prices: a named money
// value multiplied by something, cent rounding, currency formatting.
var jewelMoneyRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:price|amount|subtotal|total|cost|multiplier|taxRate|discount|freight|qty|quantity|basePrice|rate)\b\s*(?:[-+*/]=?)`),
	regexp.MustCompile(`(?i)[-+*/]\s*(?:[A-Za-z_$][\w$]*\.)?(?:price|amount|subtotal|total|cost|multiplier|taxRate|discount|freight|qty|quantity|basePrice|rate)\b`),
	regexp.MustCompile(`(?i)toFixed\(\s*[0-9]\s*\)`),
	regexp.MustCompile(`(?i)style\s*:\s*['"]currency['"]`),
	regexp.MustCompile(`\bMath\.(?:round|floor|ceil)\(`),
}

// jewelJSFuncRes find function declarations in JS/TS. A module can declare the
// same function several ways; duplicates collapse by file+line+name.
var jewelJSFuncRes = []*regexp.Regexp{
	regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`),
	regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>`),
	regexp.MustCompile(`(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\(`),
}

// jewelGoFuncRe finds exported Go functions: sensitive math in a server is the
// logic a client bundle duplicates, and a copier reads it through the API.
var jewelGoFuncRe = regexp.MustCompile(`(?m)^func\s+([A-Za-z_][\w]*)\s*\(`)

// jewelGoMethodRe finds any Go function or method declaration with a body: a
// free function, a generic one or a method on a receiver. A file of type
// declarations and constants has no match.
var jewelGoMethodRe = regexp.MustCompile(`(?m)^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][\w]*)\s*[\[(]`)

// jewelMethodRe finds class and object methods in JS/TS: a name, a parameter
// list, an optional return type that is not an object literal, and an opening
// brace. Type and interface members end in ";" or ":", so they never match.
var jewelMethodRe = regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|private|protected|static|async|readonly|get|set)\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[A-Za-z_$][\w$.<>\[\]| ]*)?\s*\{`)

// jewelHasLogic reports whether a file holds executable code: at least one
// function or method body. Type aliases, interfaces, enums, imports and
// constants declare shapes, not rules, and are never a crown jewel.
func jewelHasLogic(body string, isGo bool) bool {
	if isGo {
		return jewelGoMethodRe.MatchString(body)
	}
	if len(jewelFunctions(body, false)) > 0 {
		return true
	}
	for _, loc := range jewelMethodRe.FindAllStringSubmatchIndex(body, -1) {
		// A top-level block statement is not a method; the name must be a real
		// declaration, not a keyword that happens to precede a brace.
		switch body[loc[2]:loc[3]] {
		case "if", "for", "while", "switch", "catch", "with", "return", "typeof", "else":
			continue
		}
		return true
	}
	return false
}

// jewelNetCallRe finds the request a thin wrapper forwards: fetch, axios, or
// one of the client helpers a data layer exposes (get, post, put, patch, del,
// request, send, an http client).
var jewelNetCallRe = regexp.MustCompile(`(?m)(?:\bfetch\s*[<(]|\baxios\b|\$fetch\s*[<(]|\b(?:get|post|put|patch|del|delete|head|request|send|http)\w*\s*[<(]|\.\s*(?:get|post|put|patch|del|delete|head|request|send)\s*[<(])`)

// jewelLiteralRe matches a quoted or template string, so the plumbing test
// reads code and not the endpoint paths and messages inside it.
var jewelLiteralRe = regexp.MustCompile("(?s)(?:\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`(?:\\\\.|[^`\\\\])*`)")

// jewelCommentRe matches a line or a block comment.
var jewelCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)

// jewelArithmeticRe matches arithmetic on values: multiplication, division,
// modulo, subtraction or a compound assignment. Building a path with + is
// request plumbing, so a bare + is not listed here; money added by name is
// caught by jewelMoneyRes instead.
var jewelArithmeticRe = regexp.MustCompile(`(?:[\w$)\]]\s*[*/%]\s*[\w$(]|[\w$)\]]\s*-\s*[\w$(]|\+=|-=|\*=|/=|%=|\+\+|--)`)

// jewelLoopRe matches a loop or a pass over business data: a wrapper that
// aggregates, filters or sorts has its own rules and is not a passthrough.
var jewelLoopRe = regexp.MustCompile(`(?:\b(?:for|while)\s*\(|\bdo\s*\{|\.\s*(?:forEach|map|filter|reduce|sort|find|findIndex|some|every)\s*\(|\bswitch\s*\()`)

// jewelCompareRe matches a comparison. Generic type arguments (get<Quote[]>) are
// not comparisons, so < and > only count with space on both sides.
var jewelCompareRe = regexp.MustCompile(`(?:===|!==|==|!=|<=|>=|\s[<>]\s)`)

// jewelJSXRe recognizes a component body: markup, a hook, or a className. A
// React screen names its data ("quotes") but renders it; it is not the logic.
var jewelJSXRe = regexp.MustCompile(`</[A-Za-z]|className=|<[A-Z][A-Za-z0-9]*[\s/>]|use(?:State|Effect|Memo|Callback)\(`)

// jewelLogicPathRe marks the folders and file names where business rules
// conventionally live. A hit is a weak signal, not proof.
var jewelLogicPathRe = regexp.MustCompile(`(?:^|/)(?:lib|libs|core|domain|logic|services?|billing|pricing|license|entitlement)(?:/|\.|$)`)

// jewelIdentifierRe splits a body into identifier tokens, so a term inside a
// name (computeQuote) is scored differently from the same word in a comment.
var jewelIdentifierRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// jewelImpure are the tokens that make a function environment-bound: it reads
// the DOM, the network, storage or env. Such a function is still a crown jewel,
// but "long pure function" no longer applies.
var jewelImpure = []string{
	"document.", "window.", "localStorage", "sessionStorage", "fetch(",
	"XMLHttpRequest", "await ", "navigator.", "React.", "useState", "useEffect",
	"process.env", "console.", "http.", "os.", "log.", "time.Now", "rand.",
	"db.", "req.", "res.",
}

// FindCrownJewels ranks the code worth protecting. It reads only the project's
// own source, skips tests and dependencies, and returns at most 20 entries
// ordered by how much a copier gains from them (client-side first).
func FindCrownJewels(root string, p Profile) []CrownJewel {
	root = strings.TrimSpace(root)
	if root == "" {
		return []CrownJewel{}
	}
	files := profileWalk(root)
	scopes := jewelScopes(root, p, files)

	type candidate struct {
		jewel CrownJewel
		score int
	}
	var found []candidate
	seen := map[string]bool{}
	read := 0

	for _, file := range files {
		if read >= 400 {
			break
		}
		if file.size > 300<<10 {
			continue
		}
		client, server := jewelFileRole(file.rel, scopes)
		if !client && !server {
			continue
		}
		switch file.ext {
		case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".go", ".rs", ".py":
		default:
			continue
		}
		if jewelSkippedPath(file.rel) {
			continue
		}
		body := string(profileRead(root, file.rel))
		if body == "" {
			continue
		}
		read++

		// A module that only declares type aliases, interfaces, enums, imports
		// and constants has no rules to copy, however many sensitive words it
		// names. Only a function or method body counts as logic.
		if !jewelHasLogic(body, file.ext == ".go") {
			continue
		}

		fileTerms := jewelTermHits(body)
		fileMath := jewelMathHits(body)
		if fileTerms == 0 && fileMath == 0 {
			continue
		}

		entries := jewelFunctions(body, file.ext == ".go")
		emitted := false
		perFile := 0
		for _, e := range entries {
			if perFile >= 3 {
				break
			}
			termHits := jewelTermHits(e.body)
			mathHits := jewelMathHits(e.body)
			longPure := jewelLongPure(e.body, 12)
			if termHits == 0 && mathHits == 0 && !(longPure && fileTerms > 0) {
				continue
			}
			// A component that only renders names it data ("Quotes") is UI, not
			// logic. Money math inside a component still makes it a jewel.
			if jewelJSXRe.MatchString(e.body) && mathHits == 0 {
				continue
			}
			// A client function that only forwards a request names its endpoint
			// after the domain word but holds none of the rule: the server owns
			// that logic, and a copier learns nothing from the wrapper.
			if client && jewelPassthrough(e.body) {
				continue
			}
			name := e.name
			if name == "" || name == "main" || name == "init" {
				continue
			}
			key := file.rel + ":" + strconv.Itoa(e.line) + ":" + name
			if seen[key] {
				continue
			}
			score := termHits*3 + jewelMin(mathHits, 3)*2 + jewelBool(longPure)*3 + jewelBool(e.exported)
			if client {
				score += 7
			}
			if jewelLogicPathRe.MatchString(strings.ToLower(file.rel)) {
				score += 3
			}
			if jewelJSXRe.MatchString(e.body) {
				score -= 8
			}
			if strings.Count(e.body, "\n") > 120 {
				// A 200-line seeding or bootstrap function mentions the domain
				// words, but it is not the rule a copier is after.
				score -= 6
			}
			if score < 5 {
				continue
			}
			perFile++
			seen[key] = true
			found = append(found, candidate{
				jewel: CrownJewel{
					File:   file.rel,
					Line:   e.line,
					Name:   name,
					Why:    jewelWhy(name, termHits, mathHits, client),
					Client: client,
				},
				score: score,
			})
			emitted = true
		}
		if emitted {
			continue
		}
		// No single function stands out: cite the line that carries the term
		// itself, which is where the plan's evidence points.
		//
		// A client module of request wrappers names the domain in its endpoint
		// paths and type parameters while deciding nothing; the module entry
		// would point at the wrapper's plumbing, so the file earns no jewel.
		if client && !jewelFileHasRule(entries) {
			continue
		}
		line, hit := jewelFirstTermLine(body)
		if hit == "" {
			continue
		}
		key := file.rel + ":" + strconv.Itoa(line) + ":module"
		if seen[key] {
			continue
		}
		score := fileTerms*3 + jewelMin(fileMath, 3)*2
		if client {
			score += 5
		}
		if jewelLogicPathRe.MatchString(strings.ToLower(file.rel)) {
			score += 3
		}
		if jewelJSXRe.MatchString(body) {
			// A file whose top level is markup is a screen, not a rules module;
			// its math is display, and the rules it renders live elsewhere.
			continue
		}
		if score < 7 {
			continue
		}
		seen[key] = true
		found = append(found, candidate{
			jewel: CrownJewel{
				File:   file.rel,
				Line:   line,
				Name:   jewelModuleName(file.rel),
				Why:    jewelWhy(jewelModuleName(file.rel), fileTerms, fileMath, client),
				Client: client,
			},
			score: score,
		})
	}

	sort.Slice(found, func(i, j int) bool {
		if found[i].score != found[j].score {
			return found[i].score > found[j].score
		}
		if found[i].jewel.File != found[j].jewel.File {
			return found[i].jewel.File < found[j].jewel.File
		}
		return found[i].jewel.Line < found[j].jewel.Line
	})
	if len(found) > 20 {
		found = found[:20]
	}
	out := make([]CrownJewel, len(found))
	for i := range found {
		out[i] = found[i].jewel
	}
	return out
}

// jewelScopeSet says which folders ship to the client and which files are
// server code.
type jewelScopeSet struct {
	client []string // root-relative dirs
	server []string // root-relative files
}

// jewelScopes decides which folders ship to the client and which are server
// code. A frontend package's folder ships (that is what the bundler builds); a
// root-level app ships src/, app/ or components/ when they exist, so an Express
// server next to the UI is not mistaken for client code.
func jewelScopes(root string, p Profile, files []profileFile) jewelScopeSet {
	var scopes jewelScopeSet
	dirs := map[string]bool{}
	top := map[string]bool{}
	for _, file := range files {
		if i := strings.IndexByte(file.rel, '/'); i > 0 {
			top[file.rel[:i]] = true
		}
	}
	addScope := func(dir string) {
		if dir != "" && !dirs[dir] {
			dirs[dir] = true
			scopes.client = append(scopes.client, dir)
		}
	}

	// Read only the depth-one and root package.json files: that is where a
	// bundle's entry package lives.
	for _, file := range files {
		if path.Base(file.rel) != "package.json" || file.depth > 2 {
			continue
		}
		var m profilePackageJSON
		if body := profileRead(root, file.rel); len(body) > 0 {
			if json.Unmarshal(body, &m) != nil {
				continue
			}
		}
		if !profileFrontendPkg(m) && !m.has("electron") {
			continue
		}
		dir := path.Dir(file.rel)
		if dir == "" {
			dir = "."
		}
		if dir != "." {
			addScope(dir)
			continue
		}
		// A root package: prefer its source folders, and fall back to the root.
		added := false
		for _, name := range []string{"src", "app", "components", "renderer"} {
			if top[name] {
				addScope(name)
				added = true
			}
		}
		if !added {
			addScope(".")
		}
	}
	if len(scopes.client) == 0 && p.Framework == "static" {
		addScope(".")
	}

	// Server code: Go sources outside the client scope, and JS/TS servers in
	// the conventional server folders.
	for _, file := range files {
		switch file.ext {
		case ".go":
			if scanPathUnder(file.rel, scopes.client) || strings.HasSuffix(file.rel, "_test.go") {
				continue
			}
			scopes.server = append(scopes.server, file.rel)
		case ".rs", ".py":
			if !scanPathUnder(file.rel, scopes.client) {
				scopes.server = append(scopes.server, file.rel)
			}
		case ".ts", ".js", ".mjs", ".cjs":
			for _, dir := range []string{"server", "api", "backend", "src/server"} {
				if file.rel == dir || strings.HasPrefix(file.rel, dir+"/") {
					scopes.server = append(scopes.server, file.rel)
					break
				}
			}
		}
	}
	return scopes
}

// jewelFileRole reports whether a path is client or server code for this app.
// A path in both scopes is client: what ships is what a copier reads.
func jewelFileRole(rel string, scopes jewelScopeSet) (client, server bool) {
	if scanPathUnder(rel, scopes.client) {
		return true, false
	}
	for _, s := range scopes.server {
		if s == rel {
			return false, true
		}
	}
	return false, false
}

// scanPathUnder reports rel under any of dirs ("." matches everything). It is
// shared by the jewel scope check and Scan's grep filter.
func scanPathUnder(rel string, dirs []string) bool {
	for _, dir := range dirs {
		if dir == "." || rel == dir || strings.HasPrefix(rel, dir+"/") {
			return true
		}
	}
	return false
}

// jewelSkippedPath filters tests, type declarations and build config: none of
// them is the business logic a copier rebuilds.
func jewelSkippedPath(rel string) bool {
	base := path.Base(rel)
	if strings.HasSuffix(rel, "_test.go") || strings.HasSuffix(base, ".d.ts") {
		return true
	}
	for _, suffix := range []string{".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.tsx", ".spec.js"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	for _, part := range strings.Split(rel, "/") {
		switch part {
		case "__tests__", "tests", "__mocks__", "e2e", "testdata",
			"seed", "gen", "scripts", "tools", "examples", "example":
			return true
		}
	}
	switch base {
	case "vite.config.ts", "vite.config.js", "vitest.config.ts", "tailwind.config.js",
		"tailwind.config.ts", "postcss.config.js", "playwright.config.ts", "eslint.config.js":
		return true
	}
	return false
}

// jewelFunc is one function found in a file: where it starts, its body, whether
// it is exported and its name.
type jewelFunc struct {
	name     string
	line     int
	body     string
	exported bool
}

// jewelFunctions extracts candidate functions from a source file. Bodies are
// found by brace matching from the declaration; a function whose braces cannot
// be matched falls back to the text up to the cap, so one odd file cannot stop
// the scan.
func jewelFunctions(body string, isGo bool) []jewelFunc {
	patterns := jewelJSFuncRes
	if isGo {
		patterns = []*regexp.Regexp{jewelGoFuncRe}
	}
	var out []jewelFunc
	seen := map[int]bool{}
	for _, re := range patterns {
		for _, loc := range re.FindAllStringSubmatchIndex(body, -1) {
			name := ""
			if len(loc) >= 4 && loc[2] >= 0 {
				name = body[loc[2]:loc[3]]
			}
			start := loc[0]
			line := strings.Count(body[:start], "\n") + 1
			if seen[line] {
				continue
			}
			seen[line] = true
			exported := isGo || strings.Contains(body[loc[0]:loc[1]], "export")
			out = append(out, jewelFunc{
				name:     name,
				line:     line,
				body:     jewelFunctionBody(body, loc[1]),
				exported: exported,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out
}

// jewelFunctionBody returns the text from after a declaration to its closing
// brace, or to the end of the line for an expression-bodied arrow.
func jewelFunctionBody(body string, from int) string {
	if from >= len(body) {
		return ""
	}
	open := strings.IndexByte(body[from:], '{')
	if open < 0 {
		end := strings.IndexByte(body[from:], '\n')
		if end < 0 {
			return body[from:]
		}
		return body[from : from+end]
	}
	depth := 0
	for i := from + open; i < len(body); i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return body[from : i+1]
			}
		}
	}
	if len(body)-from > 64<<10 {
		return body[from : from+64<<10]
	}
	return body[from:]
}

// jewelTermWordRes match a term as a whole word (plus a plain plural), so
// "planner" in a note about query planners is not read as "plan".
var jewelTermWordRes = func() map[string]*regexp.Regexp {
	m := make(map[string]*regexp.Regexp, len(jewelTerms))
	for _, term := range jewelTerms {
		m[term] = regexp.MustCompile(`\b` + term + `s?\b`)
	}
	return m
}()

// jewelTermHits scores the sensitive words in a body. A term that is a whole
// segment of an identifier (basePrice, computeQuote, dayPlan) is the signal that
// matters; the same word in prose counts for much less. The count is capped so
// one long comment cannot dominate.
func jewelTermHits(body string) int {
	lower := strings.ToLower(body)
	segments := map[string]bool{}
	for _, id := range jewelIdentifierRe.FindAllString(body, -1) {
		for _, seg := range jewelIdentifierSegments(id) {
			segments[seg] = true
		}
	}
	idHits, textHits := 0, 0
	for _, term := range jewelTerms {
		if segments[term] || segments[term+"s"] || segments[term+"es"] {
			idHits++
		}
		if jewelTermWordRes[term].MatchString(lower) {
			textHits++
		}
	}
	// Prose can mention every term once; that is not logic. Identifiers carry
	// the weight, prose a small nudge.
	return jewelMin(idHits, 4)*3 + jewelMin(textHits, 3)
}

// jewelIdentifierSegments splits an identifier into its words: basePrice and
// base_price both yield "base" and "price". A term only counts when it is one
// of those words, not a substring of a longer one.
func jewelIdentifierSegments(id string) []string {
	id = strings.TrimPrefix(id, "$")
	var out []string
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			out = append(out, strings.ToLower(b.String()))
			b.Reset()
		}
	}
	prevLower := false
	for _, r := range id {
		switch {
		case r == '_' || r == '-' || r == '$':
			flush()
			prevLower = false
			continue
		case unicode.IsUpper(r) && prevLower:
			flush()
		}
		b.WriteRune(r)
		prevLower = unicode.IsLower(r) || unicode.IsDigit(r)
	}
	flush()
	return out
}

// jewelMathHits counts the money-math shapes in a body.
func jewelMathHits(body string) int {
	n := 0
	for _, re := range jewelMoneyRes {
		n += len(re.FindAllString(body, -1))
	}
	return n
}

// jewelPassthrough reports whether a client function body only forwards a
// request: it calls the network and returns the answer, with no arithmetic, no
// pass over business data and no decision of its own. Such a wrapper ships an
// endpoint path, not a rule, so a copier gains nothing from it.
func jewelPassthrough(body string) bool {
	code := jewelStripLiterals(body)
	// The body must make a request and use its answer; anything else is not a
	// wrapper, whatever it is.
	if !jewelNetCallRe.MatchString(code) {
		return false
	}
	// A statement body has to hand the answer back; an expression-bodied arrow
	// is the call itself, so there is no return to look for.
	if i := strings.IndexByte(code, '{'); i >= 0 {
		if !strings.Contains(code[i:], "return") && !strings.Contains(code[i:], "await") {
			return false
		}
	}
	if jewelMathHits(code) > 0 || jewelArithmeticRe.MatchString(code) {
		return false
	}
	if jewelLoopRe.MatchString(code) {
		return false
	}
	// A guard that turns a bad response into an error is plumbing; splitting
	// on the answer is a rule.
	if guards := strings.Count(code, "if ") + strings.Count(code, "if("); guards > 2 {
		return false
	}
	return !jewelComparesBusiness(code)
}

// jewelStripLiterals removes strings and comments, leaving the code a plumbing
// check can read: an endpoint path or a message is data, not logic.
func jewelStripLiterals(body string) string {
	code := jewelLiteralRe.ReplaceAllString(body, `""`)
	return jewelCommentRe.ReplaceAllString(code, "")
}

// jewelComparesBusiness reports whether code branches on a business value: a
// comparison with a sensitive word on either side of it.
func jewelComparesBusiness(code string) bool {
	for _, loc := range jewelCompareRe.FindAllStringIndex(code, -1) {
		from, to := loc[0]-40, loc[1]+40
		if from < 0 {
			from = 0
		}
		if to > len(code) {
			to = len(code)
		}
		window := strings.ToLower(code[from:to])
		for _, term := range jewelTerms {
			if strings.Contains(window, term) {
				return true
			}
		}
	}
	return false
}

// jewelFileHasRule reports whether a client file has a function that both does
// more than forward a request and carries a sensitive word or money arithmetic.
// Only such a file earns the module-level entry, which stands in for a rule no
// single function states.
func jewelFileHasRule(entries []jewelFunc) bool {
	for _, e := range entries {
		if jewelPassthrough(e.body) {
			continue
		}
		if jewelTermHits(e.body) > 0 || jewelMathHits(e.body) > 0 {
			return true
		}
	}
	return false
}

// jewelLongPure reports a body long enough to hold real rules and free of DOM,
// network, storage and env access.
func jewelLongPure(body string, minLines int) bool {
	if strings.Count(body, "\n")+1 < minLines {
		return false
	}
	for _, bad := range jewelImpure {
		if strings.Contains(body, bad) {
			return false
		}
	}
	return true
}

// jewelFirstTermLine finds the first line that carries a sensitive word, which
// is the line the plan cites when no function stands out.
func jewelFirstTermLine(body string) (int, string) {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		lower := strings.ToLower(line)
		for _, term := range jewelTerms {
			if strings.Contains(lower, term) {
				return i + 1, term
			}
		}
	}
	return 0, ""
}

// jewelModuleName is the file's name without its extension.
func jewelModuleName(rel string) string {
	base := path.Base(rel)
	return strings.TrimSuffix(base, path.Ext(base))
}

// jewelWhy explains in one plain sentence why a copier wants this.
func jewelWhy(name string, terms, math int, client bool) string {
	var b strings.Builder
	b.WriteString(name)
	if terms > 0 {
		b.WriteString(" carries business rules a copier would rebuild")
	} else {
		b.WriteString(" does business arithmetic a copier would rebuild")
	}
	if math > 0 && terms > 0 {
		b.WriteString(" and the math that applies them")
	}
	if client {
		b.WriteString("; it ships to the browser, so it can be read from the bundle")
	} else {
		b.WriteString("; it runs on your server, but its answers are visible through the API")
	}
	b.WriteString(".")
	return b.String()
}

// jewelMin is the two-value minimum, so the scoring reads as arithmetic.
func jewelMin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// jewelBool turns a condition into the score it adds.
func jewelBool(v bool) int {
	if v {
		return 1
	}
	return 0
}
