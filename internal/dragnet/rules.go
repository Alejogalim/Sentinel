package dragnet

import (
	"encoding/base64"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// secretRule is a named credential pattern. Kept deliberately close to the
// shapes real providers ship, so the scan finds what an attacker would.
type secretRule struct {
	name     string
	re       *regexp.Regexp
	severity Severity
	why      string
	fix      string
}

var secretRules = []secretRule{
	{
		name: "OpenAI-style API key", severity: Critical,
		re:  regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b`),
		why: "Anyone who opens devtools can read this key and spend your account.",
		fix: "Move the call behind your server and keep the key in the environment there.",
	},
	{
		name: "AWS access key", severity: Critical,
		re:  regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		why: "A leaked AWS key is a billing incident waiting to happen.",
		fix: "Rotate the key, remove it from the client, and put signing on the server.",
	},
	{
		name: "GitHub token", severity: Critical,
		re:  regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		why: "This token can read or write your repositories.",
		fix: "Revoke it, then issue a scoped token to a backend service only.",
	},
	{
		name: "Google API key", severity: High,
		re:  regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`),
		why: "Quota theft: anyone can bill your project until the key is capped or removed.",
		fix: "Restrict the key by referrer/API and move privileged calls to the server.",
	},
	{
		name: "Stripe secret key", severity: Critical,
		re:  regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b`),
		why: "A secret key in the bundle can move money.",
		fix: "Use a publishable key in the client and keep the secret key server-side.",
	},
	{
		name: "Private key", severity: Critical,
		re:  regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		why: "A private key in a shipped file compromises everything it signs.",
		fix: "Remove the key from the repo, rotate it, and load it from a secret store.",
	},
	{
		name: "Credential assignment", severity: High,
		re:  regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\b["']?\s*[:=]\s*["'][^"']{12,}["']`),
		why: "A credential literal in client code is readable by every visitor.",
		fix: "Read it from the environment on the server; never ship it to the browser.",
	},
}

// promptRe matches a behavioural instruction embedded in shipped code. It does
// not require quotes: prompts routinely contain apostrophes ("StudyForge's"),
// which breaks quote-delimited matching.
var promptRe = regexp.MustCompile(`(?i)\byou (?:are|act as)\b[^"\n]{15,300}`)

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

// logicSignals are the "this belongs on the server" signals we can see without
// a model: a decision table or pricing maths living in client code.
var logicSignals = []struct {
	name string
	any  [][]string // every group must appear at least once
	why  string
	fix  string
}{
	{
		name: "spaced-repetition scheduling",
		any: [][]string{
			{`again`, `hard`, `good`, `easy`},
			{`interval`, `ease`},
		},
		why: "The scheduling rules are your product's core; a copier can lift them and skip the work.",
		fix: "Move scheduling behind an API that returns the next due date.",
	},
	{
		name: "pricing engine",
		any: [][]string{
			{`discount`},
			{`freight`, `tax`},
		},
		why: "Pricing rules in the bundle let a competitor read your margins and copy your quoting.",
		fix: "Compute prices on the server and send only the totals to the client.",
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

// analyzeText runs the text rules that make sense for one file or asset.
// loc builds a Location for a given 1-based line.
func analyzeText(text string, kind ContentKind, loc func(line int) Location) []Finding {
	var out []Finding
	lines := strings.Split(text, "\n")

	// litBuf is reused across lines so a scan of a minified bundle does not
	// allocate one slice per literal.
	var litBuf []literal

	for i, line := range lines {
		claimed := false
		for _, r := range secretRules {
			if m := r.re.FindString(line); m != "" {
				claimed = true
				out = append(out, Finding{
					Severity: r.severity,
					Category: CatSecret,
					Location: loc(i + 1),
					Evidence: redactEvidence(snippetAt(line, m, 30)),
					Why:      r.why,
					Fix:      r.fix,
					Autofix:  true,
				})
			}
		}
		if kind == KindDoc {
			continue
		}
		// Entropy only for lines no named rule already claimed, so one
		// credential is never reported twice: the prefix rule is the loud one.
		if !claimed {
			prev := ""
			if i > 0 {
				prev = lines[i-1]
			}
			litBuf = literalsOn(line, litBuf[:0])
			out = append(out, entropySecretFindings(line, prev, litBuf, loc(i+1))...)
		}
		if m := promptRe.FindString(line); m != "" {
			out = append(out, Finding{
				Severity: High,
				Category: CatPrompt,
				Location: loc(i + 1),
				Evidence: redactEvidence(m),
				Why:      "Your system prompt ships with the app; anyone can reuse or jailbreak it.",
				Fix:      "Move prompt assembly to the server and send only the user's text.",
				Autofix:  false,
			})
		}
		for _, d := range debugRes {
			if m := d.re.FindString(line); m != "" {
				out = append(out, Finding{
					Severity: Low,
					Category: CatDebug,
					Location: loc(i + 1),
					Evidence: redactEvidence(snippetAt(line, m, 40)),
					Why:      "Debug output leaks internals and slows the bundle down.",
					Fix:      "Strip debug statements for production builds.",
					Autofix:  true,
				})
				break
			}
		}
	}

	if m := sourcemapRe.FindStringSubmatch(text); m != nil {
		out = append(out, Finding{
			Severity: High,
			Category: CatSourcemap,
			Location: loc(lineOf(text, m[0])),
			Evidence: redactEvidence(m[0]),
			Why:      "With a source map, your original source is one devtools click away.",
			Fix:      "Build production without sourcemaps, or upload them privately.",
			Autofix:  true,
		})
	}

	if kind == KindDoc {
		return out
	}
	out = append(out, endpointFinding(text, loc)...)
	out = append(out, logicFindings(text, loc)...)
	return out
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
		Severity: Medium,
		Category: CatEndpoints,
		Location: loc(lineOf(text, matches[0][0])),
		Evidence: ev,
		Why:      "The bundle hands a copier the route map: what exists and what to call.",
		Fix:      "Serve data through coarse, authenticated endpoints and keep admin routes off the client.",
		Autofix:  false,
	}}
}

// logicFindings flags business rules visible in the code.
func logicFindings(text string, loc func(line int) Location) []Finding {
	lower := strings.ToLower(text)
	var out []Finding
	for _, s := range logicSignals {
		ok := true
		for _, group := range s.any {
			found := false
			for _, word := range group {
				if strings.Contains(lower, word) {
					found = true
					break
				}
			}
			if !found {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		out = append(out, Finding{
			Severity: High,
			Category: CatLogic,
			Location: loc(lineOf(text, findAnyWord(lower, s.any[0]))),
			Evidence: s.name,
			Why:      s.why,
			Fix:      s.fix,
			Autofix:  false,
		})
	}
	return out
}

func findAnyWord(lower string, words []string) string {
	for _, w := range words {
		if i := strings.Index(lower, w); i >= 0 {
			return lower[i:]
		}
	}
	return lower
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

// redactEvidence scrubs anything secret-shaped out of a finding's evidence so
// the UI can show it and a cloud call can send it.
func redactEvidence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:157] + "…"
	}
	red, _ := ai.Redact(s)
	return red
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
