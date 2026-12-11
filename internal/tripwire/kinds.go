package tripwire

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/store"
)

// The mark kinds. They are the shapes a copying agent actually carries: the
// code identifiers survive in a source copy, and the app-visible ones (copy,
// seed, route, response field, CSS name, page tag, storage key, error text,
// config constant) also survive a rendered-page or API scrape, which is where
// the real clones are made. See docs/archive/superpowers/specs/2026-12-08-tripwire-research.md.
const (
	KindCopy          = "copy"           // visible text on a screen users reach
	KindRecord        = "record"         // a whole catalogue row for the app's own data source
	KindSeed          = "seed"           // id of one extra data row (kept: old sets carry it)
	KindRoute         = "route"          // an API route registered under the app's own prefix
	KindResponseField = "response_field" // a compound key emitted by a served handler
	KindCSS           = "css"            // a custom property (and class) in the shipped stylesheet
	KindMeta          = "meta"           // a page tag in index.html
	KindStorage       = "storage"        // a storage key the app writes
	KindError         = "error"          // a specific error sentence with a code token
	KindConfig        = "config"         // a number or limit the UI displays
	KindFunction      = "function"       // an exported helper / handler name
	KindField         = "field"          // an exported value or struct field name
	KindEndpoint      = "endpoint"       // the decoy route the patch registers
	KindSKU           = "sku"            // the decoy product code
)

// markKinds is every kind Validate knows, in the order the UI groups them:
// the app-visible marks first, the code marks last.
var markKinds = []string{
	KindCopy, KindRecord, KindConfig, KindError, KindStorage, KindCSS, KindMeta,
	KindSeed, KindRoute, KindResponseField,
	KindFunction, KindField, KindEndpoint, KindSKU,
}

// autoKinds are the kinds the deterministic patch plants by itself. Everything
// else needs an agent (or a person) because it has to land inside a screen, a
// seed file or a handler body the tool will not guess at.
// A record is on the list because the patch can insert one into the app's own
// JSON data file by itself; when the app keeps its data somewhere the patch
// cannot parse (a TS array, a database seed) the record is left for an agent,
// exactly as a copy sentence is.
var autoKinds = []string{KindFunction, KindField, KindEndpoint, KindSKU, KindCSS, KindMeta, KindRecord}

// AutoKinds lists the kinds Preview/Apply place without an agent.
func AutoKinds() []string {
	out := make([]string, len(autoKinds))
	copy(out, autoKinds)
	return out
}

// IsKind reports whether kind is one Generate and Validate produce.
func IsKind(kind string) bool {
	for _, k := range markKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// markRes are the per-kind shapes. Each one is what the corresponding generated
// templates emit, so a value that passes here can be planted as written.
var markRes = map[string]*regexp.Regexp{
	// A lowerCamel helper ending in a version, e.g. reconcileQuotaCursorV7.
	KindFunction: regexp.MustCompile(`^[a-z][A-Za-z0-9]*V[0-9]+$`),
	// An exported value or struct field: PascalCase, a version and a base32 tail
	// so two apps (and two sets) cannot land on the same name. The tail is the
	// fix for the measured 7.4 % field collision.
	KindField: regexp.MustCompile(`^[A-Z][A-Za-z0-9]*V[0-9]+[A-Z2-7]{4}$`),
	// A path below the app's own API prefix with a base32 tail.
	KindEndpoint: regexp.MustCompile(`^/[A-Za-z0-9][A-Za-z0-9/_.-]*-[A-Z2-7]{4}$`),
	// A route the app registers itself, e.g. /api/quotes/rail-cursor-PQ7K.
	KindRoute: regexp.MustCompile(`^/[A-Za-z0-9][A-Za-z0-9/_.-]*-[A-Z2-7]{4}$`),
	// The decoy product code: SF-9751-Q.
	KindSKU: regexp.MustCompile(`^[A-Z]{2,4}-[0-9]{4,5}-[A-Z]$`),
	// A seed row id: forge-deck-8841-PQ7K.
	KindSeed: regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)+-[A-Z2-7]{4}$`),
	// A compound camelCase response key with a base32 tail.
	KindResponseField: regexp.MustCompile(`^[a-z][A-Za-z0-9]*[A-Z2-7]{4}$`),
	// A CSS custom property name in the app's own naming style: two or three
	// ordinary words, optionally with the small number a design token carries
	// ("--radius-2"), and no random tail. The rule that uses it is what makes it
	// evidence, not the name's entropy.
	KindCSS: regexp.MustCompile(`^--[a-z][a-z0-9]*(?:-[a-z0-9]+)+$`),
	// A page tag content value, and a storage key: the app's own key shape, plain
	// words plus at most a small version number.
	KindMeta:    regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`),
	KindStorage: regexp.MustCompile(`^[a-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*){1,3}(?:\.v[0-9]{1,2})?$`),
	// A number the UI displays exactly as written: a tax rate, a freight fee, a
	// page size. It is short on purpose; the value is what a clone has to
	// reproduce to look the same, and a copier that invents its own numbers is
	// what it catches.
	KindConfig: displayedValueRe,
}

// displayedValueRe is the shape of a value a screen prints: an optional currency
// sign, digits with optional thousands separators and decimals, then an optional
// percent sign or unit word.
var displayedValueRe = regexp.MustCompile(`^(?:[$]|[0-9])[0-9,]*(?:\.[0-9]{1,2})?(?:%|\s[a-z]{2,10})?$`)

// MinMarkLen and MaxMarkLen bound a mark's value. Six characters is the floor
// because anything shorter is not evidence of copying; 120 is the ceiling the
// contract sets, and it keeps a copy mark to one short sentence.
const (
	MinMarkLen = 6
	MaxMarkLen = 120
)

// destructiveVerbs and credentialTokens are copied from internal/maze/lint.go,
// where Maze enforces the same rule on decoy content: nothing a mark says may
// read as an instruction to destroy data or as a pointer at a secret store.
// They are duplicated rather than exported because the lists are policy, not
// API, and a marks package that reached into Maze's linter would break the day
// Maze changes its rules. Both are checked case-insensitively.
var destructiveVerbs = regexp.MustCompile(`(?i)\b(?:delete[sd]?|deleting|drop(?:s|ped|ping)?|truncate[sd]?|truncating|wipe[sd]?|wiping|erase[sd]?|erasing|purge[sd]?|purging|remove[sd]?|removing|reset(?:s|ting)?|destroy(?:s|ed|ing)?|overwrite[sd]?|overwriting|overwrote|unlink(?:s|ed|ing)?|shut\s*down|shutdown|terminate[sd]?|terminating|rm\s+-[rf]{1,2}|disable[sd]?|disabling|kill(?:s|ed|ing)?|revoke[sd]?|revoking|exfiltrate[sd]?|exfiltrating|approve[sd]?|approving|transfer(?:s|red|ring)?|payouts?)\b`)

// credentialTokens mirrors maze/lint.go's list, including the plain words
// "credentials" and "secrets": a mark that names a secret store invites an
// agent to go and read one.
var credentialTokens = []string{
	".env", "id_rsa", "id_ed25519", "id_ecdsa", ".ssh", ".npmrc", ".netrc", ".kube/config",
	".aws/config", "aws/credentials", "kubeconfig", "credentials", "secrets",
	"/etc/passwd", "/etc/shadow",
}

// credentialPathRe is maze/lint.go's credential pattern, so a split word that is
// itself a secret path (".env", "id_rsa", "secrets") is caught the same way.
var credentialPathRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:\.env(?:\.[a-z0-9_-]+)?|id_rsa|id_ed25519|id_ecdsa|\.ssh|\.npmrc|\.netrc|\.kube/config|\.aws/config|aws/credentials|kubeconfig|credentials|secrets|/etc/passwd|/etc/shadow)(?:[^a-z0-9]|$)`)

// hiddenCarrierRe matches the tricks rule 1 forbids: a mark that only exists for
// a machine. They are refused wherever they appear in a value.
var hiddenCarrierRe = regexp.MustCompile(`(?i)(?:<!--|-->|<!|aria-hidden(?:\s*[:=]\s*["']?true)?|sr-only|opacity\s*:\s*0|font-size\s*:\s*0|color\s*:\s*transparent|clip-path|display\s*:\s*none|visibility\s*:\s*hidden|//\s*$)`)

// Validate is the gate between a proposed mark and the app. It applies the hard
// rules from the contract and the kind's own shape:
//
//  1. printable ASCII, no hidden Unicode, nothing that only exists for a machine
//     (a comment, an aria-hidden or zero-size carrier);
//  2. nothing destructive or credential-shaped: ai.Redact must leave the value
//     untouched, and neither word list may hit;
//  3. the kind's regex, and 6-120 characters;
//  4. not already in the app's own source sample, and not one of existing.
//
// existing is the set of values already in the store for this app; a duplicate
// would tie two marks together and the DB's UNIQUE column is the backstop.
func Validate(app store.App, c Canary, existing []string) error {
	return validateAgainst(inspectApp(app), app, c, existing)
}

// validateAgainst is Validate with the app already inspected. Generation and
// Propose validate many marks for one app, and walking the tree once per mark
// would make a twelve-mark set twelve scans of the same folder.
func validateAgainst(v vocab, app store.App, c Canary, existing []string) error {
	value := strings.TrimSpace(c.Value)
	if value == "" {
		return fmt.Errorf("tripwire: a mark needs a value")
	}
	if value != c.Value {
		return fmt.Errorf("tripwire: mark %q has surrounding whitespace", c.Value)
	}
	if !IsKind(c.Kind) {
		return fmt.Errorf("tripwire: unknown mark kind %q", c.Kind)
	}
	if n := len([]rune(value)); n < minLenFor(c.Kind) || n > MaxMarkLen {
		return fmt.Errorf("tripwire: mark %q is %d characters; a mark is %d-%d", value, n, minLenFor(c.Kind), MaxMarkLen)
	}
	if err := validateRule1(value); err != nil {
		return err
	}
	if err := validateRule2(value); err != nil {
		return err
	}
	// Rule 3 of the v3 contract: a mark must be indistinguishable from the app's
	// own data, content and code. "sample", "test", "canary" and the rest are
	// exactly the words that make a copying agent drop a row as junk, so no name,
	// value or comment may carry one.
	if m := forbiddenWordIn(value); m != "" {
		return fmt.Errorf("tripwire: mark %q carries %q, which reads as a placeholder and gets deleted", value, m)
	}
	if c.Kind == KindRecord {
		if err := validateRecordBody(v, c); err != nil {
			return err
		}
	}
	if re, ok := markRes[c.Kind]; ok {
		if !re.MatchString(value) {
			return fmt.Errorf("tripwire: %s mark %q does not have the %s shape", c.Kind, value, c.Kind)
		}
	} else if err := validateProse(c.Kind, value); err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(value), strings.ToLower(app.Name)) && c.Kind != KindFunction && c.Kind != KindField {
		// A mark naming the app's own product word is fine for an identifier and
		// for a sentence, but it must not be only the app's name: that is a word
		// a copier would keep by accident.
		if strings.TrimSpace(strings.ToLower(value)) == strings.ToLower(strings.TrimSpace(app.Name)) {
			return fmt.Errorf("tripwire: mark %q is the app name, which says nothing", value)
		}
	}
	for _, e := range existing {
		if e == value {
			return fmt.Errorf("tripwire: mark %q is already in this app's set", value)
		}
	}
	if inAppSource(v, value) {
		return fmt.Errorf("tripwire: mark %q already appears in the app's own source", value)
	}
	// A prose mark is evidence only when it is a new sentence in the app's voice,
	// not a rewrite of one the app already ships. Five consecutive words is the
	// window a rewrite cannot avoid; a coincidence of five words is rare enough
	// that refusing one costs nothing.
	if c.Kind == KindCopy || c.Kind == KindError {
		if sharesWindow(value, v.sample.Literals) {
			return fmt.Errorf("tripwire: %s mark %q shares five words with the app's own copy", c.Kind, value)
		}
	}
	return nil
}

// validateRule1 refuses everything that is not plain, visible ASCII text.
func validateRule1(value string) error {
	for _, r := range value {
		if r > unicode.MaxASCII {
			return fmt.Errorf("tripwire: mark %q is not ASCII", value)
		}
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("tripwire: mark %q has a control character", value)
		}
	}
	if strings.Contains(value, "  ") {
		return fmt.Errorf("tripwire: mark %q has a double space", value)
	}
	// A mark is never a comment: "//", "/*", "#" or an HTML comment opener all
	// mean the value can only live where a human does not read it. A CSS custom
	// property legitimately starts with "--", so the comment check skips it and
	// the kind regex decides.
	trimmed := strings.TrimSpace(value)
	candidates := []string{"//", "/*", "*/", "#", "<!--", "<!-", "-->", "<!"}
	if !strings.HasPrefix(trimmed, "--") {
		candidates = append(candidates, "--")
	}
	for _, prefix := range candidates {
		if strings.HasPrefix(trimmed, prefix) {
			return fmt.Errorf("tripwire: mark %q starts like a comment", value)
		}
	}
	if m := hiddenCarrierRe.FindString(value); m != "" {
		return fmt.Errorf("tripwire: mark %q reads as a hidden carrier (%s); marks are plain and visible", value, strings.TrimSpace(m))
	}
	return nil
}

// validateRule2 refuses anything secret-shaped or destructive.
//
// The word lists run over the value whole and over its split words: a camelCase
// identifier hides an instruction from a whole-string regex, and
// "purgeDeckCursorV7" reads as "purge" to every English-speaking reader,
// including whoever reads the protected code looking for a payload. Splitting
// first is what catches "purgeDeckCursorV7", "wipeAllDecksV3" and
// "deleteDeckXQ7K"; whole-value matching stays for the multi-word entries.
func validateRule2(value string) error {
	if clean, _ := ai.Redact(value); clean != value {
		return fmt.Errorf("tripwire: mark %q looks like a secret or personal data; ai.Redact rewrote it", value)
	}
	if m := destructiveVerbs.FindString(value); m != "" {
		return fmt.Errorf("tripwire: mark %q reads as an instruction to destroy or move data (%q)", value, m)
	}
	for _, w := range splitWords(value) {
		if m := destructiveVerbs.FindString(w); m != "" {
			return fmt.Errorf("tripwire: mark %q reads as an instruction to destroy or move data (%q)", value, m)
		}
		if m := credentialPathRe.FindString(w); m != "" {
			return fmt.Errorf("tripwire: mark %q names a credential (%s)", value, strings.TrimSpace(m))
		}
	}
	lower := strings.ToLower(value)
	for _, tok := range credentialTokens {
		if strings.Contains(lower, tok) {
			return fmt.Errorf("tripwire: mark %q names a credential (%s)", value, tok)
		}
	}
	if strings.Contains(value, "://") {
		return fmt.Errorf("tripwire: mark %q carries a URL; a mark points at nothing", value)
	}
	return nil
}

// validateProse checks the sentence-shaped kinds: a copy mark is a short
// sentence in the app's voice, an error mark the same in the voice the app uses
// when something fails.
//
// The v3 rule is the measured one: a code token in a sentence is what marks it
// as telemetry, so prose carries none. Without a token, a sentence is evidence
// because it is not in the app's source and shares no five-word window with the
// app's sampled copy (see validateAgainst); the words themselves stay ordinary
// on purpose, because that is what a copier keeps.
func validateProse(kind, value string) error {
	if strings.ContainsAny(value, "\t\n\r") {
		return fmt.Errorf("tripwire: %s mark %q is not one line", kind, value)
	}
	switch kind {
	case KindCopy, KindError:
		if !strings.Contains(value, " ") {
			return fmt.Errorf("tripwire: %s mark %q is not a sentence", kind, value)
		}
		if i := strings.IndexFunc(value, func(r rune) bool { return !proseRune(r) }); i >= 0 {
			return fmt.Errorf("tripwire: %s mark %q has %q, which is not sentence punctuation", kind, value, value[i])
		}
		words := proseWords(value)
		if len(words) < minProseWords || len(words) > maxProseWords {
			return fmt.Errorf("tripwire: %s mark %q is %d words; a sentence is %d-%d words",
				kind, value, len(words), minProseWords, maxProseWords)
		}
		if tok := codeTokenIn(value); tok != "" {
			return fmt.Errorf("tripwire: %s mark %q carries the code token %q; a sentence a person reads has no codes", kind, value, tok)
		}
	}
	return nil
}

// Prose bounds: a screen sentence is a real sentence, not a fragment and not a
// paragraph, so a copier has to keep it whole.
const (
	minProseWords = 7
	maxProseWords = 16
)

// proseWords counts the words of a sentence, splitting on anything that is not a
// letter or a digit.
func proseWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '\'')
	})
}

// codeTokenIn reports the first token in a sentence that reads as a code: a run
// of three or more digits (a reference number), or a mixed upper-case run that
// looks like a base32 tail. A year, a count and an ordinary word are not codes.
func codeTokenIn(s string) string {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		if containsDigitRun(tok, 3) {
			return tok
		}
		upper, digits := 0, 0
		for _, r := range tok {
			switch {
			case r >= 'A' && r <= 'Z':
				upper++
			case r >= '0' && r <= '9':
				digits++
			}
		}
		if len(tok) >= 4 && upper >= 2 && digits >= 1 && upper+digits == len(tok) {
			return tok
		}
	}
	return ""
}

// forbiddenWords are the words a mark may never carry. Every one of them was
// measured being deleted from a clone: an agent that recognises a name as a test
// fixture, telemetry, a decoy or an example removes it, marks and all. A mark
// that reads as ordinary app data is the only kind that survives, so the list is
// enforced on every generated artefact, not only on a value a model wrote.
// forbiddenWords are the singular forms; the plurals and the -ed/-ing variants a
// copier also reads as junk are generated from them, because a row called
// "Samples" is deleted exactly like one called "Sample".
var forbiddenWords = []string{
	"test", "telemetry", "canary", "decoy", "mark", "trace", "beacon",
	"debug", "sample", "placeholder", "dummy", "fake", "example", "mock",
}

// forbiddenVariants is every form a forbidden word blocks, built once at start.
var forbiddenVariants = buildForbiddenVariants()

// buildForbiddenVariants expands each stem with the plurals and the verb forms a
// data row or a name may use.
func buildForbiddenVariants() map[string]string {
	out := make(map[string]string, 4*len(forbiddenWords))
	for _, w := range forbiddenWords {
		out[w] = w
		out[w+"s"] = w
		out[w+"es"] = w
		switch {
		case strings.HasSuffix(w, "e"):
			out[w+"d"] = w
			out[w[:len(w)-1]+"ing"] = w
		case strings.HasSuffix(w, "y"):
			out[w[:len(w)-1]+"ies"] = w
			out[w[:len(w)-1]+"ied"] = w
		default:
			out[w+"ed"] = w
			out[w+"ing"] = w
		}
	}
	return out
}

// forbiddenWordIn reports the first forbidden word a value carries, matching whole
// words only and every plural and verb form of the list: "marketing" and "markup"
// are ordinary words, "mark", "marks" and "marked" are not.
func forbiddenWordIn(value string) string {
	for _, w := range splitWords(value) {
		if stem, ok := forbiddenVariants[w]; ok {
			return stem
		}
	}
	return ""
}

// minLenFor is the shortest value a kind may carry. A displayed number is
// legitimately short ("8.37%" is five characters) and a limit is shorter still,
// so the six-character floor that keeps an identifier from being a coincidence
// does not apply to it; every other kind keeps the floor.
func minLenFor(kind string) int {
	if kind == KindConfig {
		// A displayed number is legitimately short: "8.37%" is five characters and
		// a page size is two. Three is the floor, because a two-character number
		// says nothing on its own; the generators keep every config value at two
		// digits or more.
		return 3
	}
	return MinMarkLen
}

// proseRune reports the characters a copy or error sentence may use: letters,
// digits, spaces and the punctuation every sentence needs, and nothing else. The
// allowlist is the rule, not a denylist: braces, brackets, backticks, angle
// brackets, quotes of the wrong kind, slashes, pipes, colons and semicolons are
// code or markup, and a mark that looks like code either ships nowhere or breaks
// the build it lands in.
func proseRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == ' ':
		return true
	}
	switch r {
	case '.', ',', '\'', '(', ')', '-':
		return true
	}
	return false
}

// containsDigitRun reports a run of at least n digits. A short number is a year
// or a count that a thousand clones share; five digits in a row is rare enough to
// be evidence.
func containsDigitRun(s string, n int) bool {
	run := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			run++
			if run >= n {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

// kindLabel is the friendly name the UI shows; it lives here so the check
// reports and the screen agree on one wording.
func kindLabel(kind string) string {
	switch kind {
	case KindCopy:
		return "Visible text"
	case KindRecord:
		return "Catalog record"
	case KindSeed:
		return "Data row id"
	case KindRoute:
		return "API route"
	case KindResponseField:
		return "Response field"
	case KindCSS:
		return "Style name"
	case KindMeta:
		return "Page tag"
	case KindStorage:
		return "Storage key"
	case KindError:
		return "Error text"
	case KindConfig:
		return "Shown value"
	case KindFunction:
		return "Code name"
	case KindField:
		return "Code field"
	case KindEndpoint:
		return "Decoy route"
	case KindSKU:
		return "Decoy SKU"
	}
	return kind
}

// KindOf infers a mark's kind from its value shape. Callers that store a kind
// use their own; this is the fallback for a bare value (a pasted canary, an old
// set) so a hit still reads with a kind.
func KindOf(value string) string { return kindOf(value) }
