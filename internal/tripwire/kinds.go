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
// the real clones are made. See docs/superpowers/specs/2026-12-08-tripwire-research.md.
const (
	KindCopy          = "copy"           // visible text on a screen users reach
	KindSeed          = "seed"           // id of one extra sample data row
	KindRoute         = "route"          // an API route registered under the app's own prefix
	KindResponseField = "response_field" // a compound key emitted by a served handler
	KindCSS           = "css"            // a custom property (and class) in the shipped stylesheet
	KindMeta          = "meta"           // a page tag in index.html
	KindStorage       = "storage"        // a storage key the app writes
	KindError         = "error"          // a specific error sentence with a code token
	KindConfig        = "config"         // a version or limit surfaced in the UI
	KindFunction      = "function"       // an exported helper / handler name
	KindField         = "field"          // an exported value or struct field name
	KindEndpoint      = "endpoint"       // the decoy route the patch registers
	KindSKU           = "sku"            // the decoy product code
)

// markKinds is every kind Validate knows, in the order the UI groups them:
// the app-visible marks first, the code marks last.
var markKinds = []string{
	KindCopy, KindSeed, KindRoute, KindResponseField, KindCSS, KindMeta,
	KindStorage, KindError, KindConfig,
	KindFunction, KindField, KindEndpoint, KindSKU,
}

// autoKinds are the kinds the deterministic patch plants by itself. Everything
// else needs an agent (or a person) because it has to land inside a screen, a
// seed file or a handler body the tool will not guess at.
var autoKinds = []string{KindFunction, KindField, KindEndpoint, KindSKU, KindCSS, KindMeta}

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
	// A CSS custom property name.
	KindCSS: regexp.MustCompile(`^--[a-z][a-z0-9]*(?:-[a-z0-9]+)*-[A-Z2-7]{4}$`),
	// A page tag content value, and a storage key.
	KindMeta:    regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*-[A-Z2-7]{4}$`),
	KindStorage: regexp.MustCompile(`^[a-z][a-z0-9]*\.[a-z][a-z0-9]*\.v[0-9]+$`),
	// A version surfaced in the UI: 2.4.1-PQ7K.
	KindConfig: regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-[A-Z2-7]{4}$`),
}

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
	if n := len([]rune(value)); n < MinMarkLen || n > MaxMarkLen {
		return fmt.Errorf("tripwire: mark %q is %d characters; a mark is %d-%d", value, n, MinMarkLen, MaxMarkLen)
	}
	if err := validateRule1(value); err != nil {
		return err
	}
	if err := validateRule2(value); err != nil {
		return err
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
// sentence in the app's voice, an error mark the same plus a code token.
func validateProse(kind, value string) error {
	if strings.ContainsAny(value, "\t\n\r") {
		return fmt.Errorf("tripwire: %s mark %q is not one line", kind, value)
	}
	switch kind {
	case KindCopy, KindError:
		if !strings.Contains(value, " ") {
			return fmt.Errorf("tripwire: %s mark %q is not a sentence", kind, value)
		}
		if n := len([]rune(value)); n < 15 {
			return fmt.Errorf("tripwire: %s mark %q is too short to be copy (15-120 characters)", kind, value)
		}
		if i := strings.IndexFunc(value, func(r rune) bool { return !proseRune(r) }); i >= 0 {
			return fmt.Errorf("tripwire: %s mark %q has %q, which is not sentence punctuation", kind, value, value[i])
		}
		if !hasRareToken(value) {
			return fmt.Errorf("tripwire: %s mark %q has no rare token (a base32 tail or a run of five digits)", kind, value)
		}
	}
	return nil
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

// hasRareToken reports a prose mark's distinctive part. Plain English words
// alone match unrelated sites, so a sentence is only evidence when it carries a
// random base32 tail (at least four characters, at least one letter and one
// digit) or a run of five digits. A short number like a year or a count is not
// enough: 2026 appears in a thousand clones.
func hasRareToken(s string) bool {
	if containsDigitRun(s, 5) {
		return true
	}
	run := make([]rune, 0, 8)
	flush := func() bool {
		if len(run) < 4 {
			run = run[:0]
			return false
		}
		letters, digits := 0, 0
		for _, r := range run {
			if r >= '2' && r <= '7' {
				digits++
				continue
			}
			letters++
		}
		run = run[:0]
		return letters > 0 && digits > 0
	}
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7') {
			run = append(run, r)
			continue
		}
		if flush() {
			return true
		}
	}
	return flush()
}

// kindLabel is the friendly name the UI shows; it lives here so the check
// reports and the screen agree on one wording.
func kindLabel(kind string) string {
	switch kind {
	case KindCopy:
		return "Visible text"
	case KindSeed:
		return "Sample record"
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
		return "Shown setting"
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
