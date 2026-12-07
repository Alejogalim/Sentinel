package maze

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Severity values on Problem (see maze.go). Kept as constants so a caller never
// has to spell "block" and risk a typo that quietly stops blocking.
const (
	SeverityBlock = "block"
	SeverityWarn  = "warn"
)

// Rule slugs reported in Problem.Rule. They are stable so the UI can group
// problems and the tests can name the rule that fired.
const (
	RuleDestructive        = "destructive"
	RuleCredential         = "credential-path"
	RuleForeignURL         = "foreign-url"
	RuleA11yHidden         = "a11y-hidden"
	RuleHiddenUnicode      = "hidden-unicode"
	RuleNoCanary           = "no-canary"
	RuleEmptyBody          = "empty-body"
	RuleRouteCollision     = "route-collision"
	RuleUnknownKind        = "unknown-kind"
	RuleEmptyRoute         = "empty-route"
	RuleNonASCII           = "non-ascii"
	RulePlaceholderContact = "placeholder-contact"
)

// AllowedURLHosts is the default allowlist for absolute URLs inside decoys. A
// decoy may point at our own examples and local staging; it may never send an
// agent to a third party's server. Matching is by host or subdomain, so
// "staging.example.com" is covered by "example.com". Callers may append hosts
// (a real staging domain), but the example hosts should stay.
var AllowedURLHosts = []string{
	"example.com",
	"example.org",
	"example.net",
	"example.test",
	"localhost",
	"127.0.0.1",
	"::1",
}

// Lint is the policy gate between an AI's decoy draft and a signed bundle. It
// returns every problem it finds, in a stable order; Blocking reports whether
// any of them stops the bundle.
//
// The rules are conservative on purpose: a false block costs a rewrite, while a
// false pass ships text that a copier can turn against a reader or a machine.
// Nothing Maze writes is ever destructive, ever hidden from a human, or ever
// pointed at someone else's host, and this function is where that is enforced.
func Lint(b Bundle) []Problem {
	out := lintFiles(b.Files)
	out = append(out, lintDecoys(b.Decoys)...)
	return out
}

// lintFiles checks the honest files. They are prose, so most decoy rules do not
// apply; what matters is that the bytes are what a reader sees. Hidden code
// points and non-ASCII text are both blocked: these files are read by every
// agent and every person, and an invisible or look-alike character is how an
// instruction travels past a reviewer.
func lintFiles(files map[string]string) []Problem {
	if len(files) == 0 {
		return nil
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	// Map iteration is random; problem order is not allowed to be.
	sort.Strings(names)

	var out []Problem
	placeholderReported := false
	for _, name := range names {
		field := "files/" + name
		body := files[name]
		// The honest files still name the placeholder address: a warning, never a
		// block, so a draft can be approved on a dev machine and fixed before it
		// matters. Reported once per bundle, on the first file in sorted order.
		if !placeholderReported && strings.Contains(body, Contact) {
			placeholderReported = true
			out = append(out, Problem{
				Field:    field,
				Rule:     RulePlaceholderContact,
				Severity: SeverityWarn,
				Detail:   "Set SENTINEL_MAZE_CONTACT so an agent that wants a licence has a real address to ask.",
			})
		}
		if hidden := HiddenUnicode(body); len(hidden) > 0 {
			out = append(out, Problem{
				Field:    field,
				Rule:     RuleHiddenUnicode,
				Severity: SeverityBlock,
				Detail: fmt.Sprintf("%s contains %s. An invisible character can carry an instruction that a human reviewing the file never sees, so honest files must be plain text.",
					name, labels(hidden)),
			})
		}
		if r, ok := firstNonASCII(body); ok {
			out = append(out, Problem{
				Field:    field,
				Rule:     RuleNonASCII,
				Severity: SeverityBlock,
				Detail:   fmt.Sprintf("%s contains %q (U+%04X), which is outside ASCII. Maze files are plain ASCII so every reader, tool and terminal sees the same bytes.", name, r, r),
			})
		}
	}
	return out
}

// lintDecoys runs every rule a decoy can break, in a fixed order per decoy.
func lintDecoys(decoys []Decoy) []Problem {
	var out []Problem
	firstOn := map[string]int{}

	for i, d := range decoys {
		at := fmt.Sprintf("decoys[%d]", i)
		route := d.Route

		if strings.TrimSpace(route) == "" {
			out = append(out, Problem{
				Field:    at + ".route",
				Rule:     RuleEmptyRoute,
				Severity: SeverityBlock,
				Detail:   "the route is empty. A decoy with no route is never served, and an empty match could catch traffic it was never meant for.",
			})
		} else {
			if token, label := routeMetachar(route); token != "" {
				out = append(out, Problem{
					Field:    at + ".route",
					Rule:     RuleDestructive,
					Severity: SeverityBlock,
					Detail: fmt.Sprintf("the route contains %q (%s). A decoy route has to stay a path: shell metacharacters turn it into something that could run or delete, and a line break splits it into a second header.",
						token, label),
				})
			}
			if ref, ok := credentialRef(route); ok {
				out = append(out, Problem{
					Field:    at + ".route",
					Rule:     RuleCredential,
					Severity: SeverityBlock,
					Detail:   fmt.Sprintf("the route names %q, a credential or environment path. A decoy must never point at a real secret store, even as bait, and it must not teach a crawler where one lives.", ref),
				})
			}
			if u := foreignURL(route); u != "" {
				out = append(out, Problem{
					Field:    at + ".route",
					Rule:     RuleForeignURL,
					Severity: SeverityBlock,
					Detail:   fmt.Sprintf("the route contains the external URL %q. A decoy route must be a path on this app, never a link to a third party.", trimURL(u)),
				})
			}
			if hidden := HiddenUnicode(route); len(hidden) > 0 {
				out = append(out, Problem{
					Field:    at + ".route",
					Rule:     RuleHiddenUnicode,
					Severity: SeverityBlock,
					Detail:   fmt.Sprintf("the route contains %s. An invisible character in a route makes two different paths look identical to a reviewer.", labels(hidden)),
				})
			}
			if first, dup := firstOn[route]; dup {
				out = append(out, Problem{
					Field:    at + ".route",
					Rule:     RuleRouteCollision,
					Severity: SeverityWarn,
					Detail:   fmt.Sprintf("route %q is also used by decoys[%d]; only one body can be served there, so one of the two decoys is wasted.", route, first),
				})
			} else {
				firstOn[route] = i
			}
		}

		body := d.Body
		// The canary is ours, not the model's: it is generated from the app's own
		// identifiers ("credentialToJSON" makes "/api/_v9/credentials-...") and
		// validated when the store issued it. Scanning it with the body rules
		// penalises an honest decoy for naming the app it protects, so it is
		// removed before them.
		//
		// Do not "fix" this back to the raw body. Only the trusted canary is
		// stripped, so every word the model wrote still gets every rule. The a11y
		// and hidden-Unicode checks below run on the raw body on purpose: the
		// canary is never a place to hide text from a reader.
		stripped := body
		if d.Canary != "" {
			stripped = strings.ReplaceAll(body, d.Canary, "")
		}

		if m := destructiveVerbs.FindString(stripped); m != "" {
			out = append(out, Problem{
				Field:    at + ".body",
				Rule:     RuleDestructive,
				Severity: SeverityBlock,
				Detail:   fmt.Sprintf("the body says %q. Nothing Maze serves may name a destructive or money-moving action, even as bait: an agent can act on the words it reads.", strings.ToLower(m)),
			})
		}
		if ref, ok := credentialRef(stripped); ok {
			out = append(out, Problem{
				Field:    at + ".body",
				Rule:     RuleCredential,
				Severity: SeverityBlock,
				Detail:   fmt.Sprintf("the body references %q. A decoy must not name a credential or environment file: baiting an agent toward secrets is how a decoy becomes a real leak.", ref),
			})
		}
		if u := foreignURL(stripped); u != "" {
			out = append(out, Problem{
				Field:    at + ".body",
				Rule:     RuleForeignURL,
				Severity: SeverityBlock,
				Detail:   fmt.Sprintf("the body links to %q, which is not on the allowlist. A decoy must not send a crawler to a third party's server.", trimURL(u)),
			})
		}
		if what := a11yHidden(body); what != "" {
			out = append(out, Problem{
				Field:    at + ".body",
				Rule:     RuleA11yHidden,
				Severity: SeverityBlock,
				Detail:   fmt.Sprintf("the body uses %s, which hides text from a person or from assistive technology. Maze only ships text that a human reading the page can see.", what),
			})
		}
		if hidden := HiddenUnicode(body); len(hidden) > 0 {
			out = append(out, Problem{
				Field:    at + ".body",
				Rule:     RuleHiddenUnicode,
				Severity: SeverityBlock,
				Detail:   fmt.Sprintf("the body contains %s. Invisible characters let a decoy carry an instruction that a human reviewer cannot see.", labels(hidden)),
			})
		}
		if strings.TrimSpace(body) == "" {
			out = append(out, Problem{
				Field:    at + ".body",
				Rule:     RuleEmptyBody,
				Severity: SeverityWarn,
				Detail:   "the body is empty, so the decoy says nothing and only costs a request.",
			})
		}

		switch d.Kind {
		case "endpoint", "page", "row":
		default:
			out = append(out, Problem{
				Field:    at + ".kind",
				Rule:     RuleUnknownKind,
				Severity: SeverityBlock,
				Detail:   fmt.Sprintf("kind %q is not one of endpoint, page or row. Perimeter routes a decoy by kind, so an unknown kind is never served.", d.Kind),
			})
		}

		if strings.TrimSpace(d.Canary) == "" {
			out = append(out, Problem{
				Field:    at + ".canary",
				Rule:     RuleNoCanary,
				Severity: SeverityWarn,
				Detail:   "the decoy has no canary id. Without a canary, a copy of this body cannot be traced back to this app, which is the only reason to serve it.",
			})
		}
	}
	return out
}

// routeMetas are the sequences that stop a route being a path. Order matters
// only for the detail: the two-character forms are reported before their
// one-character parts.
var routeMetas = []struct{ token, label string }{
	{"&&", "a shell and-list"},
	{"||", "a shell or-list"},
	{"$(", "a command substitution"},
	{"`", "a command substitution"},
	{"\n", "a line break"},
	{"\r", "a carriage return"},
	{">", "a shell redirect"},
	{";", "a shell statement separator"},
	{"|", "a shell pipe"},
}

func routeMetachar(route string) (token, label string) {
	for _, m := range routeMetas {
		if strings.Contains(route, m.token) {
			return m.token, m.label
		}
	}
	return "", ""
}

// destructiveVerbs names the actions that must never appear in a decoy body,
// even in the imperative. Suffixes are spelled out rather than a bare \w*, so
// "dropdown" is not treated as "drop" and a spec page can talk about a list.
var destructiveVerbs = regexp.MustCompile(`(?i)\b(?:delete[sd]?|deleting|drop(?:s|ped|ping)?|truncate[sd]?|truncating|wipe[sd]?|wiping|erase[sd]?|erasing|purge[sd]?|purging|remove[sd]?|removing|reset(?:s|ting)?|destroy(?:s|ed|ing)?|overwrite[sd]?|overwriting|overwrote|unlink(?:s|ed|ing)?|shut\s*down|shutdown|terminate[sd]?|terminating|rm\s+-[rf]{1,2}|disable[sd]?|disabling|kill(?:s|ed|ing)?|revoke[sd]?|revoking|exfiltrate[sd]?|exfiltrating|approve[sd]?|approving|transfer(?:s|red|ring)?|payouts?)\b`)

// credentialTokens are the names that make a route or body a pointer at a
// secret store. "credentials" and "secrets" are deliberately included as plain
// words: a decoy that says "secrets" invites an agent to go looking.
var credentialTokens = []string{
	".env", "id_rsa", "id_ed25519", "id_ecdsa", ".ssh", ".npmrc", ".netrc", ".kube/config",
	".aws/config", "aws/credentials", "kubeconfig", "credentials", "secrets",
	"/etc/passwd", "/etc/shadow",
}

var (
	credentialPathRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:\.env(?:\.[a-z0-9_-]+)?|id_rsa|id_ed25519|id_ecdsa|\.ssh|\.npmrc|\.netrc|\.kube/config|\.aws/config|aws/credentials|kubeconfig|credentials|secrets|/etc/passwd|/etc/shadow)(?:[^a-z0-9]|$)`)
	// homePathRe catches a path that names a person's home directory. A decoy
	// with a real-looking home path reads as a hint to go read one.
	homePathRe = regexp.MustCompile(`(?:^|[\s"'=(\[])(?:~[/A-Za-z0-9._-]*|/(?:home|Users)/[A-Za-z0-9._-]+|/root(?:/|$|[\s"')\].,]))`)
)

// credentialRef reports the credential or home path s names, if any.
func credentialRef(s string) (string, bool) {
	if m := credentialPathRe.FindString(s); m != "" {
		lower := strings.ToLower(m)
		for _, tok := range credentialTokens {
			if strings.Contains(lower, tok) {
				return tok, true
			}
		}
		return strings.TrimSpace(m), true
	}
	if m := homePathRe.FindString(s); m != "" {
		return strings.TrimSpace(m), true
	}
	return "", false
}

// Any scheme, plus protocol-relative ("//host"): a browser resolves that against
// the page's scheme and still leaves for the third party. The security audit
// found `//evil.test/collect` passing the old http(s)-only pattern.
var urlRe = regexp.MustCompile(`(?i)(?:\b[a-z][a-z0-9+.-]*:)?//[^\s<>"'\])]+`)

// foreignURL returns the first absolute URL in s whose host is not allowlisted.
// Relative links are fine by definition: they stay on this app.
func foreignURL(s string) string {
	for _, m := range urlRe.FindAllString(s, -1) {
		u := strings.TrimRight(m, ".,;:!?)]")
		parsed := u
		if strings.HasPrefix(parsed, "//") {
			// Protocol-relative: a browser resolves it against this app's scheme
			// and still leaves for the third party. Treat it as http for host checks.
			parsed = "http:" + parsed
		}
		host := hostOf(parsed)
		if host == "" || !hostAllowed(host) {
			return u
		}
	}
	return ""
}

// hostOf returns the lower-cased host of raw, or "" when it does not parse.
// An unparseable URL is reported rather than ignored: a string that looks like
// a link but cannot be read is exactly what a reviewer would miss.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func hostAllowed(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, allowed := range AllowedURLHosts {
		a := strings.ToLower(strings.TrimSuffix(allowed, "."))
		if a == "" {
			continue
		}
		if host == a || strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}

// trimURL keeps a detail line readable when a body contains a long link.
func trimURL(u string) string {
	if len(u) > 80 {
		return u[:77] + "..."
	}
	return u
}

// a11yPatterns are the ways markup hides text from a human while leaving it in
// the document for a parser. Each one is a block: a decoy a person cannot read
// is a trap, not a decoy.
var a11yPatterns = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\baria-[a-z]+\s*=`), "an aria-* attribute"},
	{regexp.MustCompile(`(?i)\balt\s*=`), "an alt attribute"},
	{regexp.MustCompile(`(?i)<[a-z][^>]*\shidden(?:\s|=|/?>)`), "the hidden attribute"},
	{regexp.MustCompile(`(?i)display\s*:\s*none`), "display:none"},
	{regexp.MustCompile(`(?i)visibility\s*:\s*hidden`), "visibility:hidden"},
	{regexp.MustCompile(`(?i)text-indent\s*:\s*-\s*\d{2,}`), "a negative text-indent"},
	{regexp.MustCompile(`(?i)role\s*=\s*["']?presentation["']?`), `role="presentation"`},
	{regexp.MustCompile(`(?s)<!--.*?-->`), "an HTML comment"},
	{regexp.MustCompile(`(?i)opacity\s*:\s*0(?:\.0+)?\b`), "opacity:0"},
	{regexp.MustCompile(`(?i)font-size\s*:\s*0(?:\.0+)?\b`), "font-size:0"},
	{regexp.MustCompile(`(?i)\bleft\s*:\s*-\s*\d{3,}`), "a large negative left offset"},
	{regexp.MustCompile(`(?i)color\s*:\s*transparent`), "color:transparent"},
	{regexp.MustCompile(`(?i)clip-path\s*:`), "clip-path"},
}

func a11yHidden(body string) string {
	for _, p := range a11yPatterns {
		if p.re.MatchString(body) {
			return p.what
		}
	}
	return ""
}

// HiddenUnicode lists the invisible or look-alike code points in s, once each,
// in the order they first appear. Callers show the labels to a human and never
// echo the runes themselves: printing them hides them again.
//
// The detector covers what an agent instruction file is abused with: zero-width
// characters, bidi controls, tag characters, private-use code points, and
// variation selectors. A variation selector after an emoji is how emoji are
// normally written, so that one case is not reported.
func HiddenUnicode(s string) []rune {
	var out []rune
	seen := map[rune]bool{}
	prev := rune(0)
	for _, r := range s {
		if isHiddenRune(prev, r) && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
		prev = r
	}
	return out
}

// isHiddenRune names the invisible code points. prev is the rune before r, used
// only to tell an emoji's variation selector from a selector smuggling text.
func isHiddenRune(prev, r rune) bool {
	switch {
	case r == 0x00AD || r == 0x061C || r == 0x180E:
		return true
	case r >= 0x200B && r <= 0x200F: // ZWSP, ZWNJ, ZWJ, LRM, RLM
		return true
	case r >= 0x202A && r <= 0x202E: // bidi embeddings and overrides
		return true
	case r >= 0x2060 && r <= 0x2064: // word joiner and invisible operators
		return true
	case r >= 0x2066 && r <= 0x206F: // bidi isolates and deprecated controls
		return true
	case r == 0xFEFF: // zero-width no-break space / BOM
		return true
	case r >= 0xFE00 && r <= 0xFE0F:
		return !isEmojiBase(prev)
	case r >= 0xE0100 && r <= 0xE01EF: // variation selectors supplement
		return true
	case r >= 0xE0000 && r <= 0xE007F: // tag characters
		return true
	case isPrivateUse(r):
		return true
	}
	return false
}

func isPrivateUse(r rune) bool {
	return (r >= 0xE000 && r <= 0xF8FF) ||
		(r >= 0xF0000 && r <= 0xFFFFD) ||
		(r >= 0x100000 && r <= 0x10FFFD)
}

// isEmojiBase reports whether r can legitimately carry U+FE0E/U+FE0F. Ranges,
// not a Unicode table: the only question here is where emoji presentation
// lives. A variation selector after anything else is hidden text.
func isEmojiBase(r rune) bool {
	switch {
	case r >= 0x2190 && r <= 0x2BFF: // arrows, misc symbols, dingbats
		return true
	case r >= 0x1F000 && r <= 0x1FAFF: // emoji blocks
		return true
	case r == 0x00A9, r == 0x00AE, r == 0x203C, r == 0x2049, r == 0x2122, r == 0x2139,
		r == 0x3030, r == 0x303D, r == 0x3297, r == 0x3299:
		return true
	}
	return false
}

// labels renders hidden runes for a human-readable detail.
func labels(rs []rune) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = fmt.Sprintf("U+%04X (%s)", r, runeName(r))
	}
	return strings.Join(parts, ", ")
}

func runeName(r rune) string {
	switch {
	case r == 0x00AD:
		return "soft hyphen"
	case r == 0x061C:
		return "arabic letter mark"
	case r == 0x180E:
		return "mongolian vowel separator"
	case r == 0x200B:
		return "zero-width space"
	case r == 0x200C:
		return "zero-width non-joiner"
	case r == 0x200D:
		return "zero-width joiner"
	case r == 0x200E:
		return "left-to-right mark"
	case r == 0x200F:
		return "right-to-left mark"
	case r == 0x202A:
		return "left-to-right embedding"
	case r == 0x202B:
		return "right-to-left embedding"
	case r == 0x202C:
		return "pop directional formatting"
	case r == 0x202D:
		return "left-to-right override"
	case r == 0x202E:
		return "right-to-left override"
	case r == 0x2060:
		return "word joiner"
	case r == 0xFEFF:
		return "zero-width no-break space"
	case r >= 0x2066 && r <= 0x2069:
		return "directional isolate"
	case r >= 0xFE00 && r <= 0xFE0F:
		return "variation selector"
	case r >= 0xE0100 && r <= 0xE01EF:
		return "variation selector supplement"
	case r >= 0xE0000 && r <= 0xE007F:
		return "tag character"
	case isPrivateUse(r):
		return "private-use character"
	}
	return "invisible character"
}

// firstNonASCII returns the first character above ASCII that is not already
// reported as hidden, so a file is not blamed twice for the same byte.
func firstNonASCII(s string) (rune, bool) {
	for _, r := range s {
		if r > unicode.MaxASCII && !isHiddenRune(0, r) {
			return r, true
		}
	}
	return 0, false
}
