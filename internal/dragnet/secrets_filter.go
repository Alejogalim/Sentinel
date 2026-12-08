package dragnet

import (
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// span is a byte range of a line claimed by a named rule or a PEM body.
type span struct{ s, e int }

func overlaps(spans []span, s, e int) bool {
	for _, sp := range spans {
		if s < sp.e && sp.s < e {
			return true
		}
	}
	return false
}

// isKeyChar reports whether b can continue a credential token, so a prefix
// match right after it is part of a longer identifier or base64 blob.
func isKeyChar(b byte) bool {
	return b == '+' || b == '/' || b == '_' || b == '-' ||
		(b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// hasKeyword reports whether any keyword of r occurs in line. lower caches the
// lower-cased line across rules, computed at most once per line.
func hasKeyword(r *secretRule, line string, lower *string, lowered *bool) bool {
	hay := line
	if r.fold {
		if !*lowered {
			*lower, *lowered = strings.ToLower(line), true
		}
		hay = *lower
	}
	return containsAny(hay, r.keywords)
}

// secretsOnLine runs every named rule and the PEM-body check over one line.
// It returns the findings and the spans it claimed. With docs set, rules marked
// codeOnly are skipped.
func secretsOnLine(line, prev string, loc Location, docs bool) ([]Finding, []span) {
	var out []Finding
	var spans []span
	var lower string
	lowered := false
	if isPEMBody(prev, line) {
		spans = append(spans, span{0, len(line)})
		out = append(out, Finding{
			Severity: Critical, Category: CatSecret, Location: loc,
			Evidence: redactEvidence("-----BEGIN " + "PRIVATE KEY----- [SECRET_1]"),
			Why:      "A private key in a shipped file compromises everything it signs.",
			Fix:      "Remove the key from the repo, rotate it, and load it from a secret store.",
			Rule:     "pem",
			Atoms:    []Atom{secretAtom(strings.TrimSpace(line))},
		})
	}
	for i := range secretRules {
		r := &secretRules[i]
		if docs && r.codeOnly {
			continue
		}
		if len(r.keywords) > 0 && !hasKeyword(r, line, &lower, &lowered) {
			continue
		}
		for _, m := range r.re.FindAllStringSubmatchIndex(line, -1) {
			s, e, vs, ve := m[0], m[1], m[2], m[3]
			if vs < 0 || overlaps(spans, s, e) {
				continue
			}
			spans = append(spans, span{s, e})
			if r.bound && vs > 0 && isKeyChar(line[vs-1]) {
				continue
			}
			val := line[vs:ve]
			if isPlaceholder(val) {
				continue
			}
			sev := r.severity
			if r.grade != nil {
				var ok bool
				if sev, ok = r.grade(secretCand{line: line, prev: prev, match: line[s:e], val: val}); !ok {
					continue
				}
			}
			out = append(out, Finding{
				Severity: sev, Category: CatSecret, Location: loc,
				Evidence: secretEvidence(line, vs, ve),
				Rule:     r.name,
				Atoms:    []Atom{secretAtom(val)},
				Why:      r.why, Fix: r.fix, Autofix: r.autofix,
			})
		}
	}
	return out, spans
}

// scanNamedSecrets runs the named rules on a line of any kind. It reports
// whether any span was claimed. Docs use it: no entropy pass.
func scanNamedSecrets(line, prev string, loc Location) ([]Finding, bool) {
	out, spans := secretsOnLine(line, prev, loc, true)
	return out, len(spans) > 0
}

// scanSecrets is the full secret pass for code and markup: named rules, PEM
// bodies, then the entropy pass over literals no named rule claimed. It
// reports whether a named rule claimed anything on the line.
func scanSecrets(line, prev string, loc Location) ([]Finding, bool) {
	out, spans := secretsOnLine(line, prev, loc, false)
	var lits []literal
	for _, lit := range literalsOn(line, nil) {
		if overlaps(spans, lit.start, lit.start+len(lit.value)) || isPublicShape(lit.value) {
			continue
		}
		lits = append(lits, lit)
	}
	out = append(out, entropySecretFindings(line, prev, lits, loc)...)
	return out, len(spans) > 0
}

// isPublicShape reports a credential that is public by design and must never
// be reported: publishable keys, anon JWTs and similar are handled by their rule
// or skipped here.
func isPublicShape(v string) bool {
	for _, p := range []string{"pk_", "pk.", "sb_publishable_", "pubkey-"} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

// isPlaceholder reports values that are documentation or templating, not secrets.
func isPlaceholder(v string) bool {
	u := strings.ToUpper(v)
	for _, w := range []string{"EXAMPLE", "YOUR_", "CHANGE_ME", "REPLACE_ME", "PLACEHOLDER", "INSERT_", "_HERE"} {
		if strings.Contains(u, w) {
			return true
		}
	}
	if strings.HasPrefix(u, "TODO") || strings.HasPrefix(u, "INSERT") {
		return true
	}
	if len(v) >= 4 && strings.Trim(v, "xX*") == "" {
		return true
	}
	if len(v) >= 4 && allSameByte(v) {
		return true
	}
	if hasRunOf8(v) {
		return true
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	if strings.HasPrefix(v, "$") || strings.Contains(v, "${") || strings.Contains(v, "{{") {
		return true
	}
	if strings.HasPrefix(v, "%") && strings.HasSuffix(v, "%") {
		return true
	}
	if strings.Contains(v, "process.env") || strings.Contains(v, "import.meta.env") {
		return true
	}
	if isSecretReference(v) {
		return true
	}
	return (strings.HasPrefix(v, "(") && strings.HasSuffix(v, ")")) ||
		(strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]"))
}

// isSecretReference reports a value that names where a secret lives instead of
// holding it: Supabase's env(NAME), os.Getenv/os.environ/ENV[...] lookups and
// secret-store URIs. These are the fix, not the leak.
func isSecretReference(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	if strings.HasPrefix(l, "env(") && strings.HasSuffix(l, ")") {
		return true
	}
	for _, w := range []string{"os.getenv", "os.environ", "getenv(", "env[", "secrets.", "secret://", "vault:", "ssm:", "secretsmanager:", "op://", "ref+"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func allSameByte(v string) bool {
	for i := 1; i < len(v); i++ {
		if v[i] != v[0] {
			return false
		}
	}
	return true
}

// hasRunOf8 reports eight identical bytes in a row. RE2 has no backreferences,
// so this is a loop instead of a regex.
func hasRunOf8(v string) bool {
	run := 0
	for i := 1; i < len(v); i++ {
		if v[i] == v[i-1] {
			if run++; run >= 7 {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

var (
	pemHeaderRe = regexp.MustCompile(`^\s*-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----\s*$`)
	pemBodyRe   = regexp.MustCompile(`^\s*[A-Za-z0-9+/=]{40,}\s*$`)
)

// isPEMBody reports a base64 line that follows a PEM private-key header.
func isPEMBody(prev, line string) bool {
	return strings.Contains(prev, "PRIVATE KEY") && pemHeaderRe.MatchString(prev) && pemBodyRe.MatchString(line)
}

// maskSecretValues replaces every named-rule value in s with [SECRET_1]. It is
// applied before evidence is truncated, so a cut-off value cannot leak.
func maskSecretValues(s string) string {
	var spans []span
	for i := range secretRules {
		for _, m := range secretRules[i].re.FindAllStringSubmatchIndex(s, -1) {
			if m[2] >= 0 {
				spans = append(spans, span{m[2], m[3]})
			}
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].s < spans[j].s })
	var b strings.Builder
	at := 0
	for _, sp := range spans {
		if sp.s < at {
			continue
		}
		b.WriteString(s[at:sp.s])
		b.WriteString("[SECRET_1]")
		at = sp.e
	}
	b.WriteString(s[at:])
	return b.String()
}

// secretEvidence builds the redacted evidence for a value at line[vs:ve]:
// about 30 bytes of context each side, the value replaced by [SECRET_1].
func secretEvidence(line string, vs, ve int) string {
	lo := max(0, vs-30)
	hi := min(len(line), ve+30)
	for lo > 0 && !utf8.RuneStart(line[lo]) {
		lo--
	}
	for hi < len(line) && !utf8.RuneStart(line[hi]) {
		hi++
	}
	return redactEvidence(line[lo:vs] + "[SECRET_1]" + line[ve:hi])
}

var envLineRe = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^\s"'#]+)["']?\s*$`)

var envSecretWords = []string{"SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASS", "KEY", "PRIVATE", "CREDENTIAL", "AUTH"}
var envPublicWords = []string{"PUBLIC", "PUBLISHABLE", "ANON", "SITE_KEY"}

// scanEnvLine reports an unquoted or quoted NAME=value line whose name says it
// holds a secret. It is skipped when a named rule already claimed the line.
func scanEnvLine(line string, loc Location) []Finding {
	m := envLineRe.FindStringSubmatchIndex(line)
	if m == nil {
		return nil
	}
	name := strings.ToUpper(line[m[2]:m[3]])
	val := line[m[4]:m[5]]
	if !containsAny(name, envSecretWords) || containsAny(name, envPublicWords) {
		return nil
	}
	switch strings.ToLower(val) {
	case "true", "false", "null", "none":
		return nil
	}
	if len(val) < 8 || isPlaceholder(val) || isPublicShape(val) {
		return nil
	}
	if _, spans := secretsOnLine(line, "", loc, false); len(spans) > 0 {
		return nil
	}
	return []Finding{{
		Severity: High, Category: CatSecret, Location: loc,
		Evidence: redactEvidence(line[m[2]:m[3]] + "=[SECRET_1]"),
		Rule:     "env",
		Atoms:    []Atom{secretAtom(val)},
		Why:      "A secret written in an env file ships with the build when the folder is published.",
		Fix:      "Keep env files out of the shipped folder and load the value from the server environment.",
	}}
}

var lockfileNames = map[string]bool{
	"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"npm-shrinkwrap.json": true, "deno.lock": true, "Cargo.lock": true,
	"go.sum": true, "Gemfile.lock": true, "poetry.lock": true, "composer.lock": true,
}

// isLockfile reports dependency lock files: their integrity hashes are not secrets.
func isLockfile(rel string) bool {
	return lockfileNames[path.Base(filepath.ToSlash(rel))]
}

var secretTestDirs = map[string]bool{
	"tests": true, "test": true, "__tests__": true, "fixtures": true, "testdata": true,
	"__mocks__": true, "mocks": true, "examples": true, "e2e": true, "stories": true,
}

// isTestOrExamplePath reports test, fixture, example and story files. Wave 2
// downgrades findings there one severity step.
func isTestOrExamplePath(rel string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, d := range parts[:len(parts)-1] {
		if secretTestDirs[d] {
			return true
		}
	}
	base := parts[len(parts)-1]
	for _, s := range []string{".test.", ".spec.", ".stories.", ".example", ".sample", ".template"} {
		if strings.Contains(base, s) {
			return true
		}
	}
	return strings.HasSuffix(base, "_test.go")
}
