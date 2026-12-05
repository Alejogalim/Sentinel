package dragnet

import (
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

	for i, line := range lines {
		for _, r := range secretRules {
			if m := r.re.FindString(line); m != "" {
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
