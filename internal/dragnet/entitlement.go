package dragnet

import (
	"regexp"
	"strings"
)

// planObjRe matches an object literal keyed by a plan name: free: { ... } or
// 'pro': { ... }. The capture is the object body; nested objects do not match.
var planObjRe = regexp.MustCompile(`['"]?\b(?:free|starter|basic|pro|premium|plus|team|business|enterprise)\b['"]?\s*:\s*\{([^{}]*)\}`)

// planLimitPropRe matches a numeric property whose name reads as a limit: a
// quota, cap, maximum, seat count, credit or request budget. A price is not one.
var planLimitPropRe = regexp.MustCompile(`(?i)\b\w*(?:limit|quota|max|credit|request|token|seat|rate|cap|per)\w*\s*:\s*\d+`)

// entGateRe is a plan or tier test: a boolean named for a paid plan, a plan
// compared to a name, a tier compared to a number, or a licence or entitlement
// object.
var entGateRe = regexp.MustCompile(`\bis(?:Pro|Premium|Enterprise|Paid|Subscribed|Trial)\b|\bhas(?:Premium|Pro|Paid|Subscription)\b|\.plan\s*(?:===?|!==?)\s*['"]|\btier\s*(?:>=|>|===?)\s*\d|\blicen[cs]e\.valid\b|\.entitlements?\b`)

// entCondRe is a conditional on the same line: the gate must steer code, not
// only name a value.
var entCondRe = regexp.MustCompile(`\bif\s*\(|\?|&&|\bswitch\s*\(`)

// entKeyRe is a licence or serial key checked by a pattern or checksum.
var entKeyRe = regexp.MustCompile(`(?i)(?:licen[cs]e|serial)\w*.*\.(?:test|match)\(|\.(?:test|match)\(.*(?i:licen[cs]e|serial)`)

// entFormRe names a form or validation message. A key check that only reports
// an error is form validation, not a feature gate.
var entFormRe = regexp.MustCompile(`setError|showError|toast|alert|\berrors?\b|\bmessage\b`)

// entFeatureRe is code that does something once the gate passes: a call, a
// declaration, a member assignment or a return.
var entFeatureRe = regexp.MustCompile(`\b\w+\s*\(|(?:const|let|var)\s+\w+\s*=|\b\w+\.\w+\s*=[^=]|\breturn\b`)

// entWindowLines and entWindowBytes bound the feature code read after a gate.
const (
	entWindowLines = 10
	entWindowBytes = 400
)

// entitlementFindings reports plan limits or feature gates that run in shipped
// client code. The rule fires on a plan table with limits for at least two
// plans, or on a plan or licence gate that guards feature code in the lines
// after it. Test and example files are not read.
func entitlementFindings(rel, text string, loc func(line int) Location) []Finding {
	if isTestOrExamplePath(rel) {
		return nil
	}
	if at, n := planTables(text); n >= 2 {
		return []Finding{{
			Severity: Medium,
			Category: CatLogic,
			Rule:     "entitlement.client",
			Location: loc(lineAt(text, at)),
			Evidence: "plan table with limits for " + itoa(n) + " plans",
			Why:      "Plan limits and feature gates run in the browser; a copier can change them and use the paid tier.",
			Fix:      "Enforce plan limits and feature gates on the server; the client may only display them.",
			Autofix:  false,
			Atoms:    []Atom{{Kind: "logic", Hash: atomHash(normaliseLine(lineContaining(text, at)))}},
		}}
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		var key bool
		match := entGateRe.FindString(line)
		switch {
		case match != "" && entCondRe.MatchString(line):
		case entKeyRe.MatchString(line):
			key = true
			match = entKeyRe.FindString(line)
		default:
			continue
		}
		window := windowAfter(lines, i, entWindowLines, entWindowBytes)
		if key && (entFormRe.MatchString(line) || entFormRe.MatchString(window)) {
			continue
		}
		if !entFeatureRe.MatchString(window) {
			continue
		}
		return []Finding{{
			Severity: Medium,
			Category: CatLogic,
			Rule:     "entitlement.client",
			Location: loc(i + 1),
			Evidence: redactEvidence(snippetAt(line, match, 40)),
			Why:      "Plan limits and feature gates run in the browser; a copier can change them and use the paid tier.",
			Fix:      "Enforce plan limits and feature gates on the server; the client may only display them.",
			Autofix:  false,
			Atoms:    []Atom{{Kind: "logic", Hash: atomHash(normaliseLine(line))}},
		}}
	}
	return nil
}

// planTables counts the plan-keyed objects that hold at least two limit
// properties, and returns the offset of the first one.
func planTables(text string) (first, n int) {
	first = -1
	for _, m := range planObjRe.FindAllStringSubmatchIndex(text, -1) {
		body := text[m[2]:m[3]]
		if len(planLimitPropRe.FindAllStringIndex(body, 2)) < 2 {
			continue
		}
		if first < 0 {
			first = m[0]
		}
		n++
	}
	return first, n
}

// lineContaining returns the line of text that holds off.
func lineContaining(text string, off int) string {
	start := strings.LastIndexByte(text[:off], '\n') + 1
	end := strings.IndexByte(text[off:], '\n')
	if end < 0 {
		return text[start:]
	}
	return text[start : off+end]
}

// windowAfter joins the lines after index i, up to maxLines lines and maxBytes
// bytes.
func windowAfter(lines []string, i, maxLines, maxBytes int) string {
	var b strings.Builder
	for j := i + 1; j < len(lines) && j <= i+maxLines && b.Len() < maxBytes; j++ {
		b.WriteString(lines[j])
		b.WriteByte('\n')
	}
	s := b.String()
	if len(s) > maxBytes {
		s = s[:maxBytes]
	}
	return s
}
