package dragnet

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// decisionTables turns the decision-table rule on in folder scans. Tests switch
// it off to show the rule leaves an existing scan's findings unchanged.
var decisionTables = true

// thresholdRe is a comparison against a number: the cut-offs of a pricing or
// scheduling table. rateRe is a fractional literal: the rates in that table.
var (
	thresholdRe = regexp.MustCompile(`[<>]=?\s*\d+(?:\.\d+)?\b`)
	rateRe      = regexp.MustCompile(`\b0\.\d+\b`)
)

// A module with this many cut-offs and distinct rates is a decision table, even
// when no keyword names it. Both bars are needed: a single threshold is a guard.
const (
	decisionMinThresholds = 4
	decisionMinRates      = 3
)

// decisionTableFindings flags a client module whose code is a decision table.
// Only plain JS and TS modules qualify (a React .tsx is markup around its rules,
// not the rules themselves), and never build output or server code.
func decisionTableFindings(rel, text string, loc func(line int) Location) []Finding {
	switch strings.ToLower(path.Ext(rel)) {
	case ".ts", ".js", ".mjs", ".cjs":
	default:
		return nil
	}
	if isTestOrDeclFile(rel) {
		return nil
	}
	if !strings.Contains(text, "export ") || isBuildOutput(rel) || !isClientPath(rel) {
		return nil
	}
	thresholds := thresholdRe.FindAllStringIndex(text, -1)
	if len(thresholds) < decisionMinThresholds {
		return nil
	}
	rates := map[string]bool{}
	for _, r := range rateRe.FindAllString(text, -1) {
		rates[r] = true
	}
	if len(rates) < decisionMinRates {
		return nil
	}
	line := 1 + strings.Count(text[:thresholds[0][0]], "\n")
	return []Finding{{
		Severity: High,
		Category: CatLogic,
		Location: loc(line),
		Evidence: fmt.Sprintf("decision table: %d thresholds, %d rates", len(thresholds), len(rates)),
		Why:      "Thresholds and rates in shipped code are your business rules; a copier reads them in one pass.",
		Fix:      "Move these functions behind a server endpoint; Sentinel can scaffold it.",
		Autofix:  true,
	}}
}

// isTestOrDeclFile reports whether a file holds tests or type declarations, not
// shipped logic: a .test. or .spec. file, a .d.ts, or a file under a __tests__,
// test or tests folder.
func isTestOrDeclFile(rel string) bool {
	base := path.Base(rel)
	if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.HasSuffix(base, ".d.ts") {
		return true
	}
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		switch seg {
		case "__tests__", "test", "tests":
			return true
		}
	}
	return false
}

// hasCategory reports whether any finding in fs has category c.
func hasCategory(fs []Finding, c Category) bool {
	for _, f := range fs {
		if f.Category == c {
			return true
		}
	}
	return false
}
