package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/adversary"
)

// CI mode: the same run, answered in the language a pipeline speaks.
//
// Three things make a scanner usable behind a commit hook, and none of them is
// a check:
//
//   - a threshold, so the build fails on a new high finding and not on a low one
//     nobody scheduled this sprint (--fail-on);
//   - a baseline, so the weaknesses that were already there do not fail every
//     build until they are fixed (--baseline, --write-baseline);
//   - a machine-readable report, so GitHub code scanning and every other SARIF
//     consumer can annotate the diff (--sarif).
//
// Exit codes: 0 nothing at or above the threshold, 1 something is, 2 a usage or
// runtime failure. A pipeline distinguishes "your code has a problem" from "the
// scanner could not run", which is the difference between a red build and a
// broken tool.

// severityRank orders severities by how much they matter.
func severityRank(s adversary.Severity) int {
	switch s {
	case adversary.Critical:
		return 4
	case adversary.High:
		return 3
	case adversary.Medium:
		return 2
	case adversary.Low:
		return 1
	}
	return 0
}

// parseFailOn reads the --fail-on value. "none" (the default) never fails.
func parseFailOn(v string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "none", "off":
		return 0, nil
	case "low":
		return 1, nil
	case "medium":
		return 2, nil
	case "high":
		return 3, nil
	case "critical":
		return 4, nil
	}
	return 0, fmt.Errorf("--fail-on must be none, low, medium, high or critical, got %q", v)
}

// baselineFile is the list of findings a team has decided to live with for now.
// Fingerprints are the key: a baseline of titles would break the first time
// somebody reworded one, and a baseline of line numbers the first time somebody
// added an import.
type baselineFile struct {
	Version   int                      `json:"version"`
	Generated string                   `json:"generated,omitempty"`
	Target    string                   `json:"target,omitempty"`
	Accepted  []baselineEntry          `json:"accepted"`
	byPrint   map[string]baselineEntry `json:"-"`
}

type baselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Reason      string `json:"reason,omitempty"`
}

// loadBaseline reads a baseline file. A missing file is not an error when the
// caller is about to write one; the caller decides.
func loadBaseline(path string) (baselineFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return baselineFile{}, err
	}
	var f baselineFile
	if err := json.Unmarshal(b, &f); err != nil {
		return baselineFile{}, fmt.Errorf("baseline %s: %w", path, err)
	}
	if f.Version != 1 {
		return baselineFile{}, fmt.Errorf("baseline %s: unsupported version %d", path, f.Version)
	}
	f.index()
	return f, nil
}

func (b *baselineFile) index() {
	b.byPrint = make(map[string]baselineEntry, len(b.Accepted))
	for _, e := range b.Accepted {
		if fp := strings.TrimSpace(e.Fingerprint); fp != "" {
			b.byPrint[fp] = e
		}
	}
}

// accepted reports whether this finding is one the baseline covers. It works on
// a baseline loaded from disk or built in memory: a lookup map that was never
// built means the entries are scanned.
func (b baselineFile) accepted(f adversary.Finding) bool {
	if f.Fingerprint == "" || len(b.Accepted) == 0 {
		return false
	}
	if b.byPrint != nil {
		_, ok := b.byPrint[f.Fingerprint]
		return ok
	}
	for _, e := range b.Accepted {
		if strings.TrimSpace(e.Fingerprint) == f.Fingerprint {
			return true
		}
	}
	return false
}

// newBaseline builds a baseline from a report: every finding, with the reason a
// person gives later. Used by --write-baseline.
func newBaseline(rep adversary.Report) baselineFile {
	entries := make([]baselineEntry, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		entries = append(entries, baselineEntry{
			Fingerprint: f.Fingerprint,
			Title:       f.Title,
			Severity:    string(f.Severity),
			Reason:      "accepted when the baseline was written",
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Fingerprint < entries[j].Fingerprint })
	b := baselineFile{
		Version:   1,
		Generated: rep.Finished.UTC().Format("2006-01-02T15:04:05Z"),
		Target:    rep.Target,
		Accepted:  entries,
	}
	b.index()
	return b
}

// writeBaseline writes a baseline atomically enough for a CI checkout: a partial
// file would be read by the next run and silence the wrong findings.
func writeBaseline(path string, b baselineFile) error {
	body, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// gateResult is what --fail-on decided.
type gateResult struct {
	Failed   bool
	Count    int // findings at or above the threshold that the baseline does not cover
	Baseline int // findings at or above the threshold that it does cover
	Worst    adversary.Severity
	Gate     int // the threshold rank
}

// gate applies the threshold and the baseline to a report. A threshold of 0 is
// "none": the run is informational and never fails the build.
func gate(rep adversary.Report, threshold int, base baselineFile) gateResult {
	res := gateResult{Gate: threshold}
	if threshold == 0 {
		return res
	}
	for _, f := range rep.Findings {
		if severityRank(f.Severity) < threshold {
			continue
		}
		if severityRank(f.Severity) > severityRank(res.Worst) {
			res.Worst = f.Severity
		}
		if base.accepted(f) {
			res.Baseline++
			continue
		}
		res.Count++
	}
	res.Failed = res.Count > 0
	return res
}

// sarifLog is the subset of SARIF 2.1.0 a code-scanning consumer reads. The
// document is written by hand rather than by a library because it is small and
// because every field here is one a reviewer can check.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  *sarifText     `json:"fullDescription,omitempty"`
	Help             *sarifText     `json:"help,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
	// Partial fingerprints are what let a consumer match a result across runs
	// when the line moved; Vantage has an exact identity, so it is used here.
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// sarifLevel maps a severity onto the three levels SARIF defines.
func sarifLevel(s adversary.Severity) string {
	switch s {
	case adversary.Critical, adversary.High:
		return "error"
	case adversary.Medium:
		return "warning"
	default:
		return "note"
	}
}

// sarifURI is the artifact a result points at: a repo-relative path when the
// finding came from the source, the URL when it came from the live app. SARIF
// wants a URI, so a bare file path is made relative to the working directory
// when possible.
func sarifURI(l adversary.Location) string {
	if p := strings.TrimSpace(l.File); p != "" {
		return strings.ReplaceAll(p, "\\", "/")
	}
	if u := strings.TrimSpace(l.URL); u != "" {
		return u
	}
	return "app"
}

// buildSARIF converts a report into a SARIF log. Baseline-covered findings are
// left in with their reason: a code-scanning tab that hides the known issues is
// less useful than one that shows them as accepted.
func buildSARIF(rep adversary.Report, base baselineFile, version string) sarifLog {
	rules := map[string]sarifRule{}
	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		ruleID := string(f.Category)
		if _, ok := rules[ruleID]; !ok {
			r := sarifRule{
				ID:               ruleID,
				ShortDescription: sarifText{Text: f.Title},
				FullDescription:  &sarifText{Text: f.Impact},
				Help:             &sarifText{Text: f.Fix},
				Properties:       map[string]any{"tags": []string{"security", ruleID}},
			}
			if f.CWE != "" {
				r.Properties["tags"] = []string{"security", f.CWE}
				r.Properties["cwe"] = f.CWE
			}
			rules[ruleID] = r
		}
		props := map[string]any{
			"severity":    string(f.Severity),
			"confidence":  f.Confidence,
			"evidence":    f.Evidence,
			"autofixable": f.Autofix,
		}
		if f.CWE != "" {
			props["cwe"] = f.CWE
		}
		if base.accepted(f) {
			props["baseline"] = "accepted"
			if e, ok := base.byPrint[f.Fingerprint]; ok && e.Reason != "" {
				props["baselineReason"] = e.Reason
			}
		}
		loc := sarifLocation{PhysicalLocation: sarifPhysical{
			ArtifactLocation: sarifArtifact{URI: sarifURI(f.Location)},
		}}
		if f.Location.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Location.Line}
		}
		results = append(results, sarifResult{
			RuleID:              ruleID,
			Level:               sarifLevel(f.Severity),
			Message:             sarifText{Text: f.Title + " — " + f.Evidence},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{"vantageFingerprint": f.Fingerprint},
			Properties:          props,
		})
	}

	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ordered := make([]sarifRule, 0, len(ids))
	for _, id := range ids {
		ordered = append(ordered, rules[id])
	}

	return sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "Sentinel Vantage",
				Version:        version,
				InformationURI: "https://github.com/Alejogalim/sentinel",
				Rules:          ordered,
			}},
			Results: results,
		}},
	}
}

// writeSARIF writes the log to a file, or to w when path is "-".
func writeSARIF(path string, log sarifLog, w io.Writer) error {
	body, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if path == "-" {
		_, err = w.Write(body)
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// summarizeGate is the one line a pipeline log shows.
func summarizeGate(res gateResult, threshold int) string {
	if res.Gate == 0 {
		return "vantage: --fail-on none; the exit code does not judge the findings"
	}
	name := []string{"", "low", "medium", "high", "critical"}[res.Gate]
	if !res.Failed {
		if res.Baseline > 0 {
			return fmt.Sprintf("vantage: no new finding at or above %s (%d accepted by the baseline)", name, res.Baseline)
		}
		return fmt.Sprintf("vantage: no finding at or above %s", name)
	}
	msg := fmt.Sprintf("vantage: %d finding(s) at or above %s", res.Count, name)
	if res.Baseline > 0 {
		msg += fmt.Sprintf("; %d more accepted by the baseline", res.Baseline)
	}
	return msg
}
