// Package benchmark measures Vantage against a target with a known answer sheet.
//
// A scanner that says "14 findings" has said nothing a person can evaluate. The
// question that matters is "of the weaknesses that are really there, how many
// did it find, and how many of its claims were wrong". That needs three things
// this package provides:
//
//   - a manifest: the weaknesses a target is known to have, written by hand
//     BEFORE the run, each with the category and title the engine would report
//     and the mode needed to prove it;
//   - a run at each mode;
//   - a score: recall (found / known), precision (proved / claimed) and the
//     false positives, printed as one table that can go in a write-up.
//
// The manifest is deliberately written first. A benchmark whose expectations are
// adjusted after seeing the output measures the author's memory, not the tool.
package benchmark

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/adversary"
)

// Entry is one weakness the target is known to have.
type Entry struct {
	// ID is a short handle, used in the report so a miss can be discussed.
	ID string `json:"id"`
	// Category and TitleMatch identify the finding. TitleMatch is a substring,
	// because a title can name the parameter it proved ("Open redirect through
	// next") and the manifest should not have to predict which parameter the
	// engine picks first.
	Category   string `json:"category"`
	TitleMatch string `json:"titleMatch"`
	// Mode is the shallowest mode that can prove it: "standard", "deep" or
	// "intrusive". A standard run is not expected to find a depth-2 weakness,
	// and counting it as a miss would be measuring the manifest's ambition.
	Mode string `json:"mode"`
	// Note is why it matters, for the report.
	Note string `json:"note,omitempty"`
	// CWE is the class, when it is a standard one.
	CWE string `json:"cwe,omitempty"`
}

// Manifest is a target plus its answer sheet.
type Manifest struct {
	// Name is what the table calls the target.
	Name string `json:"name"`
	// Target is the address it must be served on. The runner refuses to score a
	// manifest against a different app, because the answer sheet is per target.
	Target string `json:"target"`
	// Source is the folder, when the manifest also covers static findings.
	Source string `json:"source,omitempty"`
	// Entries is the answer sheet, in the order it was written.
	Entries []Entry `json:"entries"`
	// Auth, when set, is the session the runner sends. A manifest that expects
	// authenticated findings is untestable without it.
	Auth *ManifestAuth `json:"auth,omitempty"`
}

// ManifestAuth is a credential a manifest needs, written as the values a demo
// target publishes on purpose. A real target's credential belongs in the vault,
// not in a file in the repo.
type ManifestAuth struct {
	Header string `json:"header"`
	Value  string `json:"value"`
}

// Load reads a manifest.
func Load(path string) (Manifest, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest %s: %w", path, err)
	}
	if err := m.validate(); err != nil {
		return Manifest{}, fmt.Errorf("manifest %s: %w", path, err)
	}
	return m, nil
}

// validate refuses a manifest that could not be scored honestly.
func (m Manifest) validate() error {
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if strings.TrimSpace(m.Target) == "" {
		return fmt.Errorf("target is required")
	}
	if len(m.Entries) == 0 {
		return fmt.Errorf("no entries: an empty answer sheet cannot measure anything")
	}
	seen := map[string]bool{}
	for i, e := range m.Entries {
		if strings.TrimSpace(e.ID) == "" {
			return fmt.Errorf("entry %d has no id", i)
		}
		if seen[e.ID] {
			return fmt.Errorf("entry id %q appears twice", e.ID)
		}
		seen[e.ID] = true
		if strings.TrimSpace(e.Category) == "" || strings.TrimSpace(e.TitleMatch) == "" {
			return fmt.Errorf("entry %q needs a category and a titleMatch", e.ID)
		}
		switch e.Mode {
		case "standard", "deep", "intrusive":
		default:
			return fmt.Errorf("entry %q has mode %q, want standard, deep or intrusive", e.ID, e.Mode)
		}
	}
	return nil
}

// Result is one entry's outcome.
type Result struct {
	Entry Entry `json:"entry"`
	// Found is the finding that matched it, when one did.
	Found *adversary.Finding `json:"found,omitempty"`
}

// Run is the whole measurement: the report per mode, and what was expected.
type Run struct {
	Manifest Manifest `json:"manifest"`
	// Modes is the mode each report was produced at, in order.
	Reports []ModeReport `json:"reports"`
	// Score is the answer sheet measured against every report together.
	Score Score `json:"score"`
}

// ModeReport is one run at one mode.
type ModeReport struct {
	Mode     string              `json:"mode"`
	Requests int                 `json:"requests"`
	Duration int64               `json:"durationMs"`
	Findings []adversary.Finding `json:"findings"`
	Score    int                 `json:"score"`
	// Found is what this run should have found: entries at or below this mode.
	Found []Result `json:"found"`
	// Claimed is every finding with no entry behind it.
	Claimed []adversary.Finding `json:"claimed"`
}

// Score is the headline numbers.
type Score struct {
	// Expected is the entries a run at the deepest mode performed could find.
	Expected int `json:"expected"`
	// Achieved is how many of those were found.
	Achieved int `json:"achieved"`
	// Recall is Achieved / Expected.
	Recall float64 `json:"recall"`
	// Claimed is every finding the runs produced together.
	Claimed int `json:"claimed"`
	// Unexplained is the findings with no entry in the manifest.
	Unexplained int `json:"unexplained"`
	// Precision is Achieved / Claimed.
	Precision float64 `json:"precision"`
	// ByMode is the recall at each mode, for the "standard found 5 of 5" line.
	ByMode map[string]float64 `json:"byMode"`
	// Misses lists the entries no run found.
	Misses []Entry `json:"misses"`
}

// depthOf converts a mode to the depth number the engine uses.
func depthOf(mode string) int {
	switch mode {
	case "intrusive":
		return 2
	case "deep":
		return 1
	default:
		return 0
	}
}

// matches reports whether a finding is the entry. Category must be exact and the
// title must contain the manifest's phrase: a "cookie" entry is not satisfied by
// a "headers" finding that happens to mention cookies.
func matches(e Entry, f adversary.Finding) bool {
	if string(f.Category) != e.Category {
		return false
	}
	return strings.Contains(strings.ToLower(f.Title), strings.ToLower(e.TitleMatch))
}

// Grade scores one mode's report against the manifest. It is exported because
// the CLI runs the simulation and this package judges the result.
func Grade(m Manifest, rep adversary.Report, mode string) ModeReport {
	mr := ModeReport{
		Mode: mode, Requests: rep.Requests, Duration: rep.Duration.Milliseconds(),
		Findings: rep.Findings, Score: rep.Score,
		Found: []Result{}, Claimed: []adversary.Finding{},
	}
	// A finding can satisfy one entry only, and an entry can be satisfied once:
	// counting one finding for two entries would inflate recall.
	claimed := append([]adversary.Finding{}, rep.Findings...)
	for _, e := range m.Entries {
		if depthOf(e.Mode) > depthOf(mode) {
			continue
		}
		var hit *adversary.Finding
		for i := range claimed {
			if matches(e, claimed[i]) {
				// Copy the value before the slice is shortened. A pointer into
				// `claimed` would address an element the very next removal shifts,
				// so every Result would report the finding that happens to live at
				// that index afterwards - which is how a cookie entry came back
				// matched to a GraphQL finding.
				matched := claimed[i]
				hit = &matched
				claimed = append(claimed[:i], claimed[i+1:]...)
				break
			}
		}
		mr.Found = append(mr.Found, Result{Entry: e, Found: hit})
	}
	mr.Claimed = claimed
	return mr
}

// Score reduces the runs to the headline numbers.
//
// The rules, so the number means something:
//   - Expected counts every entry, because the runner performs the deepest mode
//     the manifest needs.
//   - Recall is over the entries the deepest run could have found.
//   - Precision is over every distinct finding the runs produced: a finding that
//     matches no entry is a claim the manifest could not confirm, and counting
//     it as a false positive is the conservative reading.
func computeScore(m Manifest, reports []ModeReport) Score {
	s := Score{Expected: len(m.Entries), ByMode: map[string]float64{}, Misses: []Entry{}}
	found := map[string]bool{}
	for _, r := range reports {
		var n, exp int
		for _, res := range r.Found {
			exp++
			if res.Found != nil {
				n++
				found[res.Entry.ID] = true
			}
		}
		if exp > 0 {
			s.ByMode[r.Mode] = float64(n) / float64(exp)
		}
	}
	s.Achieved = len(found)
	for _, e := range m.Entries {
		if !found[e.ID] {
			s.Misses = append(s.Misses, e)
		}
	}
	if s.Expected > 0 {
		s.Recall = float64(s.Achieved) / float64(s.Expected)
	}

	// Claims come from the deepest report: a standard run's findings are also in
	// the deep one, and counting them twice would distort precision.
	seen := map[string]bool{}
	if len(reports) > 0 {
		deepest := reports[len(reports)-1]
		for _, f := range deepest.Findings {
			if f.Fingerprint != "" && seen[f.Fingerprint] {
				continue
			}
			seen[f.Fingerprint] = true
			s.Claimed++
		}
		for _, res := range deepest.Found {
			if res.Found == nil {
				continue
			}
			// A found entry explains its finding.
			delete(seen, res.Found.Fingerprint)
			s.Claimed--
		}
	}
	s.Unexplained = s.Claimed
	// Precision is over claims, not over entries: of everything the engine said,
	// how much did the answer sheet account for. A run that proves one known
	// weakness and invents one more is 50%, not 100%.
	if total := s.Claimed + s.Achieved; total > 0 {
		s.Precision = float64(s.Achieved) / float64(total)
	} else if s.Expected > 0 {
		s.Precision = 1
	}
	return s
}

// Score is the exported shape of the scorer, so a caller does not have to know
// the internal name.
func (r Run) Compute() Score { return computeScore(r.Manifest, r.Reports) }

// Table renders the numbers the way they go in a write-up: one line per mode,
// then the misses.
func (r Run) Table() string {
	s := r.Compute()
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s (%s)\n", r.Manifest.Name, r.Manifest.Target)
	fmt.Fprintf(&b, "%-10s %8s %9s %8s %s\n", "mode", "requests", "findings", "score", "recall")
	for _, m := range r.Reports {
		n := 0
		for _, res := range m.Found {
			if res.Found != nil {
				n++
			}
		}
		fmt.Fprintf(&b, "%-10s %8d %9d %8d %d/%d\n", m.Mode, m.Requests, len(m.Findings), m.Score, n, len(m.Found))
	}
	fmt.Fprintf(&b, "\nrecall    %.0f%% (%d of %d known weaknesses)\n", s.Recall*100, s.Achieved, s.Expected)
	fmt.Fprintf(&b, "precision %.0f%% (%d proved, %d claim(s) not in the answer sheet)\n", s.Precision*100, s.Achieved, s.Unexplained)
	if len(r.Reports) > 0 {
		last := r.Reports[len(r.Reports)-1]
		if ids := unexplainedList(r.Manifest, adversary.Report{Findings: last.Findings, Requests: last.Requests, Score: last.Score}, last.Mode); len(ids) > 0 {
			fmt.Fprintf(&b, "not in the answer sheet (%d):\n", len(ids))
			for _, id := range ids {
				fmt.Fprintf(&b, "  ? %s\n", id)
			}
		}
	}
	if len(s.Misses) > 0 {
		fmt.Fprintf(&b, "missed:\n")
		ids := make([]string, 0, len(s.Misses))
		for _, e := range s.Misses {
			ids = append(ids, e.ID+" ("+e.Mode+")")
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Fprintf(&b, "  - %s\n", id)
		}
	}
	return b.String()
}

// locationOf renders where a finding was, for the report.
func locationOf(l adversary.Location) string {
	switch {
	case l.URL != "" && l.Param != "":
		return l.URL + " [" + l.Param + "]"
	case l.URL != "":
		return l.URL
	case l.File != "" && l.Line > 0:
		return l.File + ":" + itoa(l.Line)
	default:
		return l.File
	}
}

// itoa is a local one so this package keeps no dependency on the engine's
// internals beyond its types.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// unexplainedList is the findings a run claimed that no entry explains, in a
// stable order. It is what makes "100% precision" falsifiable: if this is not
// empty, the number is not 100%.
func unexplainedList(m Manifest, rep adversary.Report, mode string) []string {
	mr := Grade(m, rep, mode)
	out := make([]string, 0, len(mr.Claimed))
	for _, f := range mr.Claimed {
		out = append(out, string(f.Category)+": "+f.Title+" @ "+locationOf(f.Location))
	}
	sort.Strings(out)
	return out
}
