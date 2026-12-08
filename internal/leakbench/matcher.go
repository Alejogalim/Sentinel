package leakbench

import (
	"path/filepath"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// Outcome is what the scanner did with one leak.
const (
	OutcomeHit      = "hit"            // found at the planted line, severity meets MinSeverity
	OutcomeDemoted  = "demoted"        // found at the planted line, below MinSeverity
	OutcomeMiss     = "miss"           // no secret finding at the planted line
	OutcomeSilent   = "silent"         // twin: no finding in the twin file, as required
	OutcomeFalsePos = "false_positive" // twin: a finding landed in the twin file
)

// Result is one leak's outcome for one scan.
type Result struct {
	LeakID  string `json:"id"`
	Outcome string `json:"outcome"`
	// Rule and Severity of the matched finding, empty on a miss or silent twin.
	Rule     string `json:"rule,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// severityRank orders severities so a finding can be compared with MinSeverity.
var severityRank = map[dragnet.Severity]int{
	dragnet.Low:      1,
	dragnet.Medium:   2,
	dragnet.High:     3,
	dragnet.Critical: 4,
}

// Match scores one scan's findings against the answer key. The scan root must
// be the tree the leaks were materialised into, so finding file paths are
// comparable to Leak.File.
func Match(leaks []Leak, findings []dragnet.Finding) []Result {
	out := make([]Result, 0, len(leaks))
	for _, l := range leaks {
		if l.Twin {
			out = append(out, matchTwin(l, findings))
			continue
		}
		out = append(out, matchPositive(l, findings))
	}
	return out
}

// matchPositive finds the secret finding on the planted file and line.
func matchPositive(l Leak, findings []dragnet.Finding) Result {
	r := Result{LeakID: l.ID, Outcome: OutcomeMiss}
	for _, f := range findings {
		if !sameFile(f.Location.File, l.File) || f.Category != dragnet.CatSecret {
			continue
		}
		if f.Location.Line < l.LineStart || f.Location.Line > l.LineEnd {
			continue
		}
		r.Rule, r.Severity = f.Rule, string(f.Severity)
		if severityRank[f.Severity] >= severityRank[dragnet.Severity(l.MinSeverity)] {
			r.Outcome = OutcomeHit
		} else {
			r.Outcome = OutcomeDemoted
		}
		return r
	}
	return r
}

// matchTwin fails the twin when any finding lands in its file: a negative
// twin must stay silent, whatever the category.
func matchTwin(l Leak, findings []dragnet.Finding) Result {
	for _, f := range findings {
		if sameFile(f.Location.File, l.File) {
			return Result{LeakID: l.ID, Outcome: OutcomeFalsePos, Rule: f.Rule, Severity: string(f.Severity)}
		}
	}
	return Result{LeakID: l.ID, Outcome: OutcomeSilent}
}

// sameFile compares a finding's path with a leak's, ignoring separator style.
func sameFile(findingFile, leakFile string) bool {
	return filepath.ToSlash(findingFile) == leakFile
}

// Summary aggregates results for one bucket (a variant, a tier or a split).
type Summary struct {
	Positives  int     `json:"positives"`
	Hits       int     `json:"hits"`
	Demoted    int     `json:"demoted"`
	Twins      int     `json:"twins"`
	FalsePos   int     `json:"falsePositives"`
	Recall     float64 `json:"recall"`
	FalsePosRt float64 `json:"falsePositiveRate"`
}

// Summarise folds results into a Summary. recall counts a demoted hit as a
// miss, so a low-severity finding does not satisfy the gate.
func Summarise(leaks []Leak, results []Result) Summary {
	byID := make(map[string]string, len(results))
	for _, r := range results {
		byID[r.LeakID] = r.Outcome
	}
	var s Summary
	for _, l := range leaks {
		switch byID[l.ID] {
		case OutcomeHit:
			if !l.Twin {
				s.Positives++
				s.Hits++
			}
		case OutcomeDemoted, OutcomeMiss:
			if !l.Twin {
				s.Positives++
				if byID[l.ID] == OutcomeDemoted {
					s.Demoted++
				}
			}
		case OutcomeSilent, OutcomeFalsePos:
			s.Twins++
			if byID[l.ID] == OutcomeFalsePos {
				s.FalsePos++
			}
		}
	}
	if s.Positives > 0 {
		s.Recall = float64(s.Hits) / float64(s.Positives)
	}
	if s.Twins > 0 {
		s.FalsePosRt = float64(s.FalsePos) / float64(s.Twins)
	}
	return s
}
