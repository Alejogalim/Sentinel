package leakbench

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

// z95 is the normal quantile for a two-sided 95% Wilson interval.
const z95 = 1.959963984540054

// unnamedRule labels a finding with no rule name. The generic secret path
// emits those; the report needs a visible key for them.
const unnamedRule = "(unnamed)"

// Options drives one benchmark run. Seed fixes every planted value and
// placement, so two runs with the same seed scan identical trees.
type Options struct {
	Seed uint64
	// Work is the scratch root. Empty means a fresh temp dir, removed on return.
	Work string
}

// Row is one bucket of the report: a variant, a tier, a split or a rule.
type Row struct {
	Key      string  `json:"key"`
	N        int     `json:"n"`
	Found    int     `json:"found"`
	Demoted  int     `json:"demoted"`
	Recall   float64 `json:"recall"`
	WilsonLo float64 `json:"wilsonLo"`
	Twins    int     `json:"twins"`
	FPR      float64 `json:"fpr"`
	Youden   float64 `json:"youden"`
}

// Report is the output of one run. It carries counts, rates and leak IDs, never
// planted values.
type Report struct {
	Seed      uint64   `json:"seed"`
	Providers int      `json:"providers"`
	Rules     int      `json:"rules"`
	Leaks     int      `json:"leaks"`
	Twins     int      `json:"twins"`
	Base      int      `json:"baseFindings"`
	Realistic Row      `json:"realistic"`
	Tune      Row      `json:"tune"`
	Holdout   Row      `json:"holdout"`
	Evasion   Row      `json:"evasion"`
	ByVariant []Row    `json:"byVariant"`
	ByRule    []Row    `json:"byRule"`
	Misses    []string `json:"misses"`
	FalsePos  []string `json:"falsePositives"`
}

// Run plants every registered variant (one tree each), scans each tree with
// dragnet.ScanFolder, and scores the findings against the answer key.
func Run(opts Options) (Report, error) {
	work := opts.Work
	if work == "" {
		dir, err := os.MkdirTemp("", "leakbench-")
		if err != nil {
			return Report{}, err
		}
		defer os.RemoveAll(dir)
		work = dir
	}
	ctx := context.Background()

	baseDir := filepath.Join(work, "base")
	if _, err := Tree(baseDir, opts.Seed, nil); err != nil {
		return Report{}, err
	}
	baseFindings, err := scanFindings(ctx, baseDir)
	if err != nil {
		return Report{}, err
	}

	var (
		allLeaks   []Leak
		allResults []Result
	)
	for _, v := range allVariants() {
		dir := filepath.Join(work, v.ID)
		leaks, err := Tree(dir, opts.Seed, []variant{v})
		if err != nil {
			return Report{}, fmt.Errorf("variant %s: %w", v.ID, err)
		}
		findings, err := scanFindings(ctx, dir)
		if err != nil {
			return Report{}, fmt.Errorf("scan %s: %w", v.ID, err)
		}
		allLeaks = append(allLeaks, leaks...)
		allResults = append(allResults, Match(leaks, findings)...)
	}

	return assemble(opts.Seed, allLeaks, allResults, len(baseFindings)), nil
}

// scanFindings runs the folder scanner on one tree.
func scanFindings(ctx context.Context, dir string) ([]dragnet.Finding, error) {
	rep, err := dragnet.ScanFolder(ctx, dir)
	if err != nil {
		return nil, err
	}
	if rep.Coverage.Truncated {
		return nil, fmt.Errorf("scan %s truncated at %d findings; batch is too large to score", dir, len(rep.Findings))
	}
	return rep.Findings, nil
}

// assemble turns raw results into the report's rows.
func assemble(seed uint64, leaks []Leak, results []Result, base int) Report {
	byID := make(map[string]Result, len(results))
	for _, r := range results {
		byID[r.LeakID] = r
	}
	rep := Report{Seed: seed, Rules: dragnet.RuleCount(), Base: base}
	providers := map[string]bool{}
	for _, l := range leaks {
		providers[l.Provider] = true
		if l.Twin {
			rep.Twins++
		} else {
			rep.Leaks++
		}
	}
	rep.Providers = len(providers)

	realistic := func(l Leak) bool { return l.Tier == TierRealistic }
	rep.Realistic = rowOf("realistic", leaks, byID, realistic)
	rep.Tune = rowOf("tune", leaks, byID, func(l Leak) bool { return realistic(l) && l.Split == SplitTune })
	rep.Holdout = rowOf("holdout", leaks, byID, func(l Leak) bool { return realistic(l) && l.Split == SplitHoldout })
	rep.Evasion = rowOf("evasion", leaks, byID, func(l Leak) bool { return l.Tier == TierEvasion })
	for _, v := range allVariants() {
		rep.ByVariant = append(rep.ByVariant, rowOf(v.ID, leaks, byID, func(l Leak) bool { return l.Variant == v.ID }))
	}
	rep.ByRule = ruleRows(leaks, byID)

	for _, l := range leaks {
		switch r := byID[l.ID]; {
		case !l.Twin && r.Outcome != OutcomeHit:
			rep.Misses = append(rep.Misses, l.ID)
		case l.Twin && r.Outcome == OutcomeFalsePos:
			rep.FalsePos = append(rep.FalsePos, l.ID)
		}
	}
	sort.Strings(rep.Misses)
	sort.Strings(rep.FalsePos)
	return rep
}

// rowOf scores the leaks selected by keep. Positives give recall, twins give
// the false-positive rate, and Youden is recall minus FPR.
func rowOf(key string, leaks []Leak, byID map[string]Result, keep func(Leak) bool) Row {
	row := Row{Key: key}
	for _, l := range leaks {
		if !keep(l) {
			continue
		}
		r := byID[l.ID]
		if l.Twin {
			row.Twins++
			if r.Outcome == OutcomeFalsePos {
				row.FPR++
			}
			continue
		}
		row.N++
		switch r.Outcome {
		case OutcomeHit:
			row.Found++
		case OutcomeDemoted:
			row.Demoted++
		}
	}
	if row.Twins > 0 {
		row.FPR /= float64(row.Twins)
	}
	row.Recall = safeRate(row.Found, row.N)
	row.WilsonLo = wilsonLo(row.Found, row.N)
	row.Youden = row.Recall - row.FPR
	return row
}

// ruleRows breaks hits and false positives down by the rule that produced
// them, over the realistic tier. Recall is the rule's share of all realistic
// positives, so the hit rows sum to the realistic recall.
func ruleRows(leaks []Leak, byID map[string]Result) []Row {
	hits := map[string]int{}
	fps := map[string]int{}
	var positives, twins int
	for _, l := range leaks {
		if l.Tier != TierRealistic {
			continue
		}
		r := byID[l.ID]
		if l.Twin {
			twins++
			if r.Outcome == OutcomeFalsePos {
				fps[ruleName(r.Rule)]++
			}
			continue
		}
		positives++
		if r.Outcome == OutcomeHit {
			hits[ruleName(r.Rule)]++
		}
	}
	names := map[string]bool{}
	for k := range hits {
		names[k] = true
	}
	for k := range fps {
		names[k] = true
	}
	var out []Row
	for name := range names {
		row := Row{Key: name, N: positives, Found: hits[name], Twins: twins}
		row.Recall = safeRate(row.Found, positives)
		row.WilsonLo = wilsonLo(row.Found, positives)
		row.FPR = safeRate(fps[name], twins)
		row.Youden = row.Recall - row.FPR
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func ruleName(rule string) string {
	if rule == "" {
		return unnamedRule
	}
	return rule
}

func safeRate(k, n int) float64 {
	if n == 0 {
		return 0
	}
	return float64(k) / float64(n)
}

// wilsonLo is the lower bound of the 95% Wilson score interval for k
// successes in n trials. Unlike the Wald interval it stays inside [0,1] and
// does not collapse to a zero-width interval at k=0 or k=n.
func wilsonLo(k, n int) float64 {
	if n == 0 {
		return 0
	}
	p := float64(k) / float64(n)
	nn := float64(n)
	z2 := z95 * z95
	denom := 1 + z2/nn
	center := (p + z2/(2*nn)) / denom
	margin := z95 * math.Sqrt(p*(1-p)/nn+z2/(4*nn*nn)) / denom
	return math.Max(0, center-margin)
}
