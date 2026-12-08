package leakbench

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
)

// Gates are the realistic-tier floors, stored in testdata/thresholds.json.
// They are derived from the tune split only (see DeriveGates) and then applied
// to every realistic variant, holdout included. The evasion tier has no gate.
type Gates struct {
	Seed             uint64  `json:"seed"`
	RecallMin        float64 `json:"realisticRecallMin"`
	VariantRecallMin float64 `json:"variantRecallMin"`
	FPRMax           float64 `json:"realisticFPRMax"`
	YoudenMin        float64 `json:"realisticYoudenMin"`
}

// committedGates is testdata/thresholds.json as committed. Breaches judges a run
// by these floors, the same ones the tests read, so the CLI and tests agree.
//
//go:embed testdata/thresholds.json
var committedGates []byte

// Breaches lists every realistic floor the run misses, one message each. An
// empty result means the run clears every floor in thresholds.json.
func Breaches(rep Report) ([]string, error) {
	var g Gates
	if err := json.Unmarshal(committedGates, &g); err != nil {
		return nil, fmt.Errorf("thresholds.json: %w", err)
	}
	var out []string
	if rep.Realistic.Recall < g.RecallMin {
		out = append(out, fmt.Sprintf("realistic recall %.3f below floor %.2f", rep.Realistic.Recall, g.RecallMin))
	}
	if rep.Realistic.FPR > g.FPRMax {
		out = append(out, fmt.Sprintf("realistic false-positive rate %.4f above ceiling %.2f", rep.Realistic.FPR, g.FPRMax))
	}
	if rep.Realistic.Youden < g.YoudenMin {
		out = append(out, fmt.Sprintf("realistic Youden %.3f below floor %.2f", rep.Realistic.Youden, g.YoudenMin))
	}
	for _, row := range rep.ByVariant {
		if v, ok := variantByID(row.Key); ok && v.Tier == TierRealistic && row.Recall < g.VariantRecallMin {
			out = append(out, fmt.Sprintf("variant %s recall %.3f below floor %.2f", row.Key, row.Recall, g.VariantRecallMin))
		}
	}
	return out, nil
}

// KnownGaps is the exact ratchet: every leak the scanner misses at Seed, and
// every twin it fires on. A new miss fails the test; a fixed one also fails it
// until the file is regenerated, so the gap list only moves on purpose.
type KnownGaps struct {
	Seed           uint64   `json:"seed"`
	Misses         []string `json:"misses"`
	FalsePositives []string `json:"falsePositives"`
}

// Files under testdata that carry the gates and the ratchet.
const (
	gatesFile    = "testdata/thresholds.json"
	knownGapFile = "testdata/known_gaps.json"
)

// DeriveGates sets the floors from a run, with a fixed margin below the tune
// split's observed rates. Holdout variants do not contribute to any floor.
func DeriveGates(rep Report) Gates {
	worst := math.Inf(1)
	for _, row := range rep.ByVariant {
		v, ok := variantByID(row.Key)
		if !ok || v.Tier != TierRealistic || v.Split != SplitTune {
			continue
		}
		worst = math.Min(worst, row.Recall)
	}
	return Gates{
		Seed:             rep.Seed,
		RecallMin:        floorTo(rep.Tune.Recall-0.03, 0.05),
		VariantRecallMin: floorTo(worst-0.05, 0.05),
		FPRMax:           ceilTo(rep.Tune.FPR+0.01, 0.01),
		YoudenMin:        floorTo(rep.Tune.Youden-0.03, 0.05),
	}
}

// KnownGapsOf records a run's misses and false positives for the ratchet.
func KnownGapsOf(rep Report) KnownGaps {
	return KnownGaps{Seed: rep.Seed, Misses: rep.Misses, FalsePositives: rep.FalsePos}
}

// floorTo rounds x down to a multiple of step, tolerating float noise.
func floorTo(x, step float64) float64 {
	return math.Round(math.Floor(x/step+1e-9)*step*1e6) / 1e6
}

// ceilTo rounds x up to a multiple of step, tolerating float noise.
func ceilTo(x, step float64) float64 {
	return math.Round(math.Ceil(x/step-1e-9)*step*1e6) / 1e6
}

// WriteGates runs the benchmark at seed and rewrites the two testdata files.
// It is driven by the regeneration test, so the floors always come from a real
// run, never from hand edits.
func WriteGates(dir string, seed uint64) (Report, error) {
	rep, err := Run(Options{Seed: seed})
	if err != nil {
		return Report{}, err
	}
	if err := writeJSON(filepath.Join(dir, "thresholds.json"), DeriveGates(rep)); err != nil {
		return Report{}, err
	}
	if err := writeJSON(filepath.Join(dir, "known_gaps.json"), KnownGapsOf(rep)); err != nil {
		return Report{}, err
	}
	return rep, nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
