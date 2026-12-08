package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/Alejogalim/sentinel/internal/leakbench"
)

// dragnetBenchFile is one recorded run. It holds counts, rates and leak IDs and
// never a planted value, so the file is safe to commit.
type dragnetBenchFile struct {
	Generated string           `json:"generated"`
	Breaches  []string         `json:"breaches"`
	Report    leakbench.Report `json:"report"`
}

// dragnetBenchCLI plants the seeded leak tree, scans it with dragnet and scores
// the findings against the answer key.
//
//	sentinel-vantage dragnet-bench --seed 1 --out docs/results/dragnet
//
// It writes <UTC>-leakbench-seed<N>.json and latest.json into --out, prints the
// summary table and exits 1 when a realistic floor from thresholds.json is
// missed. --holdout adds the tune and holdout split rows to the table.
func dragnetBenchCLI(args []string) int {
	fs := flag.NewFlagSet("dragnet-bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	seed := fs.Uint64("seed", 1, "seed that fixes every planted value and placement")
	outDir := fs.String("out", "docs/results/dragnet", "directory for the run record and latest.json")
	holdout := fs.Bool("holdout", false, "also print the tune and holdout split rows")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	now := time.Now().UTC()
	rep, err := leakbench.Run(leakbench.Options{Seed: *seed})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dragnet-bench:", err)
		return 1
	}
	breaches, err := leakbench.Breaches(rep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dragnet-bench:", err)
		return 2
	}

	b, err := json.MarshalIndent(dragnetBenchFile{
		Generated: now.Format(time.RFC3339),
		Breaches:  breaches,
		Report:    rep,
	}, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "dragnet-bench:", err)
		return 1
	}
	b = append(b, '\n')
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "dragnet-bench:", err)
		return 2
	}
	runPath := filepath.Join(*outDir, fmt.Sprintf("%s-leakbench-seed%d.json", now.Format("20060102T150405Z"), *seed))
	for _, path := range []string{runPath, filepath.Join(*outDir, "latest.json")} {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "dragnet-bench:", err)
			return 2
		}
	}

	printDragnetBench(os.Stdout, rep, breaches, *holdout)
	fmt.Fprintf(os.Stdout, "\nwrote %s and latest.json\n", runPath)
	if len(breaches) > 0 {
		return 1
	}
	return 0
}

// printDragnetBench writes the run's headline and its rows. Each row is one
// tier, one variant placement, or one rule, with recall and the twin
// false-positive rate.
func printDragnetBench(w io.Writer, rep leakbench.Report, breaches []string, holdout bool) {
	fmt.Fprintf(w, "dragnet bench seed %d: %d providers, %d rules, %d leaks, %d twins, %d base findings\n\n",
		rep.Seed, rep.Providers, rep.Rules, rep.Leaks, rep.Twins, rep.Base)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	header := "ROW\tN\tFOUND\tDEMOTED\tRECALL\tWILSON LO\tTWINS\tFPR\tYOUDEN"
	printRow := func(r leakbench.Row) {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%.3f\t%.3f\t%d\t%.4f\t%.3f\n",
			r.Key, r.N, r.Found, r.Demoted, r.Recall, r.WilsonLo, r.Twins, r.FPR, r.Youden)
	}

	fmt.Fprintln(tw, header)
	tiers := []leakbench.Row{rep.Realistic}
	if holdout {
		tiers = append(tiers, rep.Tune, rep.Holdout)
	}
	tiers = append(tiers, rep.Evasion)
	for _, r := range tiers {
		printRow(r)
	}
	tw.Flush()

	fmt.Fprintln(w, "\nper variant:")
	fmt.Fprintln(tw, header)
	for _, r := range rep.ByVariant {
		printRow(r)
	}
	tw.Flush()

	fmt.Fprintln(w, "\nper rule:")
	fmt.Fprintln(tw, header)
	for _, r := range rep.ByRule {
		printRow(r)
	}
	tw.Flush()

	if len(breaches) == 0 {
		fmt.Fprintln(w, "\ngates: all realistic floors cleared")
		return
	}
	fmt.Fprintln(w, "\ngates: BREACHED")
	for _, b := range breaches {
		fmt.Fprintln(w, "  "+b)
	}
}
