package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/benchmark"
)

// benchmarkCLI answers the question a findings count cannot: of the weaknesses
// a target is known to have, how many did Vantage find, and how many of its
// claims were wrong.
//
//	sentinel-vantage benchmark --manifest demo/vantage-lab/manifest.json
//
// The manifest is the answer sheet, written before the run. The command runs the
// three modes, scores each against it, prints the table and exits 1 when recall
// is below --min-recall, so a regression in detection fails a build the same way
// a new finding does.
func benchmarkCLI(args []string) int {
	fs := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	manifestPath := fs.String("manifest", "", "the answer sheet (required)")
	minRecall := fs.Float64("min-recall", 0, "exit 1 when recall is below this (0.0-1.0)")
	sarifPath := fs.String("sarif", "", "write the deepest report as SARIF here")
	asJSON := fs.Bool("json", false, "print the whole run as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*manifestPath) == "" {
		fmt.Fprintln(os.Stderr, "benchmark: --manifest is required")
		fs.Usage()
		return 2
	}
	m, err := benchmark.Load(*manifestPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		return 2
	}

	ctx := context.Background()
	run := benchmark.Run{Manifest: m}
	// Every mode the manifest needs, in order, so the table shows what each one
	// adds. A mode no entry asks for is skipped rather than run for show.
	for _, mode := range []string{"standard", "deep", "intrusive"} {
		if !modeNeeded(m, mode) {
			continue
		}
		opts := adversary.Options{
			AllowRemote: true,
			Deep:        mode != "standard",
			Intrusive:   mode == "intrusive",
		}
		if m.Auth != nil {
			opts.Auth = adversary.Auth{Header: m.Auth.Header, Value: m.Auth.Value}
		}
		rep, err := adversary.Run(ctx, adversary.Target{Kind: "web", URL: m.Target, Root: m.Source}, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "benchmark: %s run: %v\n", mode, err)
			return 1
		}
		run.Reports = append(run.Reports, benchmark.Grade(m, rep, mode))
	}
	if len(run.Reports) == 0 {
		fmt.Fprintln(os.Stderr, "benchmark: the manifest names no entry, so no mode was run")
		return 2
	}

	if *sarifPath != "" {
		if err := writeSARIF(*sarifPath, buildSARIF(deepestReport(run), baselineFile{}, version), os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "benchmark:", err)
			return 2
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(run)
	} else {
		fmt.Print(run.Table())
	}

	s := run.Compute()
	if *minRecall > 0 && s.Recall < *minRecall {
		fmt.Fprintf(os.Stderr, "benchmark: recall %.0f%% is below --min-recall %.0f%%\n", s.Recall*100, *minRecall*100)
		return 1
	}
	return 0
}

// modeNeeded reports whether any entry asks for this mode.
func modeNeeded(m benchmark.Manifest, mode string) bool {
	for _, e := range m.Entries {
		if e.Mode == mode {
			return true
		}
	}
	return false
}

// deepestReport is the last mode's report, which is the one to publish as SARIF.
func deepestReport(run benchmark.Run) adversary.Report {
	last := run.Reports[len(run.Reports)-1]
	return adversary.Report{
		Target:   run.Manifest.Target,
		Mode:     last.Mode,
		Requests: last.Requests,
		Findings: last.Findings,
		Score:    last.Score,
	}
}
