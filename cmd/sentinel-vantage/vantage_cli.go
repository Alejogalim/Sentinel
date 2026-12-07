package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/store"
)

// runVantageCLI handles `sentinel-vantage vantage run`. It runs the same
// simulation the Vantage screen runs, with no window, so a report can be
// reproduced from a shell and the pass test does not need the UI.
//
//	vantage run --app <id|name> [--ai] [--consent] [--deep] [--intrusive] [--json]
//	vantage run --app <id|name> --fix-all [--branch]
func runVantageCLI(args []string) int {
	// `vantage run ...` reads as a subcommand; accept the bare `vantage ...` too.
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("vantage", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	appRef := fs.String("app", "", "app id or name (required)")
	useAI := fs.Bool("ai", false, "write the remediation plan with the configured model")
	deep := fs.Bool("deep", false, "active exploitation checks: forced browsing, IDOR, SSRF, blind SQL, JWT")
	intrusive := fs.Bool("intrusive", false, "controlled writes: mass assignment, stored XSS, login rate limit (needs --deep and --consent)")
	consent := fs.Bool("consent", false, "authorize a public target and a cloud model call")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fixAll := fs.Bool("fix-all", false, "apply the automatic fixes to the app's folder")
	branch := fs.Bool("branch", false, "with --fix-all, commit the batch on a branch of its own")
	browser := fs.Bool("browser", false, "load the app in headless Chromium and test the endpoints its own code calls")
	failOn := fs.String("fail-on", "none", "exit 1 when a finding at this severity or worse is not baselined: none, low, medium, high, critical")
	baselinePath := fs.String("baseline", "", "a baseline file of accepted findings; they do not fail the build")
	writeBaselinePath := fs.String("write-baseline", "", "write this run's findings to a baseline file and exit 0")
	sarifPath := fs.String("sarif", "", "write a SARIF 2.1.0 report here (- for stdout)")

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage vantage run --app <id|name> [--ai] [--consent] [--deep] [--intrusive] [--json]")
		fmt.Fprintln(os.Stderr, "       sentinel-vantage vantage run --app <id|name> [--fail-on high | --baseline f | --write-baseline f | --sarif f] [--fix-all [--branch]]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*appRef) == "" {
		fs.Usage()
		return 2
	}

	ctx := context.Background()
	st, err := store.Open(store.DefaultPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "vantage:", err)
		return 1
	}
	defer st.Close()

	app, err := findApp(ctx, st, *appRef)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vantage:", err)
		return 1
	}

	threshold, err := parseFailOn(*failOn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vantage:", err)
		return 2
	}
	if *baselinePath != "" && *writeBaselinePath != "" {
		fmt.Fprintln(os.Stderr, "vantage: --baseline and --write-baseline are different runs; use one")
		return 2
	}
	var base baselineFile
	if *baselinePath != "" {
		loaded, err := loadBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "vantage:", err)
			return 2
		}
		base = loaded
	}

	if *deep && !*consent {
		fmt.Fprintln(os.Stderr, "vantage: --deep runs active checks and needs --consent")
		return 2
	}
	if *intrusive && (!*deep || !*consent) {
		fmt.Fprintln(os.Stderr, "vantage: --intrusive writes test records and needs --deep and --consent")
		return 2
	}
	opts := adversary.Options{
		AllowRemote: *consent, Deep: *deep || *intrusive, Intrusive: *intrusive,
		Browser: *browser,
	}
	if *useAI {
		stored, found, err := st.LoadAISettings(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "vantage:", err)
			return 1
		}
		set := resolveAISettings(stored, found)
		if p, ok := providerFromSettings(set); ok {
			if p.Local || (*consent && set.ConsentPreview) {
				opts.AI = ai.New(p)
				opts.Model = p.Model
			} else {
				fmt.Fprintln(os.Stderr, "vantage: cloud plan needs --consent and the install's consent preview; running rules-only")
			}
		} else {
			fmt.Fprintln(os.Stderr, "vantage: no AI provider configured; running rules-only")
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, vantageTimeout)
	defer cancel()

	rep, err := adversary.Run(runCtx, adversary.Target{Kind: app.Kind, URL: app.URL, Root: app.Root}, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vantage:", err)
		return 1
	}

	// With --json the stream is one JSON document and nothing else: a consumer
	// pipes it into jq. Everything else after this point goes to stderr.
	note := os.Stdout
	if *asJSON {
		note = os.Stderr
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printVantageReport(rep)
	}

	// A baseline write happens before the gate: the run that records what is
	// accepted cannot also fail because of it.
	if *writeBaselinePath != "" {
		fresh := newBaseline(rep)
		if err := writeBaseline(*writeBaselinePath, fresh); err != nil {
			fmt.Fprintln(os.Stderr, "vantage:", err)
			return 2
		}
		fmt.Fprintf(note, "vantage: wrote %d finding(s) to %s\n", len(fresh.Accepted), *writeBaselinePath)
	}

	if *sarifPath != "" {
		if err := writeSARIF(*sarifPath, buildSARIF(rep, base, version), note); err != nil {
			fmt.Fprintln(os.Stderr, "vantage:", err)
			return 2
		}
		if *sarifPath != "-" {
			fmt.Fprintf(note, "vantage: wrote SARIF to %s\n", *sarifPath)
		}
	}

	if !*fixAll {
		// The gate is the last word: a pipeline reads the exit code, not the log.
		res := gate(rep, threshold, base)
		fmt.Fprintln(note, summarizeGate(res, threshold))
		if res.Failed {
			return 1
		}
		return 0
	}
	if strings.TrimSpace(app.Root) == "" {
		fmt.Fprintln(os.Stderr, "vantage: --fix-all needs an app with a source folder")
		return 1
	}
	fixes, err := adversary.Suggest(app.Root, rep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vantage:", err)
		return 1
	}
	if len(fixes) == 0 {
		fmt.Fprintln(os.Stderr, "vantage: this run produced no automatic fixes")
		return 1
	}
	res, err := adversary.ApplyAll(app.Root, fixes, *branch)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vantage:", err)
		return 1
	}
	if !res.Applied {
		fmt.Fprintln(note, "vantage: nothing to apply; the files already match every patch")
		return 0
	}
	fmt.Fprintf(note, "vantage: applied %d fix(es) to %d file(s)\n", len(res.Fixes), len(res.Files))
	for _, f := range res.Files {
		fmt.Fprintln(note, "  "+f)
	}
	if res.Branch != "" {
		fmt.Fprintf(note, "  review: git diff %s..%s\n", res.From, res.Branch)
	}
	// A run that applied fixes still reports what the gate saw: the fix is the
	// answer, but the pipeline should know which weaknesses were found.
	gateRes := gate(rep, threshold, base)
	fmt.Fprintln(note, summarizeGate(gateRes, threshold))
	if gateRes.Failed {
		return 1
	}
	return 0
}

// findApp resolves an id or a name. A name matches when it equals an app's
// name, case-insensitively; anything ambiguous is refused rather than guessed.
func findApp(ctx context.Context, st *store.Store, ref string) (store.App, error) {
	apps, err := st.ListApps(ctx)
	if err != nil {
		return store.App{}, err
	}
	if id, err := strconv.ParseInt(strings.TrimSpace(ref), 10, 64); err == nil {
		for _, a := range apps {
			if a.ID == id {
				return a, nil
			}
		}
		return store.App{}, fmt.Errorf("no app with id %d", id)
	}
	var matches []store.App
	for _, a := range apps {
		if strings.EqualFold(strings.TrimSpace(a.Name), strings.TrimSpace(ref)) {
			matches = append(matches, a)
		}
	}
	switch len(matches) {
	case 0:
		return store.App{}, fmt.Errorf("no app named %q", ref)
	case 1:
		return matches[0], nil
	default:
		return store.App{}, fmt.Errorf("%q names %d apps; use the id", ref, len(matches))
	}
}

// printVantageReport is the human transcript: score, every finding worst-first,
// then the plan.
func printVantageReport(rep adversary.Report) {
	fmt.Printf("target: %s (%s, %s)\n", rep.Target, rep.Kind, rep.Mode)
	fmt.Printf("score:  %d/100 in %s, %d request(s)\n\n", rep.Score, rep.Duration.Round(time.Millisecond), rep.Requests)

	if len(rep.Findings) == 0 {
		fmt.Println("no weakness was proved.")
	} else {
		for _, f := range rep.Findings {
			where := f.Location.URL
			if f.Location.File != "" {
				where = f.Location.File
				if f.Location.Line > 0 {
					where += ":" + strconv.Itoa(f.Location.Line)
				}
			}
			if f.Location.Param != "" {
				where += " (" + f.Location.Param + ")"
			}
			fmt.Printf("%s %-8s %-13s %s\n", f.ID, strings.ToUpper(string(f.Severity)), f.Category, f.Title)
			fmt.Printf("        %s\n", where)
			fmt.Printf("        evidence: %s\n", f.Evidence)
			fmt.Printf("        fix: %s\n\n", f.Fix)
		}
	}

	if rep.Summary != "" {
		fmt.Println("plan:", rep.Summary)
	}
	if len(rep.Steps) > 0 {
		fmt.Println("\ntranscript:")
		for _, s := range rep.Steps {
			fmt.Printf("  %-7s %s — %s\n", s.Agent, s.Title, s.Detail)
		}
	}
	for _, n := range rep.Notes {
		fmt.Println("note:", n)
	}
}
