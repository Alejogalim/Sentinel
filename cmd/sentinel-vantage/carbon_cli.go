package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Carbon deadlines. A Go measurement builds two binaries per run; a JS run is
// five model calls per variant, and a slow model is still a real measurement.
const (
	carbonGoTimeout = 15 * time.Minute
	carbonJSTimeout = 45 * time.Minute
)

// defaultCarbonPkg is what `carbon go` measures when --pkg is omitted: Sentinel's
// own release, which is also the T4 dogfooding target.
const defaultCarbonPkg = "./cmd/sentinel-perimeter"

// carbonRunMu serialises measurements: two builds racing over the same out dir
// and results dir would interleave artifacts, and the route answers 409 instead.
var carbonRunMu sync.Mutex

// carbonPkgPattern is the only package shape a measurement may build: a relative
// path inside the checkout. It cannot reach outside the repo, and with no ".."
// in it (checked separately) it cannot climb out either.
var carbonPkgPattern = regexp.MustCompile(`^\./[A-Za-z0-9_./-]+$`)

// validCarbonPkg accepts `./cmd/sentinel-perimeter` and rejects absolute paths,
// flags, and anything that tries to leave the checkout.
func validCarbonPkg(pkg string) bool {
	return carbonPkgPattern.MatchString(pkg) && !strings.Contains(pkg, "..")
}

// carbonRunsMax bounds one batch in both the route and the CLI.
const carbonRunsMax = 20

// clampCarbonRuns keeps a batch between 1 and 20; 0 means "the builder's
// default", which the callers rely on when the flag or field is absent.
func clampCarbonRuns(n int) int {
	if n <= 0 {
		return 0
	}
	if n > carbonRunsMax {
		return carbonRunsMax
	}
	return n
}

// runCarbonCLI handles `sentinel-vantage carbon go|js|summary`.
//
//	carbon go --pkg ./cmd/sentinel-perimeter [--runs N] [--target name]
//	carbon js [--runs 5] [--model name] [--consent]
//	carbon summary [--json]
//
// It runs the same harness the Carbon screen runs, with no window, so a
// measurement can be reproduced from a shell.
func runCarbonCLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage carbon go --pkg <pkg> [--runs N] | carbon js [--runs 5] [--consent] | carbon summary [--json]")
		return 2
	}
	root := carbonRepoRoot()
	dir := carbon.ResultsDir(root)

	switch args[0] {
	case "go":
		return carbonGoCLI(root, dir, args[1:])
	case "js":
		return carbonJSCLI(root, dir, args[1:])
	case "summary":
		return carbonSummaryCLI(dir, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "carbon: unknown command %q\n", args[0])
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage carbon go --pkg <pkg> [--runs N] | carbon js [--runs 5] [--consent] | carbon summary [--json]")
		return 2
	}
}

func carbonGoCLI(root, dir string, args []string) int {
	opts := carbon.GoOpts{Pkg: defaultCarbonPkg}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--pkg":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "carbon go: --pkg needs a package path")
				return 2
			}
			opts.Pkg = args[i+1]
			i++
		case "--target":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "carbon go: --target needs a name")
				return 2
			}
			opts.Target = args[i+1]
			i++
		case "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "carbon go: --out needs a directory")
				return 2
			}
			opts.Out = args[i+1]
			i++
		case "--runs":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "carbon go: --runs needs a number")
				return 2
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				fmt.Fprintf(os.Stderr, "carbon go: --runs %q is not a positive number\n", args[i+1])
				return 2
			}
			opts.Runs = clampCarbonRuns(n)
			i++
		default:
			fmt.Fprintf(os.Stderr, "carbon go: unknown argument %q\n", args[i])
			return 2
		}
	}
	if !validCarbonPkg(opts.Pkg) {
		fmt.Fprintf(os.Stderr, "carbon go: %q is not a package path like ./cmd/sentinel-perimeter\n", opts.Pkg)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), carbonGoTimeout)
	defer cancel()
	logs, runErr := carbon.RunGo(ctx, root, opts)
	// Store whatever the batch measured before reporting a partial failure.
	writeErr := carbon.WriteLogs(dir, logs)
	if runErr != nil {
		fmt.Fprintln(os.Stderr, "carbon go:", runErr)
		if writeErr != nil {
			fmt.Fprintln(os.Stderr, "carbon go: storing the runs also failed:", writeErr)
		}
		return 1
	}
	if writeErr != nil {
		fmt.Fprintln(os.Stderr, "carbon go:", writeErr)
		return 1
	}
	fmt.Fprintf(os.Stderr, "carbon go: %d run(s) written to %s\n", len(logs), dir)
	printCarbonRows(carbon.Summarize(logs))
	return 0
}

func carbonJSCLI(root, dir string, args []string) int {
	opts := carbon.JSOpts{Runs: 5}
	model := ""
	consent := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--runs":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "carbon js: --runs needs a number")
				return 2
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				fmt.Fprintf(os.Stderr, "carbon js: --runs %q is not a positive number\n", args[i+1])
				return 2
			}
			opts.Runs = clampCarbonRuns(n)
			i++
		case "--model":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "carbon js: --model needs a name")
				return 2
			}
			model = args[i+1]
			i++
		case "--consent":
			consent = true
		default:
			fmt.Fprintf(os.Stderr, "carbon js: unknown argument %q\n", args[i])
			return 2
		}
	}

	// The JS measurement sends the shipped bundle to a model, so it goes through
	// the same provider and consent decision as the route: a cloud model needs
	// --consent and the install's cloud-preview setting; a local one needs
	// neither.
	st, err := store.Open(store.DefaultPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "carbon js:", err)
		return 1
	}
	defer st.Close()
	stored, found, err := st.LoadAISettings(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "carbon js:", err)
		return 1
	}
	set := resolveAISettings(stored, found)
	p, ok := providerFromSettings(set)
	if !ok {
		fmt.Fprintln(os.Stderr, "carbon js:", errNoProvider)
		return 1
	}
	if !p.Local && !(consent && set.ConsentPreview) {
		fmt.Fprintln(os.Stderr, "carbon js:", errNoConsent, "(pass --consent and enable cloud previews in Settings)")
		return 1
	}
	if model == "" {
		model = p.Model
	}
	opts.Model = model

	ctx, cancel := context.WithTimeout(context.Background(), carbonJSTimeout)
	defer cancel()
	logs, runErr := carbon.RunJS(ctx, root, ai.New(p), model, opts)
	writeErr := carbon.WriteLogs(dir, logs)
	if runErr != nil {
		fmt.Fprintln(os.Stderr, "carbon js:", runErr)
		if writeErr != nil {
			fmt.Fprintln(os.Stderr, "carbon js: storing the runs also failed:", writeErr)
		}
		return 1
	}
	if writeErr != nil {
		fmt.Fprintln(os.Stderr, "carbon js:", writeErr)
		return 1
	}
	fmt.Fprintf(os.Stderr, "carbon js: %d run(s) written to %s\n", len(logs), dir)
	printCarbonRows(carbon.Summarize(logs))
	return 0
}

func carbonSummaryCLI(dir string, args []string) int {
	wantJSON := false
	for _, a := range args {
		if a == "--json" {
			wantJSON = true
			continue
		}
		fmt.Fprintf(os.Stderr, "carbon summary: unknown argument %q\n", a)
		return 2
	}
	logs, loadErr := carbon.LoadLogs(dir)
	if loadErr != nil {
		fmt.Fprintln(os.Stderr, "carbon summary:", loadErr)
	}
	rows := carbon.Summarize(logs)
	runs := carbon.Briefs(logs)
	if len(runs) > 50 {
		runs = runs[:50]
	}
	errors := carbon.CountErrors(logs)

	if wantJSON {
		body := map[string]any{"dir": dir, "rows": rows, "runs": runs, "logs": len(logs), "errors": errors}
		if loadErr != nil {
			body["warning"] = loadErr.Error()
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(body); err != nil {
			fmt.Fprintln(os.Stderr, "carbon summary:", err)
			return 1
		}
		return 0
	}

	fmt.Printf("%s — %d stored run log(s), %d error(s)\n\n", dir, len(logs), errors)
	if len(rows) == 0 {
		fmt.Println("No measured pairs yet. Run `sentinel-vantage carbon go` or `carbon js`.")
		return 0
	}
	printCarbonRows(rows)
	return 0
}

// printCarbonRows renders the before/after table grouped Go then JS, followed by
// the methodology lines the table cannot carry: the baseline exclusion for Go,
// and the token budget with its cap counts for JS.
func printCarbonRows(rows []carbon.Row) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "KIND\tTARGET\tMODEL\tMETRIC\tPLAIN\tHARDENED\tCHANGE\tN")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
			r.Kind, r.Target, r.Model, r.Metric,
			carbonValue(r, r.Plain, r.PlainCapped),
			carbonValue(r, r.Hardened, r.HardenedCapped),
			carbonChange(r.Plain, r.Hardened), r.N)
	}
	_ = w.Flush()

	type groupKey struct{ kind, target, model string }
	seen := map[groupKey]bool{}
	var order []groupKey
	for _, r := range rows {
		k := groupKey{r.Kind, r.Target, r.Model}
		if !seen[k] {
			seen[k] = true
			order = append(order, k)
		}
	}
	var notes []string
	for _, k := range order {
		var first carbon.Row
		for _, r := range rows {
			if r.Kind == k.kind && r.Target == k.target && r.Model == k.model {
				first = r
				break
			}
		}
		label := k.target
		if k.model != "" {
			label += " (" + k.model + ")"
		}
		if k.kind == "go" && first.BaselineExcluded > 0 {
			notes = append(notes, fmt.Sprintf("%s: baseline-excluded: %d names and strings a dependencies-only build already contains", label, first.BaselineExcluded))
		}
		if k.kind == "js" {
			var capped []string
			if first.PlainCapped > 0 {
				capped = append(capped, fmt.Sprintf("%d of %d plain runs hit the cap", first.PlainCapped, first.PlainN))
			}
			if first.HardenedCapped > 0 {
				capped = append(capped, fmt.Sprintf("%d of %d hardened runs hit the cap", first.HardenedCapped, first.HardenedN))
			}
			note := fmt.Sprintf("%s: budget %s tokens", label, carbonNumber(float64(first.MaxTokens), "tokens"))
			if len(capped) > 0 {
				note += "; " + strings.Join(capped, ", ") + " — tokens out is a lower bound (≥)"
			}
			notes = append(notes, note)
		}
	}
	if len(notes) > 0 {
		fmt.Println()
		for _, n := range notes {
			fmt.Println(n)
		}
	}
}

func carbonValue(r carbon.Row, v float64, capped int) string {
	text := carbonNumber(v, r.Unit)
	if r.Metric == "Tokens out" && capped > 0 {
		return "≥" + text
	}
	return text
}

func carbonNumber(v float64, unit string) string {
	switch unit {
	case "%":
		return fmt.Sprintf("%.1f%%", v)
	case "MB":
		return fmt.Sprintf("%.1f MB", v)
	case "s":
		return fmt.Sprintf("%.1fs", v)
	case "of 50":
		return fmt.Sprintf("%.1f/50", v)
	default:
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
}

func carbonChange(plain, hardened float64) string {
	if plain == 0 {
		if hardened == 0 {
			return "—"
		}
		return "new"
	}
	if hardened == plain {
		return "0.0%"
	}
	return fmt.Sprintf("%+.1f%%", (hardened-plain)/plain*100)
}

// carbonRepoRoot is the checkout a measurement runs in. The core and CLI both
// need real sources to build and measure, so this walks up from the working
// directory (and then the executable) to the nearest go.mod.
func carbonRepoRoot() string {
	if wd, err := os.Getwd(); err == nil {
		if root, ok := findGoModule(wd); ok {
			return root
		}
	}
	if exe, err := os.Executable(); err == nil {
		if root, ok := findGoModule(filepath.Dir(exe)); ok {
			return root
		}
	}
	wd, _ := os.Getwd()
	return wd
}

func findGoModule(start string) (string, bool) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", false
	}
	for range 12 {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", false
}
