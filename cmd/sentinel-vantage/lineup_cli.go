package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// runLineupCLI handles `sentinel-vantage lineup run --app <id|name> --url|--root`.
// It is the same comparison the Lineup screen runs, with no window: a scheduled
// job or a shell script can produce and export a report.
func runLineupCLI(args []string) int {
	if len(args) == 0 || args[0] != "run" {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage lineup run --app <id|name> (--url <url> | --root <dir>) [--original <url>] [--ai] [--export <file.zip>]")
		return 2
	}

	var (
		appRef  string
		origURL string
		susURL  string
		susRoot string
		wantAI  bool
		export  string
	)
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--app":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "lineup: --app needs an id or a name")
				return 2
			}
			appRef = args[i+1]
			i++
		case "--original":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "lineup: --original needs a url")
				return 2
			}
			origURL = args[i+1]
			i++
		case "--url":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "lineup: --url needs a value")
				return 2
			}
			susURL = args[i+1]
			i++
		case "--root":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "lineup: --root needs a path")
				return 2
			}
			susRoot = args[i+1]
			i++
		case "--ai":
			wantAI = true
		case "--export":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "lineup: --export needs a path")
				return 2
			}
			export = args[i+1]
			i++
		default:
			fmt.Fprintf(os.Stderr, "lineup: unknown argument %q\n", args[i])
			return 2
		}
	}
	if appRef == "" || (susURL == "" && susRoot == "") {
		fmt.Fprintln(os.Stderr, "usage: sentinel-vantage lineup run --app <id|name> (--url <url> | --root <dir>) [--original <url>] [--ai] [--export <file.zip>]")
		return 2
	}

	st, err := store.Open(store.DefaultPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "lineup:", err)
		return 1
	}
	defer st.Close()
	if err := entitlementCheck(context.Background(), st, overclock.FeatureLineup); err != nil {
		fmt.Fprintln(os.Stderr, "lineup:", err)
		return 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), lineupDeadline)
	defer cancel()

	app, err := resolveAppRef(ctx, st, appRef)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lineup:", err)
		return 1
	}

	marks, _, err := lineup.FamilyMarks(ctx, st, app.ID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lineup: warning: cannot read the app family's marks:", err)
	}

	// A CLI comparison is a case like any other: the desk shows it, the agent can
	// work it, and the pack can carry its notices. The same suspect found twice is
	// the same case.
	cs, _, err := ensureLineupCase(ctx, st, store.LineupCase{
		AppID: app.ID, Title: "Copy of " + app.Name + ": " + lineupSuspect{URL: susURL, Root: susRoot}.label(),
		SuspectURL: susURL, SuspectRoot: susRoot, Source: lineupSourceManual, Status: lineupStatusOpen,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "lineup:", err)
		return 1
	}

	opts := lineup.Options{
		App:         app,
		CaseID:      cs.ID,
		Suspect:     lineup.Suspect{URL: susURL, Root: susRoot},
		OriginalURL: origURL,
		Store:       st,
		Marks:       marks,
		Ledger:      tripwire.LedgerPath(),
		Ledgers:     tripwire.LedgerPaths(),
	}
	if wantAI {
		// The CLI has no dialog to ask for consent in, so it prints what would
		// leave the machine and only runs a cloud judge when the operator's
		// settings already say they have approved cloud previews. A local model
		// needs no such confirmation.
		stored, found, err := st.LoadAISettings(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "lineup:", err)
			return 1
		}
		set := resolveAISettings(stored, found)
		p, ok := providerFromSettings(set)
		if !ok {
			fmt.Fprintln(os.Stderr, "lineup: no usable AI provider; run without --ai for stage 1 only")
			return 1
		}
		if !p.Local && !set.ConsentPreview {
			fmt.Fprintln(os.Stderr, "lineup: cloud judge disabled (consent preview off); run without --ai, or enable it in Settings")
			return 1
		}
		opts.Client = ai.New(p)
		opts.Model = p.Model
	}

	rep, err := lineup.Run(ctx, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lineup:", err)
		return 1
	}
	if strength := string(rep.Verdict.Strength); strength != "" {
		if _, err := st.UpdateLineupCase(ctx, cs.ID, store.LineupCasePatch{Strength: &strength}); err != nil {
			fmt.Fprintln(os.Stderr, "lineup: warning: the case strength was not stored:", err)
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, "lineup:", err)
		return 1
	}

	if export != "" {
		pack, err := lineup.Export(rep, lineup.ExportOptions{Store: st})
		if err != nil {
			fmt.Fprintln(os.Stderr, "lineup: export:", err)
			return 1
		}
		if err := os.WriteFile(export, pack, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "lineup: export:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "lineup: evidence pack written to %s\n", export)
	}
	return 0
}

// resolveAppRef finds an app by id or by name. A name is what a person types;
// an id is what a script has.
func resolveAppRef(ctx context.Context, st *store.Store, ref string) (store.App, error) {
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil {
		return st.GetApp(ctx, id)
	}
	apps, err := st.ListApps(ctx)
	if err != nil {
		return store.App{}, err
	}
	for _, a := range apps {
		if strings.EqualFold(a.Name, strings.TrimSpace(ref)) {
			return a, nil
		}
	}
	return store.App{}, fmt.Errorf("no app named %q", ref)
}

// lineupDeadline bounds one CLI comparison: two flows plus the judge.
const lineupDeadline = 6 * time.Minute
