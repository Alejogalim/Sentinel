package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// Carbon re-execs this binary to score untrusted model output in a sandbox.
	carbon.MaybeServeScore()
	// `sentinel-vantage witness verify <file>` runs headless: a proof is only
	// worth something if a script can check it without opening a window.
	if len(os.Args) > 1 && os.Args[1] == "witness" {
		os.Exit(runWitnessCLI(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "maze" {
		os.Exit(runMazeCLI(os.Args[2:]))
	}
	// `sentinel-vantage tripwire decode <file|dir|->` reads a clone on disk,
	// which is the input a saved HAR or a checked-out copy needs and a pasted
	// box cannot give.
	if len(os.Args) > 1 && os.Args[1] == "tripwire" {
		os.Exit(runTripwireCLI(os.Args[2:]))
	}
	// `sentinel-vantage lineup run --app ...` runs the same comparison as the
	// screen with no window, so a report and an evidence pack can be produced
	// from a script.
	if len(os.Args) > 1 && os.Args[1] == "lineup" {
		os.Exit(runLineupCLI(os.Args[2:]))
	}
	// `sentinel-vantage nightscope run --app ...` sweeps once in this process,
	// which is how the pass test can be run from a shell.
	if len(os.Args) > 1 && os.Args[1] == "nightscope" {
		os.Exit(runNightscopeCLI(os.Args[2:]))
	}
	// `sentinel-vantage carbon go|js|summary` runs the measurement harness with
	// no window, so the before/after in the UI can be reproduced from a shell.
	if len(os.Args) > 1 && os.Args[1] == "carbon" {
		os.Exit(runCarbonCLI(os.Args[2:]))
	}
	// `sentinel-vantage vantage run --app ...` runs the attack simulation with
	// no window, so the pass test can be reproduced from a shell.
	if len(os.Args) > 1 && os.Args[1] == "vantage" {
		os.Exit(runVantageCLI(os.Args[2:]))
	}
	// `sentinel-vantage benchmark --manifest ...` scores the engine against a
	// target whose weakness list was written by hand first.
	if len(os.Args) > 1 && os.Args[1] == "benchmark" {
		os.Exit(benchmarkCLI(os.Args[2:]))
	}
	// `sentinel-vantage dragnet-bench --seed N --out DIR` plants the seeded leak
	// tree, scores dragnet against it and records the run.
	if len(os.Args) > 1 && os.Args[1] == "dragnet-bench" {
		os.Exit(dragnetBenchCLI(os.Args[2:]))
	}
	// `sentinel-vantage mcp` serves the findings and the fix plan to an agent
	// over stdio. Stdout is the protocol, so nothing else may print there.
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		os.Exit(runMCPCLI(os.Args[2:]))
	}
	// `sentinel-vantage core` serves the same API and the same built UI as the
	// window, with no window: the screens are designed to work in a Chromium tab
	// too, and the e2e harness needs the core without a desktop session.
	if len(os.Args) > 1 && os.Args[1] == "core" {
		os.Exit(runCore())
	}

	st, err := store.Open(store.DefaultPath())
	if err != nil {
		log.Fatalf("vantage: open store: %v", err)
	}
	defer st.Close()

	bus := events.NewBus()

	ui, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatalf("vantage: ui assets: %v", err)
	}
	if _, err := startCore(st, bus, ui); err != nil {
		log.Fatalf("vantage: core: %v", err)
	}

	// The radar runs in Nucleus. A packaged desktop app starts a local copy and
	// stops it on exit; `make dev` already has one, so the health check skips it.
	// The headless `core` command does not set this, so a CLI stays a CLI.
	nucleusCtx, stopNucleus := context.WithCancel(context.Background())
	if sup := newNucleusSupervisor(); sup != nil {
		localNucleus = sup
		if err := sup.Ensure(nucleusCtx); err != nil {
			log.Printf("vantage: nucleus: %v", err)
		}
		go sup.Watch(nucleusCtx)
		defer func() {
			stopNucleus()
			sup.Stop()
		}()
	} else {
		defer stopNucleus()
	}

	// Create an instance of the app structure
	app := NewApp()

	// Create application with options
	err = wails.Run(&options.App{
		Title:  "Sentinel Vantage",
		Width:  1280,
		Height: 800,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 10, G: 10, B: 10, A: 1},
		OnStartup:        app.startup,
		Bind: []interface{}{
			app,
		},
	})

	if err != nil {
		println("Error:", err.Error())
	}
}
