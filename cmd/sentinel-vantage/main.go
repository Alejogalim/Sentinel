package main

import (
	"embed"
	"io/fs"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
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
