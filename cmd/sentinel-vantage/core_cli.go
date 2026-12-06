package main

import (
	"io/fs"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// runCore serves the Vantage core API and the built UI on $SENTINEL_CORE_ADDR
// (default 127.0.0.1:7710) without opening a window. It is the same router the
// Wails window uses — L0 says the screens must work in a Chromium tab too — and
// it is what scripts/e2e.sh talks to on a machine with no desktop session.
func runCore() int {
	st, err := store.Open(store.DefaultPath())
	if err != nil {
		log.Printf("vantage: open store: %v", err)
		return 1
	}
	defer st.Close()

	ui, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Printf("vantage: ui assets: %v", err)
		return 1
	}
	if _, err := startCore(st, events.NewBus(), ui); err != nil {
		log.Printf("vantage: core: %v", err)
		return 1
	}
	log.Printf("vantage: core on %s (no window; UI served at /)", coreAddr())

	// The window's close is what stops the process normally; here a signal is.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	return 0
}
