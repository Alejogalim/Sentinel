package tripwire

import (
	"path/filepath"

	"github.com/Alejogalim/sentinel/internal/store"
)

// ServerLayout reports where an app's source lives and which file holds the
// route table, without exposing the naming machinery that produces canaries.
//
// lang is "ts" for a frontend entry, "go" for a Go route table and "" when the
// app has no patchable source. entryFile is the TypeScript entry (src/main.tsx
// and friends) and muxFile the Go file that builds the *http.ServeMux; both are
// root-relative with forward slashes, and one of them is "" depending on lang.
//
// It is the additive wrapper over inspectApp that other packages (Fortify's
// planner) need: discovering the mux twice would drift, and the rules for which
// file that is are the ones this package already implements.
func ServerLayout(app store.App) (lang, entryFile, muxFile string) {
	v := inspectApp(app)
	if v.root == "" {
		return "", "", ""
	}
	return v.lang, filepath.ToSlash(v.entryFile), filepath.ToSlash(v.muxFile)
}

// PlantedFile reports the module Tripwire writes its marks into for this app, and
// whether it is already in the source. The module is named after the app (it
// must not read as a decoy), so callers ask here instead of searching for a
// marker string.
func PlantedFile(app store.App) (string, bool) {
	v := inspectApp(app)
	if v.root == "" || v.helper == "" {
		return "", false
	}
	_, ok := readText(v.root, v.helper)
	return filepath.ToSlash(v.helper), ok
}
