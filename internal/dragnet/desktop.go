package dragnet

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// DesktopKind names the desktop shell a folder packages its code into.
type DesktopKind string

const (
	DesktopNone     DesktopKind = ""
	DesktopElectron DesktopKind = "electron"
	DesktopTauri    DesktopKind = "tauri"
	DesktopWails    DesktopKind = "wails"
)

// detectDesktop reads the shell markers at the folder root. Wails and Tauri keep
// their backend in Go and Rust, which ships inside the app binary, so the
// backend counts as shipped code for those shells. Electron's main process is
// JavaScript and is already classified as client code.
func detectDesktop(root string) DesktopKind {
	if exists(filepath.Join(root, "wails.json")) {
		return DesktopWails
	}
	if exists(filepath.Join(root, "src-tauri", "tauri.conf.json")) {
		return DesktopTauri
	}
	if electronProject(root) {
		return DesktopElectron
	}
	return DesktopNone
}

// electronProject reports whether the root package.json depends on electron.
func electronProject(root string) bool {
	body, err := os.ReadFile(filepath.Join(root, "package.json"))
	if err != nil {
		return false
	}
	var pkg struct {
		Dependencies    map[string]json.RawMessage `json:"dependencies"`
		DevDependencies map[string]json.RawMessage `json:"devDependencies"`
	}
	if json.Unmarshal(body, &pkg) != nil {
		return false
	}
	_, dep := pkg.Dependencies["electron"]
	_, dev := pkg.DevDependencies["electron"]
	return dep || dev
}

// desktopShipped lifts a backend file that the desktop shell compiles into the
// shipped app. Any other file keeps the class classifyPath gave it.
func desktopShipped(kind DesktopKind, rel string, cls PathClass) PathClass {
	if cls != ClassServer {
		return cls
	}
	switch kind {
	case DesktopWails:
		if path.Ext(rel) == ".go" {
			return ClassClient
		}
	case DesktopTauri:
		if path.Ext(rel) == ".rs" && strings.HasPrefix(rel, "src-tauri/") {
			return ClassClient
		}
	}
	return cls
}

// asarBuildDirs are the build-output folders the walk skips for text. An
// app.asar a packager writes there is still read: packaged code ships.
var asarBuildDirs = map[string]bool{"dist": true, "build": true, "out": true}

// underAsarBuildDir reports whether a folder-relative path sits under one of the
// build-output folders, so the walk reads only its .asar archives.
func underAsarBuildDir(rel string) bool {
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		if asarBuildDirs[seg] {
			return true
		}
	}
	return false
}

// isAsarFile reports whether a folder-relative path is an Electron app archive.
func isAsarFile(rel string) bool {
	return strings.EqualFold(filepath.Ext(rel), ".asar")
}
