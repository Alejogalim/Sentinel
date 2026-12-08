package protect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/maze"
)

// TestUsableContact is the rule the honest files apply, exposed so the API can
// refuse a form before it saves one: printable ASCII, 120 bytes at most.
func TestUsableContact(t *testing.T) {
	for _, ok := range []string{"", "a@b.example", "licensing@example.com", strings.Repeat("a", 120)} {
		if !UsableContact(ok) {
			t.Fatalf("UsableContact(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"a b@example.com", "a@b.example\n", strings.Repeat("a", 121), "ünïcode@example.com"} {
		if UsableContact(bad) {
			t.Fatalf("UsableContact(%q) = true, want false", bad)
		}
	}
}

// TestUsableCanonicalURL keeps the plan from printing something that is not a URL
// into every honest file.
func TestUsableCanonicalURL(t *testing.T) {
	for _, ok := range []string{"", "https://app.example.com", "http://localhost:8080/"} {
		if !UsableCanonicalURL(ok) {
			t.Fatalf("UsableCanonicalURL(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{
		"app.example.com", "ftp://app.example.com", strings.Repeat("https://a/", 30),
		"https://app.example.com/\n",
	} {
		if UsableCanonicalURL(bad) {
			t.Fatalf("UsableCanonicalURL(%q) = true, want false", bad)
		}
	}
}

// TestUsableLicense is the same rule for the licence sentence.
func TestUsableLicense(t *testing.T) {
	if !UsableLicense("") || !UsableLicense("All rights reserved.") {
		t.Fatal("UsableLicense rejected a valid licence")
	}
	if UsableLicense("All rights\nreserved.") || UsableLicense(strings.Repeat("x", 201)) {
		t.Fatal("UsableLicense accepted an unusable licence")
	}
}

// TestSettingsResolveDefaults checks the fallback chain: the app's own URL, the
// install's contact, and the licence the Maze screen has always used.
func TestSettingsResolveDefaults(t *testing.T) {
	app := App{ID: 1, Name: "App", URL: "https://app.example.com"}
	if got := settingsCanonical(Settings{}, app); got != "https://app.example.com" {
		t.Fatalf("canonical = %q, want the app's URL", got)
	}
	if got := settingsCanonical(Settings{CanonicalURL: "https://own.example"}, app); got != "https://own.example" {
		t.Fatalf("canonical = %q, want the configured one", got)
	}

	t.Setenv("SENTINEL_MAZE_CONTACT", "ops@example.com")
	if got := settingsContact(Settings{}); got != "ops@example.com" {
		t.Fatalf("contact = %q, want the environment's", got)
	}
	if got := settingsContact(Settings{Contact: "me@example.com"}); got != "me@example.com" {
		t.Fatalf("contact = %q, want the configured one", got)
	}
	t.Setenv("SENTINEL_MAZE_CONTACT", "")
	if got := settingsContact(Settings{}); got != maze.Contact {
		t.Fatalf("contact = %q, want maze.Contact", got)
	}

	if got := settingsLicense(Settings{}); got != DefaultLicense {
		t.Fatalf("license = %q, want DefaultLicense", got)
	}
	if got := settingsLicense(Settings{License: "MIT"}); got != "MIT" {
		t.Fatalf("license = %q", got)
	}
}

// TestMergeRobotsHalfMarker is the case a naive merge gets wrong: one marker
// without the other is not Sentinel's block to rewrite, so the file is left as it
// is rather than having text guessed at.
func TestMergeRobotsHalfMarker(t *testing.T) {
	generated := maze.HonestFilesForApp(maze.HonestOptions{App: "App", TrapPrefix: "/legacy-export"})["robots.txt"]
	for _, partial := range []string{
		"User-agent: *\n# BEGIN sentinel\nDisallow: /x\n",
		"User-agent: *\n# END sentinel\nDisallow: /x\n",
	} {
		got, changed := mergeRobots(partial, generated)
		if changed || got != partial {
			t.Fatalf("mergeRobots rewrote a half-marked file:\n%s", got)
		}
	}
}

// TestMergeRobotsAppendsBlock covers a file that ends without a newline and one
// that already ends with one: the block must be separated from the user's text in
// both, and nothing of theirs dropped.
func TestMergeRobotsAppendsBlock(t *testing.T) {
	generated := maze.HonestFilesForApp(maze.HonestOptions{App: "App", TrapPrefix: "/legacy-export"})["robots.txt"]
	for _, theirs := range []string{"User-agent: *\nDisallow: /drafts\n", "User-agent: *\nDisallow: /drafts"} {
		got, changed := mergeRobots(theirs, generated)
		if !changed {
			t.Fatal("mergeRobots did not append a block")
		}
		if !strings.HasPrefix(got, "User-agent: *\nDisallow: /drafts\n") {
			t.Fatalf("the user's text moved:\n%q", got)
		}
		if !strings.Contains(got, robotsBegin) || !strings.Contains(got, robotsEnd) {
			t.Fatalf("no block:\n%s", got)
		}
		// Appending twice must be a no-op: the block is found by its markers.
		again, moved := mergeRobots(got, generated)
		if moved || again != got {
			t.Fatal("mergeRobots is not idempotent")
		}
	}
}

// TestInsertExpressTrapNoImports covers a CommonJS server with one require: the
// declaration still lands beside it, as a require of the .cjs file, and the mount
// follows the express() assignment.
func TestInsertExpressTrapNoImports(t *testing.T) {
	body := "const express = require('express')\nconst app = express()\napp.listen(3000)\n"
	got, err := insertExpressTrap(body, "app", ExpressCJS, true)
	if err != nil {
		t.Fatalf("insertExpressTrap: %v", err)
	}
	want := "const { sentinelTrap } = require('./sentinel-trap.cjs')\nconst app = express()"
	if !strings.Contains(got, want) {
		t.Fatalf("the require does not sit beside the app's own one:\n%s", got)
	}
	if !strings.Contains(got, "app.use(sentinelTrap)") {
		t.Fatalf("the mount is missing:\n%s", got)
	}
	if _, err := insertExpressTrap("const server = 1\n", "app", ExpressCJS, true); err == nil {
		t.Fatal("insertExpressTrap accepted a file with no express() assignment")
	}

	// An ESM server gets the import, beside its own imports.
	esm := "import express from 'express'\n\nconst app = express()\napp.listen(3000)\n"
	got, err = insertExpressTrap(esm, "app", ExpressMiddleware, false)
	if err != nil {
		t.Fatalf("insertExpressTrap(esm): %v", err)
	}
	if !strings.Contains(got, "import express from 'express'\nimport { sentinelTrap } from './sentinel-trap.mjs'") {
		t.Fatalf("the import does not sit beside the app's own one:\n%s", got)
	}
	if !strings.Contains(got, "app.use(sentinelTrap)") {
		t.Fatalf("the mount is missing:\n%s", got)
	}

	// A file with no declaration to sit beside still gets one at the top.
	got, err = insertExpressTrap("const app = express()\n", "app", ExpressCJS, true)
	if err != nil {
		t.Fatalf("insertExpressTrap(no requires): %v", err)
	}
	if !strings.HasPrefix(got, "const { sentinelTrap } = require('./sentinel-trap.cjs')") {
		t.Fatalf("the declaration is not at the top:\n%s", got)
	}
}

// TestIsCommonJS pins the module-system read: require() without ES syntax is
// CommonJS, anything with import/export is ESM.
func TestIsCommonJS(t *testing.T) {
	commonjs := []string{
		"const express = require('express')\nconst app = express()\n",
		"'use strict'\nconst app = require('express')()\n",
	}
	for _, body := range commonjs {
		if !isCommonJS(body) {
			t.Fatalf("isCommonJS(%q) = false", body)
		}
	}
	esm := []string{
		"import express from 'express'\nconst app = express()\n",
		"const app = require('express')()\nexport default app\n",
		"const app = express()\napp.listen(3000)\n",
	}
	for _, body := range esm {
		if isCommonJS(body) {
			t.Fatalf("isCommonJS(%q) = true", body)
		}
	}
}

// TestInsertBeforeMuxReturn covers the mux registration: the line lands inside the
// function that builds the mux, and a file with no mux is an error rather than a
// patch that would not compile.
func TestInsertBeforeMuxReturn(t *testing.T) {
	body := "package main\n\nfunc router() *http.ServeMux {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n\treturn mux\n}\n\nfunc other() int {\n\treturn 1\n}\n"
	got, err := insertBeforeMuxReturn(body, "\tmux.Handle(\"/x/\", sentinelTrap())\n")
	if err != nil {
		t.Fatalf("insertBeforeMuxReturn: %v", err)
	}
	want := "\tmux.HandleFunc(\"/a\", h)\n\tmux.Handle(\"/x/\", sentinelTrap())\n\treturn mux\n"
	if !strings.Contains(got, want) {
		t.Fatalf("the registration is not before return mux:\n%s", got)
	}
	if strings.Count(got, "return mux") != 1 {
		t.Fatal("a second return mux appeared")
	}
	if _, err := insertBeforeMuxReturn("package main\n\nfunc main() {}\n", "\tx\n"); err == nil {
		t.Fatal("insertBeforeMuxReturn accepted a file with no mux")
	}
}

// TestTrapFileNamesAndMiddlewarePath pins the paths the plan shows against the
// paths the patch writes: a plan that names a different file than the apply
// writes would be a lie on screen.
func TestTrapFileNamesAndMiddlewarePath(t *testing.T) {
	goProfile := Profile{Server: "go-mux", ServerFile: "api/main.go"}
	if got := middlewarePath(goProfile); got != "api/sentinel_trap.go" {
		t.Fatalf("middlewarePath = %q", got)
	}
	expressProfile := Profile{Server: "express", ServerFile: "server.js"}
	if got := middlewarePath(expressProfile); got != "sentinel-trap.mjs" {
		t.Fatalf("middlewarePath = %q", got)
	}
}

// TestUsableCanonicalURLLength is the cap the API validates against: a URL of up
// to 200 printable ASCII bytes is usable, and it must not inherit the 120-byte
// contact cap.
func TestUsableCanonicalURLLength(t *testing.T) {
	base := "https://quotes.example.com/"
	long := base + strings.Repeat("a", 200-len(base))
	if len(long) != 200 {
		t.Fatalf("fixture length = %d, want 200", len(long))
	}
	if !UsableCanonicalURL(long) {
		t.Fatal("a 200-byte URL was rejected")
	}
	if UsableCanonicalURL(long + "a") {
		t.Fatal("a 201-byte URL was accepted")
	}
	// 120 is the contact cap, not this one: a URL between the two passes.
	between := base + strings.Repeat("a", 150-len(base))
	if len(between) <= 120 && len(between) > 120 {
		t.Fatal("fixture is not between the two caps")
	}
	if !UsableCanonicalURL(between) {
		t.Fatalf("a %d-byte URL was rejected", len(between))
	}
	for _, bad := range []string{"https://quotes.example.com/\n", "https://quotes.example.com/ ", "https://exämple.com/"} {
		if UsableCanonicalURL(bad) {
			t.Fatalf("UsableCanonicalURL(%q) = true, want false", bad)
		}
	}
}

// TestExistingExpressMiddleware pins the .mjs/.cjs lookup: verify has to find
// whichever module form the patch actually wrote.
func TestExistingExpressMiddleware(t *testing.T) {
	p := Profile{Server: "express", ServerFile: "server.js"}
	root := t.TempDir()
	app := App{ID: 95, Name: "Express", Root: root, Kind: "folder"}
	if got := existingExpressMiddleware(app, p); got != "" {
		t.Fatalf("existingExpressMiddleware on an empty folder = %q, want none", got)
	}
	if err := os.WriteFile(filepath.Join(root, ExpressCJS), []byte("x\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := existingExpressMiddleware(app, p); got != ExpressCJS {
		t.Fatalf("existingExpressMiddleware = %q, want %q", got, ExpressCJS)
	}
	if err := os.WriteFile(filepath.Join(root, ExpressMiddleware), []byte("x\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := existingExpressMiddleware(app, p); got != ExpressMiddleware {
		t.Fatalf("existingExpressMiddleware = %q, want the ESM file first", got)
	}
	// A Go app never asks this question.
	if got := existingExpressMiddleware(app, Profile{Server: "go-mux"}); got != "" {
		t.Fatalf("existingExpressMiddleware on a Go app = %q", got)
	}
}
