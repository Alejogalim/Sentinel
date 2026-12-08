// Package protect plans Fortify's app-specific protections: Tripwire marks in
// the app's own source, Maze's honest files in the web root it really serves,
// and a signed robots trap the app itself answers.
//
// Nothing here is a finding and nothing here is scored. A protection raises the
// cost of copying and makes a copy traceable; it does not claim the app is
// leaking anything, so it never reaches a report's findings, its exposure or its
// next-step counts.
//
// Two rules shape the whole package. Sentinel never overwrites a file the user
// wrote: it manages only what it generated (recognised by its own footer line)
// and, for robots.txt, a block between two visible markers. And trap content is
// never committed: it lives in <app>/.sentinel/trap.json, signed, git-ignored,
// and published by a person in Sentinel — never by an agent.
package protect

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// Profile is what the planner knows about the app's layout: which framework
// serves it, where its public web root is, which file holds its route table, and
// what it is deployed on. Every field is a fact read from the folder, never a
// guess from the app's name, and "" means "not detected".
type Profile struct {
	Framework  string   `json:"framework"`  // "vite" | "next" | "cra" | "astro" | "sveltekit" | "static" | "go" | "node" | "unknown"
	Desktop    string   `json:"desktop"`    // "" | "electron" | "tauri" | "wails"
	WebRoot    string   `json:"webRoot"`    // root-relative public dir served at "/", "" when none; "." for repo root
	Server     string   `json:"server"`     // "go-mux" | "express" | "" (none detected)
	ServerFile string   `json:"serverFile"` // root-relative file holding the mux / express app, "" when none
	Deploy     string   `json:"deploy"`     // "vercel" | "netlify" | "fly" | "docker" | "" (from vercel.json, netlify.toml, fly.toml, Dockerfile)
	Notes      []string `json:"notes"`      // why each detection went the way it did
}

// frontendDirs are the depth-one folders a web app keeps its client in when it
// does not live at the repo root. Depth one only: deeper than that stops being a
// layout convention and becomes a guess.
var frontendDirs = []string{"web", "frontend", "client", "app", "ui", "site"}

// pkgJSON is the part of package.json detection needs: the dependencies (any of
// the three sets) and the scripts. Parsing the JSON rather than substring-hunting
// the raw text keeps a `"react"` inside a script name from being read as a dep.
type pkgJSON struct {
	Scripts      map[string]string          `json:"scripts"`
	Dependencies map[string]json.RawMessage `json:"dependencies"`
	DevDeps      map[string]json.RawMessage `json:"devDependencies"`
	PeerDeps     map[string]json.RawMessage `json:"peerDependencies"`
}

// has reports whether the project depends on name, in any dependency set.
func (p pkgJSON) has(name string) bool {
	for _, set := range []map[string]json.RawMessage{p.Dependencies, p.DevDeps, p.PeerDeps} {
		if _, ok := set[name]; ok {
			return true
		}
	}
	return false
}

// readPkg reads dir/package.json. A missing or unparsable file is not an error:
// detection works on whatever the tree actually has.
func readPkg(dir string) (pkgJSON, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return pkgJSON{}, false
	}
	var p pkgJSON
	if json.Unmarshal(raw, &p) != nil {
		return pkgJSON{}, false
	}
	return p, true
}

// framework names the frontend the dependencies imply. SvelteKit and Astro both
// pull in Vite, so they are checked first: the specific one wins.
func framework(p pkgJSON) string {
	switch {
	case p.has("next"):
		return "next"
	case p.has("@sveltejs/kit"):
		return "sveltekit"
	case p.has("astro"):
		return "astro"
	case p.has("vite"):
		return "vite"
	case p.has("react-scripts"):
		return "cra"
	}
	return "node"
}

// Detect reads root and reports the app's layout. A folder that cannot be read
// still produces a Profile ("unknown"), because the planner's job is to say what
// it could not find, not to fail.
func Detect(root string) Profile {
	var p Profile
	if strings.TrimSpace(root) == "" {
		p.Framework = "unknown"
		p.Notes = append(p.Notes, "this app has no source folder")
		return p
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		p.Framework = "unknown"
		p.Notes = append(p.Notes, "the app folder path is not valid: "+err.Error())
		return p
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		p.Framework = "unknown"
		p.Notes = append(p.Notes, "the app folder is not on disk")
		return p
	}
	root = abs

	// The frontend, wherever it lives: the root first, then the depth-one
	// folders in a fixed order so the same tree always yields the same answer.
	feDir, fePkg, feOK := findFrontend(root)
	if feOK {
		p.Framework = framework(fePkg)
		switch p.Framework {
		case "sveltekit":
			p.WebRoot = webRootPath(feDir, "static")
		case "next", "astro", "vite", "cra":
			p.WebRoot = webRootPath(feDir, "public")
		case "node":
			if exists(filepath.Join(root, feDir, "index.html")) {
				p.Framework = "static"
				p.WebRoot = webRootPath(feDir, "")
			}
		}
		if feDir != "." {
			p.Notes = append(p.Notes, "the frontend lives in "+feDir+"/")
		}
	}

	if !feOK || p.Framework == "node" {
		// No frontend framework: a Go server's own FileServer directory, or a
		// plain index.html at the root, is the web root.
		if exists(filepath.Join(root, "go.mod")) {
			p.Framework = "go"
			if dir := goFileServerDir(root); dir != "" {
				p.WebRoot = dir
				p.Notes = append(p.Notes, "the server serves "+dir+" through http.FileServer")
			}
		} else if p.Framework == "node" {
			p.Framework = "node"
			p.Notes = append(p.Notes, "package.json with no recognised framework")
		}
	}
	if p.WebRoot == "" && p.Framework == "node" {
		// A Node server that is not a frontend framework still serves files: an
		// express.static literal names the folder, and a plain public/ next to
		// the server is the convention.
		if dir := expressStaticDir(root); dir != "" {
			p.WebRoot = dir
			p.Notes = append(p.Notes, "the server serves "+dir+" through express.static")
		} else if exists(filepath.Join(root, feDir, "public")) {
			p.WebRoot = webRootPath(feDir, "public")
		}
	}
	if p.WebRoot == "" && exists(filepath.Join(root, "index.html")) && p.Framework != "go" {
		p.Framework = "static"
		p.WebRoot = "."
	}
	if p.Framework == "" {
		p.Framework = "unknown"
	}

	p.Desktop = detectDesktopLocal(root, feDir)
	p.Deploy = deployHint(root, feDir)

	// The server: the Go mux Tripwire already discovers, else an Express app.
	if _, _, mux := tripwire.ServerLayout(store.App{Name: filepath.Base(root), Kind: "web", Root: root}); mux != "" {
		p.Server = "go-mux"
		p.ServerFile = mux
	} else if f := expressApp(root); f != "" {
		p.Server = "express"
		p.ServerFile = f
	}

	if p.WebRoot == "" {
		p.Notes = append(p.Notes, "no public web root detected")
	}
	if p.Notes == nil {
		// The UI maps over notes: an absent list is the empty list, never null.
		p.Notes = []string{}
	}
	return p
}

// knownFrontend reports whether a package declares one of the frameworks
// framework() can name. It is how a desktop shell's wrapper package at the root
// loses to the client package in web/.
func knownFrontend(p pkgJSON) bool {
	switch framework(p) {
	case "next", "sveltekit", "astro", "vite", "cra":
		return true
	}
	return false
}

// findFrontend returns the folder holding package.json and that package's
// contents.
//
// The rule is "the package that declares a frontend framework wins": a monorepo
// root with a package.json is not the app when the only framework in the tree is
// declared in web/, and an Electron wrapper at the root is not either. When no
// package declares one, the root wins and a subfolder is the fallback, so a plain
// Node server at the root still gets read.
func findFrontend(root string) (dir string, pkg pkgJSON, ok bool) {
	rootPkg, rootOK := readPkg(root)
	if rootOK && knownFrontend(rootPkg) {
		return ".", rootPkg, true
	}
	for _, name := range frontendDirs {
		if pkg, ok := readPkg(filepath.Join(root, name)); ok && knownFrontend(pkg) {
			return name, pkg, true
		}
	}
	if rootOK {
		return ".", rootPkg, true
	}
	for _, name := range frontendDirs {
		if pkg, ok := readPkg(filepath.Join(root, name)); ok {
			return name, pkg, true
		}
	}
	return "", pkgJSON{}, false
}

// webRootPath joins a frontend folder and the folder it serves, in the
// root-relative slash form the Profile uses. "." stays "." so a repo root is
// recognisable as one.
func webRootPath(dir, served string) string {
	if served == "" {
		if dir == "" {
			return "."
		}
		return dir
	}
	if dir == "" || dir == "." {
		return served
	}
	return path.Join(dir, served)
}

// detectDesktopLocal names the desktop shell the folder packages its code into.
// Wails and Tauri leave a marker file; Electron only leaves a dependency.
func detectDesktopLocal(root, feDir string) string {
	switch {
	case exists(filepath.Join(root, "wails.json")):
		return "wails"
	case exists(filepath.Join(root, "src-tauri", "tauri.conf.json")):
		return "tauri"
	}
	for _, dir := range []string{feDir, "."} {
		if dir == "" {
			continue
		}
		if pkg, ok := readPkg(filepath.Join(root, dir)); ok && pkg.has("electron") {
			return "electron"
		}
	}
	return ""
}

// deployHint names the platform from its config file, in a fixed order so a
// folder with two configs always answers the same way.
func deployHint(root, feDir string) string {
	for _, dir := range []string{".", feDir} {
		if dir == "" {
			continue
		}
		at := func(name string) bool { return exists(filepath.Join(root, dir, name)) }
		switch {
		case at("vercel.json"):
			return "vercel"
		case at("netlify.toml"):
			return "netlify"
		case at("fly.toml"):
			return "fly"
		case at("Dockerfile"):
			return "docker"
		}
	}
	return ""
}

// expressStaticDir finds the directory an Express app serves with a literal
// express.static("public"). A computed path cannot be read statically.
func expressStaticDir(root string) string {
	var found string
	_ = walkFiles(root, func(rel, ext string, body []byte) bool {
		switch ext {
		case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts":
		default:
			return true
		}
		m := expressStaticRe.FindSubmatch(body)
		if m == nil {
			return true
		}
		// A relative literal is resolved against the process working directory,
		// which for a server started from the app root is the app root: not
		// against the file that holds the line.
		dir := resolveServedDir(string(m[1]))
		if dir == "" {
			return true
		}
		found = dir
		return false
	})
	return found
}

// goFileServerDir finds the directory a Go server serves as its public root,
// written as a literal: http.FileServer(http.Dir("web/dist")). A computed
// directory cannot be read statically, so it is left alone.
func goFileServerDir(root string) string {
	var found string
	_ = walkFiles(root, func(rel, ext string, body []byte) bool {
		if ext != ".go" || strings.HasSuffix(rel, "_test.go") {
			return true
		}
		m := goFileServerRe.FindSubmatch(body)
		if m == nil {
			return true
		}
		dir := resolveServedDir(string(m[1]))
		if dir == "" {
			return true
		}
		found = dir
		return false
	})
	// The literal is what the server does, even before a build has created the
	// folder: the runtime answer is what the plan has to describe.
	return found
}

// resolveServedDir turns a served-directory literal into a root-relative path.
//
// The literal is resolved against the app root, because that is where the server
// runs: http.Dir("public") in cmd/server/main.go serves <root>/public, not
// <root>/cmd/server/public. A literal that escapes the root, or names an absolute
// machine path, yields "" and is left alone: it describes a deployment, not this
// project's tree.
func resolveServedDir(literal string) string {
	literal = strings.TrimSpace(literal)
	if literal == "" || strings.HasPrefix(literal, "/") || strings.HasPrefix(literal, `\`) {
		return ""
	}
	dir := path.Clean(filepath.ToSlash(literal))
	if dir == "." {
		return "."
	}
	if dir == ".." || strings.HasPrefix(dir, "../") {
		return ""
	}
	return dir
}

var (
	goFileServerRe = regexp.MustCompile(`http\.FileServer\(\s*http\.Dir\(\s*"([^"]*)"\s*\)`)
	expressAppRe   = regexp.MustCompile(`(?m)^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\s*\(\s*\)`)
	// goRouteRe captures a registration path with or without a Go 1.22 method
	// qualifier: "GET /api/x" yields /api/x, so a method-style route is a real
	// route the trap prefix has to avoid like any other.
	goRouteRe       = regexp.MustCompile(`(?:HandleFunc|Handle)\(\s*"(?:(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) )?([^"]+)"`)
	expressStaticRe = regexp.MustCompile(`express\.static\(\s*['"]([^'"]+)['"]`)
	expressRouteRe  = regexp.MustCompile(`(?m)\bapp\s*\.\s*(?:get|post|put|patch|delete|all|use|options|head)\s*\(\s*['"]([^'"]+)['"]`)
)

// expressApp finds the file that builds the Express app: a .js/.mjs/.cjs/.ts
// file assigning express() to a const. The root package's own server file wins
// over one buried in a subfolder, and the walk is bounded.
func expressApp(root string) string {
	var found string
	_ = walkFiles(root, func(rel, ext string, body []byte) bool {
		switch ext {
		case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts":
		default:
			return true
		}
		if expressAppRe.Match(body) {
			found = rel
			return false
		}
		return true
	})
	return found
}

// skipWalkDirs are the folders that never hold the app's own source.
func skipWalkDirs(name string) bool {
	switch name {
	case "node_modules", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit",
		"coverage", ".git", "vendor", "target", "bin", ".sentinel", ".venv", "__pycache__":
		return true
	}
	return false
}

// maxWalkFiles bounds detection: a repository that big is not one app's source,
// and reading all of it would make the plan slow for no better answer.
const maxWalkFiles = 4000

// walkFiles calls fn with each regular file's slash-relative path, lowercased
// extension and bytes. Returning false stops the walk.
func walkFiles(root string, fn func(rel, ext string, body []byte) bool) error {
	seen := 0
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && skipWalkDirs(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		seen++
		if seen > maxWalkFiles {
			return filepath.SkipAll
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		body, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if len(body) > 1<<20 {
			body = body[:1<<20]
		}
		if !fn(filepath.ToSlash(rel), strings.ToLower(filepath.Ext(p)), body) {
			return filepath.SkipAll
		}
		return nil
	})
}

// exists reports whether p is there at all.
func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// serverRoutes lists the paths the app's own route table answers, so a trap
// prefix can be chosen that shadows nothing. It reads only the server file: the
// frontend's fetch paths are the API's, already in there.
func serverRoutes(root string, p Profile) []string {
	if root == "" || p.ServerFile == "" {
		return nil
	}
	body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p.ServerFile)))
	if err != nil {
		return nil
	}
	re := goRouteRe
	if p.Server == "express" {
		re = expressRouteRe
	}
	// One path once: GET and POST on the same route are one route for the purpose
	// the list serves, which is "may a trap prefix sit here".
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllSubmatch(body, -1) {
		r := string(m[1])
		if !strings.HasPrefix(r, "/") || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
