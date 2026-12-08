package carbon

// Stack detection: which languages and frameworks the app is built from, and
// the exact commands its own manifests declare for building, testing and
// serving it. Every command here is read from a file in the project — a
// package.json script, a Makefile target, a Go main's flag defaults, a
// Cargo/pyproject/csproj/pubspec/tauri manifest — never invented. The smoke and
// build gates run these strings, so an invented one would be a broken gate.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Alejogalim/sentinel/internal/protect"
)

// profileSkipDirs are the folders that never hold the app's own source: build
// output, dependencies, caches. Scan's tree and reads skip the same names.
var profileSkipDirs = map[string]bool{
	"node_modules": true, "dist": true, "build": true, "out": true, ".next": true,
	".nuxt": true, ".svelte-kit": true, "coverage": true, ".git": true,
	"vendor": true, "target": true, "bin": true, ".sentinel": true, ".venv": true,
	"venv": true, "__pycache__": true, ".cache": true, ".turbo": true,
	".parcel-cache": true, ".idea": true, "tmp": true, "temp": true,
}

// profileMaxFiles bounds detection. A tree bigger than this is not one app, and
// reading all of it would make Scan slow for no better answer.
const profileMaxFiles = 8000

// profileFile is one regular file found by the walk, with just enough detail to
// decide what to open.
type profileFile struct {
	rel   string
	ext   string
	size  int64
	depth int
}

// profileWalk lists the project's files, skipping dependencies, build output
// and VCS metadata. It never follows directory symlinks: a link to the rest of
// the disk is not app source.
func profileWalk(root string) []profileFile {
	var out []profileFile
	seen := 0
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && profileSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		seen++
		if seen > profileMaxFiles {
			return filepath.SkipAll
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		out = append(out, profileFile{
			rel:   rel,
			ext:   strings.ToLower(path.Ext(rel)),
			size:  info.Size(),
			depth: strings.Count(rel, "/") + 1,
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out
}

// profileRead reads at most 256 KB of a project file. Detection only needs the
// top of a manifest; a giant file is not a manifest.
func profileRead(root, rel string) []byte {
	if rel == "" {
		return nil
	}
	body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return nil
	}
	if len(body) > 256<<10 {
		body = body[:256<<10]
	}
	return body
}

// profilePackageJSON is the manifest Carbon reads. Only fields the plan uses
// are decoded, so a manifest with extra keys is not an error.
type profilePackageJSON struct {
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
	DevDeps      map[string]string `json:"devDependencies"`
	PeerDeps     map[string]string `json:"peerDependencies"`
	Manager      string            `json:"packageManager"`
	Main         string            `json:"main"`
	Build        json.RawMessage   `json:"build"`
}

func (p profilePackageJSON) has(name string) bool {
	if _, ok := p.Dependencies[name]; ok {
		return true
	}
	if _, ok := p.DevDeps[name]; ok {
		return true
	}
	_, ok := p.PeerDeps[name]
	return ok
}

// profilePkg is one package.json found in the project, at the root or in a
// depth-one folder like web/ or frontend/.
type profilePkg struct {
	dir string // root-relative slash dir, "." for the project root
	rel string // root-relative path of the package.json
	m   profilePackageJSON
}

// profileFacts is everything Detect learns in one pass, before it is folded into
// the Profile fields.
type profileFacts struct {
	files   []profileFile
	pkgs    []profilePkg
	goMods  []string
	cargo   []string
	make    []string
	py      []string
	csproj  []string
	pubspec []string
	sln     []string // solution files
	tauri   []string // src-tauri/tauri.conf.json paths
	eb      []string // electron-builder config files
	goMains map[string]*profileGoMain
}

// profileGoMain is one Go package main: where it is, whether it serves HTTP, and
// the flag defaults it declares. Those defaults are how the smoke gate learns
// the port and the built-frontend directory the server uses.
type profileGoMain struct {
	dir    string // root-relative, "." for the module root
	file   string
	http   bool
	addr   string // flag name for the listen address, without the dash
	port   string // flag name for the port, without the dash
	web    string // flag name for the served directory, without the dash
	portN  int
	webDir string
}

// Detect reads root and reports the app's stack plus the build, test and serve
// commands its own manifests declare. It wraps protect.Detect for the layout
// fields (framework, web root, desktop shell, deploy target).
func Detect(root string) Profile {
	p := Profile{Profile: protect.Detect(root)}
	p.Stacks = []string{}
	p.Languages = []string{}
	p.Build = []Command{}
	p.Test = []Command{}
	p.Serve = []Serve{}

	root = strings.TrimSpace(root)
	if root == "" {
		return p
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return p
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return p
	}

	f := profileGather(abs)
	p.Stacks = profileStacks(abs, f)
	p.Languages = profileLanguages(f)
	p.Build, p.Test = profileCommands(abs, f)
	if p.Build == nil {
		p.Build = []Command{}
	}
	if p.Test == nil {
		p.Test = []Command{}
	}
	p.Serve = profileServes(abs, f, p)
	if p.Serve == nil {
		p.Serve = []Serve{}
	}
	return p
}

// profileGather walks the project once and indexes the manifests and Go mains.
func profileGather(abs string) profileFacts {
	f := profileFacts{goMains: map[string]*profileGoMain{}}
	f.files = profileWalk(abs)

	for _, file := range f.files {
		base := path.Base(file.rel)
		switch {
		case base == "package.json" && file.depth <= 2:
			dir := path.Dir(file.rel)
			if dir == "" {
				dir = "."
			}
			var m profilePackageJSON
			if body := profileRead(abs, file.rel); len(body) > 0 {
				_ = json.Unmarshal(body, &m)
			}
			f.pkgs = append(f.pkgs, profilePkg{dir: dir, rel: file.rel, m: m})
		case base == "go.mod" && file.depth <= 2:
			f.goMods = append(f.goMods, file.rel)
		case base == "Cargo.toml" && file.depth <= 2:
			f.cargo = append(f.cargo, file.rel)
		case base == "Makefile" || base == "makefile" || base == "GNUmakefile":
			if file.depth == 1 {
				f.make = append(f.make, file.rel)
			}
		case base == "pyproject.toml" && file.depth == 1:
			f.py = append(f.py, file.rel)
		case file.ext == ".csproj" && file.depth <= 3:
			f.csproj = append(f.csproj, file.rel)
		case file.ext == ".sln" && file.depth == 1:
			f.sln = append(f.sln, file.rel)
		case base == "pubspec.yaml" && file.depth == 1:
			f.pubspec = append(f.pubspec, file.rel)
		case base == "tauri.conf.json" && file.depth <= 2:
			f.tauri = append(f.tauri, file.rel)
		case (base == "electron-builder.yml" || base == "electron-builder.yaml" || base == "electron-builder.json") && file.depth <= 2:
			f.eb = append(f.eb, file.rel)
		}
	}

	// package.json files: root first, then depth-one folders in name order.
	sort.SliceStable(f.pkgs, func(i, j int) bool {
		if f.pkgs[i].dir == f.pkgs[j].dir {
			return f.pkgs[i].rel < f.pkgs[j].rel
		}
		if f.pkgs[i].dir == "." {
			return true
		}
		if f.pkgs[j].dir == "." {
			return false
		}
		return f.pkgs[i].dir < f.pkgs[j].dir
	})

	// Go mains: a package main with func main. Only shallow packages are read;
	// deeper than that is a helper module, not this app's entry point.
	for _, file := range f.files {
		if file.ext != ".go" || file.depth > 4 || strings.HasSuffix(file.rel, "_test.go") {
			continue
		}
		body := profileRead(abs, file.rel)
		if len(body) == 0 || !profileGoMainRe.Match(body) {
			continue
		}
		dir := path.Dir(file.rel)
		if dir == "" {
			dir = "."
		}
		m := f.goMains[dir]
		if m == nil {
			m = &profileGoMain{dir: dir, file: file.rel}
			f.goMains[dir] = m
		}
		if bytes.Contains(body, []byte(`"net/http"`)) {
			m.http = true
		}
		if m.addr == "" && m.port == "" && m.web == "" {
			profileGoFlags(m, body)
		}
	}
	return f
}

var profileGoMainRe = regexp.MustCompile(`(?m)^package main\s*$[\s\S]*?^func main\s*\(`)

// profileGoFlagRe captures a flag declaration's name and default. Both
// flag.String("addr", "127.0.0.1:8080", "...") and flag.Int("port", 8080, "...")
// are matched; the default is whichever group is non-empty.
var profileGoFlagRe = regexp.MustCompile(`flag\.(?:String|Int)\(\s*"([A-Za-z0-9_-]+)"\s*,\s*(?:"([^"]*)"|([0-9]+))`)

// profileGoFlagVarRe matches the Var form the same servers use to bind a local:
// flag.StringVar(&addr, "addr", "127.0.0.1:8080", "...").
var profileGoFlagVarRe = regexp.MustCompile(`flag\.(?:String|Int)Var\(\s*&?[A-Za-z_][\w.]*\s*,\s*"([A-Za-z0-9_-]+)"\s*,\s*(?:"([^"]*)"|([0-9]+))`)

// profileGoWebFlagNames are the flag names a server uses for the built frontend
// directory it serves.
var profileGoWebFlagNames = map[string]bool{
	"web": true, "web-dir": true, "webdir": true, "static": true,
	"static-dir": true, "public": true, "dist": true, "assets": true, "ui": true,
}

// profileGoFlags reads a main package's flag defaults into the Serve hints. It
// only trusts string/int flags declared with a literal default: a computed
// address or directory cannot be read statically.
func profileGoFlags(m *profileGoMain, body []byte) {
	matches := profileGoFlagRe.FindAllSubmatch(body, -1)
	matches = append(matches, profileGoFlagVarRe.FindAllSubmatch(body, -1)...)
	for _, match := range matches {
		name := string(match[1])
		def := string(match[2])
		if def == "" && len(match[3]) > 0 {
			def = string(match[3])
		}
		lower := strings.ToLower(name)
		switch {
		case profileGoWebFlagNames[lower]:
			if dir := profileServedDir(def); dir != "" {
				m.web = name
				m.webDir = dir
			}
		case strings.Contains(lower, "addr") || strings.Contains(lower, "listen") || lower == "host":
			if m.addr == "" {
				m.addr = name
			}
			if n := profilePortOf(def); n > 0 && m.portN == 0 {
				m.portN = n
			}
		case strings.Contains(lower, "port"):
			if m.port == "" {
				m.port = name
			}
			if n, err := strconv.Atoi(strings.TrimSpace(def)); err == nil && n > 0 && m.portN == 0 {
				m.portN = n
			}
		}
	}
}

// profileServedDir normalises a served-directory literal into a root-relative
// path. Absolute paths and values that escape the project describe a deployment,
// not this tree, so they yield "".
func profileServedDir(literal string) string {
	literal = strings.TrimSpace(literal)
	if literal == "" || strings.HasPrefix(literal, "/") || strings.HasPrefix(literal, `\`) {
		return ""
	}
	dir := path.Clean(filepath.ToSlash(literal))
	if dir == ".." || strings.HasPrefix(dir, "../") {
		return ""
	}
	return dir
}

// profilePortOf pulls a TCP port out of an address literal: "127.0.0.1:8080",
// ":8080" or "8080". Anything else is unknown.
func profilePortOf(s string) int {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[i+1:]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

// profileStacks names the stacks found, sorted so the same tree always reports
// the same order.
func profileStacks(abs string, f profileFacts) []string {
	set := map[string]bool{}
	var hasGo, hasPy, hasJava, hasKotlin bool
	for _, file := range f.files {
		switch file.ext {
		case ".go":
			hasGo = true
		case ".py":
			hasPy = true
		case ".java":
			hasJava = true
		case ".kt", ".kts":
			hasKotlin = true
		}
	}

	for _, pkg := range f.pkgs {
		if profileFrontendPkg(pkg.m) {
			set[StackWeb] = true
		}
		if pkg.m.has("electron") {
			set[StackElectron] = true
		}
		if profileNodeServerPkg(pkg.m) {
			set[StackNode] = true
		}
	}
	if !set[StackWeb] {
		// A plain static site: index.html at the root plus sources next to it.
		for _, file := range f.files {
			if file.rel == "index.html" || file.rel == "src/main.ts" || file.rel == "src/main.js" {
				set[StackWeb] = true
			}
		}
	}

	if len(f.goMods) > 0 || hasGo {
		set[StackGo] = true
	}
	if len(f.cargo) > 0 {
		set[StackRust] = true
	}
	if len(f.py) > 0 || hasPy {
		set[StackPython] = true
	}
	if len(f.csproj) > 0 {
		set[StackDotnet] = true
	}
	if hasJava || hasKotlin || profileHasJVM(f) {
		set[StackJVM] = true
	}
	for _, rel := range f.pubspec {
		if bytes.Contains(profileRead(abs, rel), []byte("flutter")) {
			set[StackFlutter] = true
		}
	}
	if len(f.tauri) > 0 {
		set[StackTauri] = true
	}
	if len(f.eb) > 0 {
		// electron-builder config is an Electron project even when the
		// dependency sits in a workspace package the root manifest hides.
		set[StackElectron] = true
	}

	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// profileFrontendPkg reports whether a package declares a bundler or a frontend
// framework. That is what makes a folder "the web app".
func profileFrontendPkg(m profilePackageJSON) bool {
	for _, dep := range []string{
		"vite", "next", "astro", "@sveltejs/kit", "react-scripts", "nuxt",
		"@remix-run/react", "@angular/core", "svelte", "solid-js",
	} {
		if m.has(dep) {
			return true
		}
	}
	return false
}

// profileNodeServerPkg reports whether a package is a Node server rather than a
// frontend or an Electron shell.
func profileNodeServerPkg(m profilePackageJSON) bool {
	if profileFrontendPkg(m) || m.has("electron") || m.has("tauri") {
		return false
	}
	for _, dep := range []string{"express", "fastify", "koa", "@hapi/hapi", "hono", "nest"} {
		if m.has(dep) {
			return true
		}
	}
	start := strings.TrimSpace(m.Scripts["start"])
	return strings.HasPrefix(start, "node ") || strings.HasPrefix(start, "tsx ") ||
		strings.HasPrefix(start, "ts-node ") || strings.HasPrefix(start, "nodemon ")
}

// profileHasJVM reports a Gradle or Maven build next to the sources.
func profileHasJVM(f profileFacts) bool {
	for _, file := range f.files {
		switch path.Base(file.rel) {
		case "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts":
			return true
		}
	}
	return false
}

// profileLanguages names the languages in the tree, in a fixed order so two
// scans of the same commit report the same list.
func profileLanguages(f profileFacts) []string {
	seen := map[string]bool{}
	for _, file := range f.files {
		switch file.ext {
		case ".ts", ".tsx", ".mts", ".cts":
			seen["ts"] = true
		case ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte":
			seen["js"] = true
		case ".go":
			seen["go"] = true
		case ".rs":
			seen["rust"] = true
		case ".py":
			seen["python"] = true
		case ".cs":
			seen["csharp"] = true
		case ".java":
			seen["java"] = true
		case ".kt", ".kts":
			seen["kotlin"] = true
		case ".dart":
			seen["dart"] = true
		}
	}
	if len(f.pubspec) > 0 {
		seen["dart"] = true
	}
	if len(f.py) > 0 {
		seen["python"] = true
	}
	order := []string{"ts", "js", "go", "rust", "python", "csharp", "java", "kotlin", "dart"}
	out := make([]string, 0, len(seen))
	for _, name := range order {
		if seen[name] {
			out = append(out, name)
		}
	}
	return out
}

// profileCommands reads build and test commands from the manifests.
func profileCommands(abs string, f profileFacts) (build, test []Command) {
	seen := map[string]bool{}
	keep := func(dst *[]Command, c Command) {
		key := c.Dir + "\x00" + c.Run
		if c.Run == "" || seen[key] {
			return
		}
		seen[key] = true
		*dst = append(*dst, c)
	}

	for _, pkg := range f.pkgs {
		pm := profilePackageManager(pkg.m)
		if script := strings.TrimSpace(pkg.m.Scripts["build"]); script != "" {
			keep(&build, Command{
				Dir:    pkg.dir,
				Run:    profilePMCommand(pm, pkg.dir, "run", "build"),
				Source: pkg.rel + " scripts.build",
			})
		}
		if script := strings.TrimSpace(pkg.m.Scripts["test"]); script != "" && !profilePlaceholderScript(script) {
			keep(&test, Command{
				Dir:    pkg.dir,
				Run:    profilePMCommand(pm, pkg.dir, "run", "test"),
				Source: pkg.rel + " scripts.test",
			})
		}
	}

	// Go: build every main package that is part of the app (a seed or tool
	// generator under seed/, tools/ or scripts/ is not).
	for _, dir := range profileGoMains(f) {
		keep(&build, Command{Dir: dir, Run: profileGoBuildRun(dir), Source: profileGoSource(f, dir)})
	}
	for _, rel := range f.goMods {
		modDir := path.Dir(rel)
		if modDir == "" {
			modDir = "."
		}
		if profileHasGoTests(f, modDir) {
			keep(&test, Command{Dir: modDir, Run: "go test ./...", Source: rel})
		}
	}

	// Rust: the workspace or the crate's own manifest, whichever is there.
	for _, rel := range f.cargo {
		dir := path.Dir(rel)
		if dir == "" {
			dir = "."
		}
		body := string(profileRead(abs, rel))
		if strings.Contains(body, "[workspace]") {
			keep(&build, Command{Dir: dir, Run: "cargo build --release", Source: rel + " [workspace]"})
			keep(&test, Command{Dir: dir, Run: "cargo test --workspace", Source: rel + " [workspace]"})
		} else {
			keep(&build, Command{Dir: dir, Run: "cargo build --release", Source: rel})
			keep(&test, Command{Dir: dir, Run: "cargo test", Source: rel})
		}
	}

	// Makefile: a test target is the project's own answer, so it wins.
	for _, rel := range f.make {
		targets := profileMakeTargets(profileRead(abs, rel))
		if targets["test"] {
			keep(&test, Command{Dir: ".", Run: "make test", Source: rel + " test"})
		}
		if targets["build"] && len(build) == 0 {
			keep(&build, Command{Dir: ".", Run: "make build", Source: rel + " build"})
		}
	}

	// Python: pytest when the manifest or a tests folder says so.
	for _, rel := range f.py {
		body := string(profileRead(abs, rel))
		if strings.Contains(body, "pytest") || profileDirExists(abs, "tests") {
			keep(&test, Command{Dir: ".", Run: "pytest -q", Source: rel})
		}
	}

	// .NET: one build per project, tests only for test projects or the solution.
	for _, rel := range f.csproj {
		keep(&build, Command{Dir: ".", Run: "dotnet build " + rel, Source: rel})
	}
	var dotnetTests []string
	for _, rel := range f.csproj {
		if strings.Contains(strings.ToLower(path.Base(rel)), "test") {
			dotnetTests = append(dotnetTests, rel)
		}
	}
	if len(dotnetTests) == 0 {
		dotnetTests = f.sln
	}
	for _, rel := range dotnetTests {
		keep(&test, Command{Dir: ".", Run: "dotnet test " + rel, Source: rel})
	}

	// Tauri: the config's beforeBuildCommand is the project's own frontend build.
	for _, rel := range f.tauri {
		var conf struct {
			Build struct {
				BeforeBuildCommand string `json:"beforeBuildCommand"`
			} `json:"build"`
		}
		if body := profileRead(abs, rel); len(body) > 0 {
			_ = json.Unmarshal(body, &conf)
		}
		if cmd := strings.TrimSpace(conf.Build.BeforeBuildCommand); cmd != "" {
			keep(&build, Command{Dir: ".", Run: cmd, Source: rel + " build.beforeBuildCommand"})
		}
	}

	// Flutter: the pubspec is the manifest; `flutter test` is its test command.
	for _, rel := range f.pubspec {
		body := string(profileRead(abs, rel))
		if !strings.Contains(body, "flutter") {
			continue
		}
		keep(&test, Command{Dir: ".", Run: "flutter test", Source: rel})
		if profileDirExists(abs, "web") {
			keep(&build, Command{Dir: ".", Run: "flutter build web --release", Source: rel})
		}
	}
	return build, test
}

// profilePackageManager reads packageManager: "pnpm@9" into the command prefix.
func profilePackageManager(m profilePackageJSON) string {
	v := strings.ToLower(strings.TrimSpace(m.Manager))
	switch {
	case strings.HasPrefix(v, "pnpm"):
		return "pnpm"
	case strings.HasPrefix(v, "yarn"):
		return "yarn"
	case strings.HasPrefix(v, "bun"):
		return "bun"
	}
	return "npm"
}

// profilePMCommand builds one package-manager invocation rooted at dir, so the
// command runs from the project root whichever folder the package lives in.
func profilePMCommand(pm, dir, verb, script string) string {
	switch pm {
	case "pnpm":
		if dir == "." {
			return "pnpm " + verb + " " + script
		}
		return "pnpm --dir " + dir + " " + verb + " " + script
	case "yarn":
		if dir == "." {
			return "yarn " + script
		}
		return "yarn --cwd " + dir + " " + script
	case "bun":
		if dir == "." {
			return "bun run " + script
		}
		return "bun --cwd " + dir + " run " + script
	}
	if dir == "." {
		return "npm " + verb + " " + script
	}
	return "npm --prefix " + dir + " " + verb + " " + script
}

// profilePlaceholderScript filters package.json test scripts that exist only to
// fail. npm's default is exactly that string; running it proves nothing.
func profilePlaceholderScript(s string) bool {
	s = strings.TrimSpace(s)
	return strings.Contains(s, "no test specified")
}

// profileGoMains lists the app's main packages, in a stable order, leaving out
// one-off generators and examples.
func profileGoMains(f profileFacts) []string {
	dirs := make([]string, 0, len(f.goMains))
	for dir := range f.goMains {
		if profileGoOneOff(dir) {
			continue
		}
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// profileGoOneOff reports a main package that is a tool, not the app: seed
// generators, examples, scripts and tools. cmd/ and internal/ mains stay.
func profileGoOneOff(dir string) bool {
	if dir == "." {
		return false
	}
	for _, part := range strings.Split(dir, "/") {
		switch part {
		case "seed", "seeds", "gen", "generator", "tool", "tools", "script",
			"scripts", "example", "examples", "demo", "demos", "testdata", "bench":
			return true
		}
	}
	return false
}

// profileGoBuildRun is the build command for one main package.
func profileGoBuildRun(dir string) string {
	if dir == "." {
		return "go build ."
	}
	return "go build ./" + dir
}

// profileGoSource names the file the main package was read from. When the app
// has its own go.mod it is the manifest; a folder that belongs to a module above
// it (the demo apps do) is read from its main package instead.
func profileGoSource(f profileFacts, dir string) string {
	m := f.goMains[dir]
	file := "the Go main package"
	if m != nil {
		file = m.file
	}
	if len(f.goMods) > 0 {
		return "go.mod + " + file
	}
	return file + " (package main; the module is above this folder)"
}

// profileHasGoTests reports whether the module or one of its packages has tests.
func profileHasGoTests(f profileFacts, modDir string) bool {
	for _, file := range f.files {
		if file.ext != ".go" || !strings.HasSuffix(file.rel, "_test.go") {
			continue
		}
		if modDir == "." || file.rel == modDir || strings.HasPrefix(file.rel, modDir+"/") {
			return true
		}
	}
	return false
}

// profileMakeTargets returns the declared targets, ignoring .PHONY, pattern rules
// and variable assignments.
func profileMakeTargets(body []byte) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "\t") || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		if name == "" || strings.ContainsAny(name, "=$()%") {
			continue
		}
		out[name] = true
	}
	return out
}

// profileDirExists reports whether dir is a folder inside the project.
func profileDirExists(abs, rel string) bool {
	st, err := os.Stat(filepath.Join(abs, filepath.FromSlash(rel)))
	return err == nil && st.IsDir()
}

// profileServes reads the serves the project declares: a Go server's flag
// defaults, a package's start/preview script, a Makefile run target, or a cargo
// binary. The smoke gate starts the built app on a free port.
func profileServes(abs string, f profileFacts, p Profile) []Serve {
	var out []Serve
	seen := map[string]bool{}
	add := func(s Serve) {
		if s.Run == "" || seen[s.Run] {
			return
		}
		seen[s.Run] = true
		out = append(out, s)
	}

	// Go servers first: they usually serve the built frontend, so they are the
	// nearest thing to "the app running".
	for _, dir := range profileGoMains(f) {
		m := f.goMains[dir]
		if m == nil || !m.http {
			continue
		}
		s := Serve{Command: Command{Dir: dir, Run: profileGoRun(dir), Source: m.file + " flag defaults"}, Port: m.portN}
		if m.addr != "" {
			s.AddrFlag = "-" + m.addr
		}
		if m.port != "" {
			s.PortFlag = "-" + m.port
		}
		if m.webDir != "" {
			s.WebDir = m.webDir
		}
		add(s)
	}
	// A single non-HTTP main is still how a CLI app runs; report it so the smoke
	// gate can at least start it.
	if len(out) == 0 {
		if dirs := profileGoMains(f); len(dirs) == 1 {
			if m := f.goMains[dirs[0]]; m != nil {
				add(Serve{Command: Command{Dir: dirs[0], Run: profileGoRun(dirs[0]), Source: m.file + " package main"}})
			}
		}
	}

	// Node/desktop package scripts: preview serves the build, start runs the
	// server. `dev` is a live-reload server, not the built app, so it is skipped.
	goServesWebDist := false
	for _, s := range out {
		if s.Run != "" && strings.HasPrefix(s.Run, "go run") && s.WebDir != "" {
			goServesWebDist = true
		}
	}
	for _, pkg := range f.pkgs {
		if pkg.m.has("electron") {
			continue // Electron runs as a desktop app; Gate D covers it, not smoke.
		}
		if goServesWebDist && profileHasFrontendBuild(pkg) {
			// The Go server already serves this package's build output; running
			// its preview too would start a second copy of the same app.
			continue
		}
		pm := profilePackageManager(pkg.m)
		for _, name := range []string{"preview", "start"} {
			script := strings.TrimSpace(pkg.m.Scripts[name])
			if script == "" || profilePlaceholderScript(script) {
				continue
			}
			s := Serve{Command: Command{Dir: pkg.dir, Run: profilePMCommand(pm, pkg.dir, "run", name), Source: pkg.rel + " scripts." + name}}
			switch {
			case strings.Contains(script, "vite preview"):
				s.Port = profileVitePort(abs, pkg.dir, "preview")
				if s.Port == 0 {
					s.Port = 4173 // Vite's own preview default
				}
				s.PortFlag = "--port"
				s.WebDir = profileJoin(pkg.dir, profileViteOutDir(abs, pkg.dir))
			case strings.Contains(script, "next start"):
				s.Port = profilePortFromText(script)
				if s.Port == 0 {
					s.Port = 3000
				}
				s.PortFlag = "-p"
			default:
				if strings.Contains(script, "vite") || strings.Contains(script, "next dev") {
					continue // a dev server is live reload, not the built app
				}
				// A node server: it reads PORT from the environment.
				s.Port = profileServerPort(abs, pkg.dir)
				if strings.Contains(script, "PORT") || p.Profile.Server == "express" {
					s.PortEnv = "PORT"
				}
			}
			add(s)
		}
	}

	// Makefile run/serve/start target: the project's own way to start, used when
	// no manifest already names one so the smoke gate has a single answer.
	if len(out) == 0 {
		for _, rel := range f.make {
			targets := profileMakeTargets(profileRead(abs, rel))
			for _, name := range []string{"serve", "run", "start", "api"} {
				if targets[name] {
					add(Serve{Command: Command{Dir: ".", Run: "make " + name, Source: rel + " " + name}})
					break
				}
			}
			if len(out) > 0 {
				break
			}
		}
	}

	// Cargo binary: `cargo run --release` is the crate's own way to start. A
	// Tauri crate is skipped: its binary is the desktop shell.
	if len(f.tauri) == 0 {
		for _, rel := range f.cargo {
			dir := path.Dir(rel)
			if dir == "" {
				dir = "."
			}
			if profileCargoBinary(f, dir) {
				add(Serve{Command: Command{Dir: dir, Run: "cargo run --release", Source: rel}})
			}
		}
	}
	return out
}

// profileHasFrontendBuild reports a package that builds a browser bundle, which
// a server may already be serving.
func profileHasFrontendBuild(pkg profilePkg) bool {
	return profileFrontendPkg(pkg.m) && strings.TrimSpace(pkg.m.Scripts["build"]) != ""
}

// profileGoRun is the command that starts a Go main from source.
func profileGoRun(dir string) string {
	if dir == "." {
		return "go run ."
	}
	return "go run ./" + dir
}

// profileJoin joins a package dir and a root-relative output dir.
func profileJoin(dir, out string) string {
	out = strings.TrimPrefix(strings.TrimSpace(out), "./")
	if out == "" || out == "." {
		if dir == "." || dir == "" {
			return "."
		}
		return dir
	}
	if dir == "." || dir == "" {
		return out
	}
	return dir + "/" + out
}

// profileViteOutDir reads build.outDir from the package's Vite config; "dist"
// when the config or the file is missing.
func profileViteOutDir(abs, dir string) string {
	for _, name := range []string{"vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.mts"} {
		body := string(profileRead(abs, profileJoin(dir, name)))
		if body == "" {
			continue
		}
		if m := profileViteOutDirRe.FindStringSubmatch(body); m != nil {
			if out := profileServedDir(m[1]); out != "" {
				return out
			}
		}
		return "dist"
	}
	return "dist"
}

var profileViteOutDirRe = regexp.MustCompile(`outDir\s*:\s*['"]([^'"]+)['"]`)

// profileVitePort reads server.port or preview.port from the Vite config.
func profileVitePort(abs, dir, section string) int {
	for _, name := range []string{"vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.mts"} {
		body := string(profileRead(abs, profileJoin(dir, name)))
		if body == "" {
			continue
		}
		if n := profileConfigSectionPort(body, section); n > 0 {
			return n
		}
		if m := profilePortFieldRe.FindStringSubmatch(body); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				return n
			}
		}
	}
	return 0
}

var profilePortFieldRe = regexp.MustCompile(`\bport\s*:\s*(\d{2,5})`)

// profileConfigSectionPort finds `port: N` inside one config section, e.g.
// server: { port: 5174 }. Splitting on the section keeps a dev port from being
// read as the preview port.
func profileConfigSectionPort(body, section string) int {
	i := strings.Index(body, section+":")
	if i < 0 {
		return 0
	}
	rest := body[i+len(section)+1:]
	if end := strings.Index(rest, "}"); end >= 0 {
		rest = rest[:end]
	}
	if m := profilePortFieldRe.FindStringSubmatch(rest); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return 0
}

// profilePortFromText reads `--port 5174` or `-p 5174` from a script line.
func profilePortFromText(script string) int {
	if m := profileScriptPortRe.FindStringSubmatch(script); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return 0
}

var profileScriptPortRe = regexp.MustCompile(`(?:--port|-p)\s+(\d{2,5})`)

// profileServerPort reads the port a Node server listens on: a literal in
// `listen(3000)`, or `process.env.PORT || 3000`.
func profileServerPort(abs, dir string) int {
	for _, file := range profileWalk(profilePath(abs, dir)) {
		if file.depth > 2 || file.size > 256<<10 {
			continue
		}
		switch file.ext {
		case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts":
		default:
			continue
		}
		body := string(profileRead(abs, profileJoin(dir, file.rel)))
		if m := profileListenPortRe.FindStringSubmatch(body); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				return n
			}
		}
	}
	return 0
}

var profileListenPortRe = regexp.MustCompile(`listen\(\s*(?:process\.env\.PORT\s*\|\|\s*)?(\d{2,5})`)

// profilePath joins root and a relative dir for a walk.
func profilePath(abs, dir string) string {
	if dir == "." || dir == "" {
		return abs
	}
	return filepath.Join(abs, filepath.FromSlash(dir))
}

// profileCargoBinary reports a crate with its own binary target.
func profileCargoBinary(f profileFacts, dir string) bool {
	prefix := dir
	if prefix == "." {
		prefix = ""
	}
	for _, file := range f.files {
		rel := file.rel
		if prefix != "" {
			if !strings.HasPrefix(rel, prefix+"/") {
				continue
			}
			rel = strings.TrimPrefix(rel, prefix+"/")
		}
		if rel == "src/main.rs" || strings.HasPrefix(rel, "src/bin/") {
			return true
		}
	}
	return false
}

// GitHead reports the commit the folder is on and whether it has uncommitted
// changes. It returns "" when the folder is not a git repository: Carbon then
// treats the working tree as the baseline.
func GitHead(root string) (string, bool) {
	root = strings.TrimSpace(root)
	if root == "" {
		return "", false
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return "", false
	}
	head, err := exec.Command("git", "-C", abs, "rev-parse", "--verify", "--quiet", "HEAD").Output()
	if err != nil {
		return "", false
	}
	commit := strings.TrimSpace(string(head))
	if commit == "" {
		return "", false
	}
	dirty := false
	if status, err := exec.Command("git", "-C", abs, "status", "--porcelain").Output(); err == nil {
		dirty = strings.TrimSpace(string(status)) != ""
	}
	return commit, dirty
}

// BaselineRef names what a scan records as the content it just read. A clean
// folder names HEAD. A dirty folder names a commit whose tree is the app's
// working tree, tracked changes and untracked non-ignored files alike, made
// through a temporary index: the user's index, work tree and stash are never
// touched. That commit is pinned under refs/sentinel/carbon-base/<app> per app,
// so `git gc` cannot drop the baseline Verify builds from and two apps in one
// repository do not overwrite each other's baseline. It returns "" when the
// folder is not a git repository or the repository has no commit yet, which
// Carbon treats as a working-tree baseline.
func BaselineRef(root string) (ref string, dirty bool, err error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return "", false, nil
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", false, err
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return "", false, nil
	}
	if _, err := exec.Command("git", "-C", abs, "rev-parse", "--git-dir").Output(); err != nil {
		return "", false, nil // not a git repository
	}

	status, err := exec.Command("git", "-C", abs, "status", "--porcelain").Output()
	if err != nil {
		return "", false, fmt.Errorf("carbon: baseline %s: git status: %w", root, err)
	}
	dirty = strings.TrimSpace(string(status)) != ""

	headOut, headErr := exec.Command("git", "-C", abs, "rev-parse", "--verify", "--quiet", "HEAD").Output()
	head := strings.TrimSpace(string(headOut))
	if !dirty {
		if headErr != nil || head == "" {
			return "", false, nil // a repo with no commit yet has no baseline
		}
		return head, false, nil
	}
	if headErr != nil || head == "" {
		// A repository with no initial commit has no commit to build from.
		return "", true, nil
	}

	topOut, err := exec.Command("git", "-C", abs, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", false, fmt.Errorf("carbon: baseline %s: git toplevel: %w", root, err)
	}
	top := strings.TrimSpace(string(topOut))
	if top == "" {
		return "", false, fmt.Errorf("carbon: baseline %s: git named no toplevel", root)
	}
	appRel, err := filepath.Rel(top, abs)
	if err != nil || strings.HasPrefix(appRel, "..") {
		appRel = "."
	}
	appRel = filepath.ToSlash(appRel)

	commit, err := baselineCommit(top, appRel, head)
	if err != nil {
		return "", false, fmt.Errorf("carbon: baseline %s: %w", root, err)
	}
	return commit, true, nil
}

// baselineCommit makes the dirty-tree baseline commit through an index of its
// own. The temporary index is seeded from HEAD, the app's folder is staged into
// it (so .gitignore applies and untracked files are included), and the resulting
// tree becomes a commit on top of HEAD. The user's index and work tree are not
// read as a staging area and are left exactly as they were. The commit is pinned
// under the app's own ref.
func baselineCommit(top, appRel, head string) (string, error) {
	dir, err := os.MkdirTemp("", "sentinel-carbon-index-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	index := filepath.Join(dir, "index")
	env := baselineGitEnv(index)

	if _, err := baselineGit(top, env, "read-tree", "HEAD"); err != nil {
		return "", fmt.Errorf("git read-tree: %w", err)
	}
	if _, err := baselineGit(top, env, "add", "-A", "--", appRel); err != nil {
		return "", fmt.Errorf("git add: %w", err)
	}
	tree, err := baselineGit(top, env, "write-tree")
	if err != nil {
		return "", fmt.Errorf("git write-tree: %w", err)
	}
	if tree == "" {
		return "", fmt.Errorf("git write-tree named no tree")
	}
	commit, err := baselineGit(top, nil, "commit-tree", tree, "-p", head, "-m", "sentinel carbon baseline")
	if err != nil {
		return "", fmt.Errorf("git commit-tree: %w", err)
	}
	if commit == "" {
		return "", fmt.Errorf("git commit-tree named no commit")
	}
	if err := baselineFreeLegacyRef(top); err != nil {
		return "", err
	}
	if _, err := baselineGit(top, nil, "update-ref", baselineRefName(appRel), commit); err != nil {
		return "", fmt.Errorf("pin %s: %w", measureShortRef(commit), err)
	}
	return commit, nil
}

// baselineFreeLegacyRef moves an older build's single shared baseline ref out of
// the way: git cannot hold a ref and refs below it at once, and each app now
// pins its own. The old commit keeps a pinned ref under the same namespace, so a
// plan that still names it can be built. Both changes are one transaction.
func baselineFreeLegacyRef(top string) error {
	out, err := exec.Command("git", "-C", top, "rev-parse", "--verify", "--quiet", "refs/sentinel/carbon-base").Output()
	if err != nil {
		return nil
	}
	legacy := strings.TrimSpace(string(out))
	if legacy == "" {
		return nil
	}
	short := legacy
	if len(short) > 40 {
		short = short[:40]
	}
	keep := "refs/sentinel/carbon-base/legacy-" + short
	// Git refuses to create a ref below a name that is still a ref, and it
	// checks that in one transaction, so the shared ref goes first. The old
	// commit is written back under its own ref at once; if that fails the
	// shared ref is put back so the commit is not left unpinned.
	if _, err := baselineGit(top, nil, "update-ref", "-d", "refs/sentinel/carbon-base"); err != nil {
		return fmt.Errorf("move legacy baseline ref: %w", err)
	}
	if _, err := baselineGit(top, nil, "update-ref", keep, legacy); err != nil {
		_, _ = baselineGit(top, nil, "update-ref", "refs/sentinel/carbon-base", legacy)
		return fmt.Errorf("move legacy baseline ref: %w", err)
	}
	return nil
}

// baselineGitEnv is the environment for a git command that must not touch the
// user's index: the index file a baseline stages into is its own.
func baselineGitEnv(index string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_INDEX_FILE=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "GIT_INDEX_FILE="+index)
}

// baselineGit runs one git command in dir and returns its trimmed output.
func baselineGit(dir string, env []string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return strings.TrimSpace(string(out)), nil
}

// baselineRefName is the per-app ref a baseline commit is pinned under. The
// sanitised app path keeps it readable; a short hash of the exact path keeps two
// apps that sanitise alike apart.
func baselineRefName(appRel string) string {
	return "refs/sentinel/carbon-base/" + baselineRefSlug(appRel)
}

// baselineRefSlug turns a root-relative app path into a valid ref component.
func baselineRefSlug(appRel string) string {
	if appRel == "" || appRel == "." {
		return "root"
	}
	var b strings.Builder
	for _, r := range appRel {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-.")
	if len(slug) > 80 {
		slug = slug[:80]
	}
	if slug == "" {
		slug = "app"
	}
	sum := sha256.Sum256([]byte(appRel))
	return slug + "-" + hex.EncodeToString(sum[:4])
}
