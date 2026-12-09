package tripwire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// MarkCheck is one mark's verdict from a check. Status is one of StatusInSource,
// StatusShipped, StatusLive or StatusMissing. Where is where it was found: the
// file:line in source, or the output file / URL it shipped in. Empty when the
// mark was not found at all.
type MarkCheck struct {
	Value  string `json:"value"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Where  string `json:"where"`
}

// CheckResult is the answer to "did my marks actually ship". Mode is how the
// check ran ("build", "live" or "source"), Ran says whether that path produced a
// verdict at all, and Reason says why it did not. Shipped counts the marks that
// reached code a copyist sees; Total is how many were asked about.
type CheckResult struct {
	Mode    string      `json:"mode"`    // "build" | "live" | "source"
	Ran     bool        `json:"ran"`     // the build or live fetch actually ran
	Reason  string      `json:"reason"`  // why the build/live check did not run
	Command string      `json:"command"` // the build command, when one ran
	Marks   []MarkCheck `json:"marks"`
	Shipped int         `json:"shipped"`
	Total   int         `json:"total"`
}

// Check limits. A network fetch is capped by files, bytes and time so a suspect
// URL cannot hold the caller open; the Go build is capped so a broken toolchain
// costs three minutes, not the request.
const (
	liveMaxFiles = 20
	liveMaxBytes = 8 << 20
	liveTimeout  = 10 * time.Second
	goBuildLimit = 3 * time.Minute
)

// buildSkipDirs are the folders a source search does not count: they are build
// output, so a mark there is not "in the source", it is "shipped", and mixing
// the two would hide a mark the bundler dropped.
var buildSkipDirs = map[string]bool{
	"dist": true, "build": true, "out": true, ".next": true, ".output": true,
	".svelte-kit": true, ".astro": true, "node_modules": true, ".git": true, "vendor": true,
}

// Check answers "do these marks ship". Three paths, chosen by the app:
//
//   - a folder app with build set: search the source (excluding build output),
//     then build a throwaway copy with dragnet.VerifyBuild and look for each
//     mark's atom in the output. A mark found there is "shipped".
//   - a Go app: build the server package to a temp directory and grep the
//     binary, because Go strings and pclntab names survive the linker.
//   - an app with no folder: fetch the live URL, its index.html and its linked
//     assets, and look for the marks in what the site actually serves.
//
// Every path fills Marks; when a build could not run, Ran is false and Reason
// says why, so the screen never claims protection it did not verify.
func Check(ctx context.Context, app store.App, cans []Canary, build bool, httpc *http.Client) (CheckResult, error) {
	res := CheckResult{Total: len(cans), Marks: make([]MarkCheck, 0, len(cans))}
	if len(cans) == 0 {
		res.Mode = "source"
		res.Reason = "there are no marks to check"
		res.Marks = []MarkCheck{}
		return res, nil
	}
	if strings.TrimSpace(app.Root) == "" {
		return checkLive(ctx, app, cans, httpc)
	}
	return checkFolder(ctx, app, cans, build)
}

// Places reports, per mark, whether the deterministic patch writes it into this
// app. It is the honest list the screen and the handoff read: a kind the patch
// places in general (a record, a style name) may have nowhere to go in this app
// (no JSON data file, no stylesheet), and saying it was placed would be a claim
// about work that was never done.
func Places(app store.App, cans []Canary) map[string]bool {
	out := make(map[string]bool, len(cans))
	for _, c := range cans {
		out[c.Value] = placesMark(app, c)
	}
	return out
}

// checkFolder is the source-then-build path for an app with a folder.
func checkFolder(ctx context.Context, app store.App, cans []Canary, build bool) (CheckResult, error) {
	res := CheckResult{Total: len(cans), Mode: "source"}
	found := searchSource(app.Root, cans)
	for _, c := range cans {
		mc := MarkCheck{Value: c.Value, Kind: c.Kind, Status: StatusMissing}
		if where, ok := found[c.Value]; ok {
			mc.Status = StatusInSource
			mc.Where = where
		}
		res.Marks = append(res.Marks, mc)
	}
	if !build {
		res.Reason = "the build check was not requested"
		return finishCheck(res), nil
	}
	// A repo can hold both a Go server and a web frontend (this project's own
	// demos do). Both builds run and the results merge: a mark shipped by either
	// counts, and a failure in one is only a reason when nothing ran at all.
	pkgDir, modRoot, why := goServerRoot(app.Root)
	var reasons []string
	ran := false
	if modRoot != "" {
		built, err := checkGoBuild(ctx, res, pkgDir, modRoot)
		if err != nil {
			return res, err
		}
		ran = ran || built.Ran
		if built.Ran {
			res = built
		} else if built.Reason != "" {
			reasons = append(reasons, built.Reason)
		}
	} else if why != "" {
		reasons = append(reasons, why)
	}
	if webRoot, ok := webFrontendRoot(app.Root); ok {
		built, err := checkWebBuild(ctx, res, webRoot)
		if err != nil {
			return res, err
		}
		ran = ran || built.Ran
		res = mergeBuilt(res, built)
		if !built.Ran && built.Reason != "" {
			reasons = append(reasons, built.Reason)
		}
	}
	if !ran {
		res.Ran = false
		res.Mode = "source"
		res.Reason = strings.Join(reasons, "; ")
		if res.Reason == "" {
			res.Reason = "no build ran for this app"
		}
		return finishCheck(res), nil
	}
	res.Ran = true
	res.Mode = "build"
	res.Reason = ""
	return finishCheck(res), nil
}

// mergeBuilt folds one build's verdicts into the running result: a mark shipped
// by either build stays shipped, and the first command that produced a shipped
// mark names the build in Command.
func mergeBuilt(dst, built CheckResult) CheckResult {
	if built.Command != "" {
		if dst.Command == "" {
			dst.Command = built.Command
		} else if dst.Command != built.Command {
			dst.Command += " && " + built.Command
		}
	}
	byValue := make(map[string]int, len(dst.Marks))
	for i, m := range dst.Marks {
		byValue[m.Value] = i
	}
	for _, m := range built.Marks {
		i, ok := byValue[m.Value]
		if !ok {
			continue
		}
		if m.Status == StatusShipped {
			dst.Marks[i] = m
		}
	}
	return dst
}

// webFrontendRoot reports the folder of the app's web frontend, when the tree
// has one that a bundler can build: a package.json with a build script or a
// known framework, outside node_modules and build output.
func webFrontendRoot(root string) (string, bool) {
	candidates := []string{root, "web", "app", "client", "frontend", "ui", "site"}
	for _, cand := range candidates {
		dir := root
		if cand != root {
			dir = filepath.Join(root, cand)
		}
		if !hasWebPackage(dir) {
			continue
		}
		return dir, true
	}
	return "", false
}

// hasWebPackage reports a package.json in dir that has something to build. A
// package.json with no build script and no known framework is not a frontend.
func hasWebPackage(dir string) bool {
	body, ok := readText(dir, "package.json")
	if !ok {
		return false
	}
	var pkg struct {
		Scripts         map[string]string `json:"scripts"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal([]byte(body), &pkg); err != nil {
		return false
	}
	if strings.TrimSpace(pkg.Scripts["build"]) != "" {
		return true
	}
	for _, dep := range []string{"vite", "next", "nuxt", "@sveltejs/kit", "astro", "webpack", "rollup"} {
		if _, ok := pkg.Dependencies[dep]; ok {
			return true
		}
		if _, ok := pkg.DevDependencies[dep]; ok {
			return true
		}
	}
	return false
}

// checkWebBuild builds a throwaway copy of a frontend and searches its output for
// the marks' atoms. VerifyBuild already runs the project's own allowlisted build
// command in a sandbox, so this is a caller of that machinery, not a copy of it.
func checkWebBuild(ctx context.Context, res CheckResult, root string) (CheckResult, error) {
	atoms := make([]dragnet.Atom, 0, len(res.Marks))
	for _, m := range res.Marks {
		atoms = append(atoms, dragnet.AtomFor(m.Value))
	}
	scan, err := dragnet.VerifyBuild(ctx, root, dragnet.BuildOptions{Atoms: atoms, AtomsSkipMaps: true})
	if err != nil {
		if errors.Is(err, dragnet.ErrBuildRefused) {
			res.Mode = "source"
			res.Reason = "the project's build script was refused, so nothing was built: " + err.Error()
			return finishCheck(res), nil
		}
		return res, err
	}
	res.Command = scan.Command
	if !scan.Ran {
		res.Mode = "source"
		res.Reason = scan.Reason
		if res.Reason == "" {
			res.Reason = "the build did not run"
		}
		return finishCheck(res), nil
	}
	res.Mode = "build"
	res.Ran = true
	for i, m := range res.Marks {
		if !scan.Found[atoms[i].Hash] {
			continue
		}
		m.Status = StatusShipped
		if m.Where == "" {
			// The build output is what shipped; the exact file is not worth a
			// second walk of dist/, and the command says which build it was.
			m.Where = "build output"
			if scan.Maps > 0 {
				m.Where = "build output (with source maps)"
			}
		}
		res.Marks[i] = m
	}
	return finishCheck(res), nil
}

// checkGoBuild builds the Go server package into a temp directory and greps the
// binary. Go keeps a function's name in pclntab even when stripped, and a string
// literal a handler returns sits in the data section, so a mark in the binary is
// a mark a copyist gets. The output goes to a temp file: the app's own tree is
// read, never written. When the build cannot run, the result falls back to the
// source verdict with a Reason, never to a claim that the marks shipped.
func checkGoBuild(ctx context.Context, res CheckResult, pkgDir, modRoot string) (CheckResult, error) {
	if _, err := exec.LookPath("go"); err != nil {
		res.Mode = "source"
		res.Reason = "the go toolchain is not installed, so the server could not be built; the marks were found in source only"
		return finishCheck(res), nil
	}
	out, err := os.MkdirTemp("", "sentinel-marks-*")
	if err != nil {
		return res, fmt.Errorf("tripwire: build output dir: %w", err)
	}
	defer os.RemoveAll(out)
	binary := filepath.Join(out, "server")

	// The package argument is relative to the module root: `go build ./api` from
	// there is what a developer runs, and it is what makes a package nested under
	// another module buildable at all.
	target := "."
	if rel, err := filepath.Rel(modRoot, pkgDir); err == nil && rel != "." {
		target = "./" + filepath.ToSlash(rel)
	}
	runCtx, cancel := context.WithTimeout(ctx, goBuildLimit)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "go", "build", "-trimpath", "-o", binary, target)
	cmd.Dir = modRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	res.Command = "go build -trimpath -o <tmp> " + target
	if output, err := cmd.CombinedOutput(); err != nil {
		reason := "the server did not build: " + firstLine(string(output), err)
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			reason = fmt.Sprintf("the server did not build within %s", goBuildLimit)
		}
		res.Mode = "source"
		res.Reason = reason
		return finishCheck(res), nil
	}
	body, err := os.ReadFile(binary)
	if err != nil {
		return res, fmt.Errorf("tripwire: read built server: %w", err)
	}
	text := string(body)
	for i, m := range res.Marks {
		if !strings.Contains(text, m.Value) {
			continue
		}
		m.Status = StatusShipped
		m.Where = "the built server binary (" + target + ")"
		res.Marks[i] = m
	}
	res.Mode = "build"
	res.Ran = true
	return finishCheck(res), nil
}

// checkLive is the path for an app with no folder: it fetches the URL, its
// index.html and the assets that page links, and looks for the marks in what the
// site serves. That is the same view a scraping agent gets.
func checkLive(ctx context.Context, app store.App, cans []Canary, httpc *http.Client) (CheckResult, error) {
	res := CheckResult{Total: len(cans), Mode: "live"}
	// Every mark is listed from the start, at missing. A fetch that fails still
	// has to answer "which marks did we look for", or the screen shows an empty
	// check as if there were nothing to protect.
	missing := make([]MarkCheck, 0, len(cans))
	for _, c := range cans {
		missing = append(missing, MarkCheck{Value: c.Value, Kind: c.Kind, Status: StatusMissing})
	}
	res.Marks = missing
	if strings.TrimSpace(app.URL) == "" {
		res.Reason = "this app has no folder and no URL, so there is nothing to check"
		return finishCheck(res), nil
	}
	base, err := url.Parse(strings.TrimSpace(app.URL))
	if err != nil || base.Host == "" {
		res.Reason = "the app's URL is not a usable address"
		return finishCheck(res), nil
	}
	if httpc == nil {
		httpc = &http.Client{Timeout: liveTimeout}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*liveTimeout)
	defer cancel()

	fetched, err := fetchSite(ctx, httpc, base)
	if err != nil {
		res.Reason = "the site could not be read: " + err.Error()
		return finishCheck(res), nil
	}
	res.Ran = true
	for i, c := range cans {
		mc := res.Marks[i]
		for _, f := range fetched {
			if strings.Contains(f.body, c.Value) {
				mc.Status = StatusLive
				mc.Where = f.where
				break
			}
		}
		res.Marks[i] = mc
	}
	return finishCheck(res), nil
}

// fetchedPage is one body a live check read, and the address it came from.
type fetchedPage struct {
	where string
	body  string
}

// assetLinkRe matches the script and stylesheet references a page makes.
var assetLinkRe = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']([^"']+\.(?:js|mjs|css))["']`)

// fetchSite reads a page, then up to liveMaxFiles of the assets it links, under
// one byte budget so a hostile site cannot stream forever.
func fetchSite(ctx context.Context, httpc *http.Client, base *url.URL) ([]fetchedPage, error) {
	root, err := fetchOne(ctx, httpc, base.String(), liveMaxBytes)
	if err != nil {
		return nil, err
	}
	out := []fetchedPage{{where: base.String(), body: root}}
	budget := liveMaxBytes - len(root)
	if budget < 0 {
		budget = 0
	}
	var queue []*url.URL
	seen := map[string]bool{base.String(): true}
	for _, m := range assetLinkRe.FindAllStringSubmatch(root, -1) {
		ref, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if abs.Host != base.Host || seen[abs.String()] {
			continue
		}
		seen[abs.String()] = true
		queue = append(queue, abs)
	}
	// index.html is the page itself for a single-page app, but a server may
	// answer a different body there; read it when the root is not already it.
	if !strings.HasSuffix(base.Path, "index.html") {
		idx := *base
		idx.Path = "/index.html"
		if !seen[idx.String()] {
			seen[idx.String()] = true
			if body, err := fetchOne(ctx, httpc, idx.String(), budget); err == nil && body != root {
				out = append(out, fetchedPage{where: idx.String(), body: body})
				budget -= len(body)
			}
		}
	}
	for _, u := range queue {
		if len(out) >= liveMaxFiles || budget <= 0 {
			break
		}
		body, err := fetchOne(ctx, httpc, u.String(), budget)
		if err != nil {
			continue
		}
		budget -= len(body)
		out = append(out, fetchedPage{where: u.String(), body: body})
	}
	return out, nil
}

// fetchOne reads one URL as text, capped at the bytes still left in the overall
// budget: a page that is larger than what remains is truncated to it, so the sum
// of every body read stays under liveMaxBytes however many links a page lists.
func fetchOne(ctx context.Context, httpc *http.Client, address string, budget int) (string, error) {
	if budget <= 0 {
		return "", fmt.Errorf("%s skipped: the fetch budget is spent", address)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Sentinel-Tripwire/1.0)")
	resp, err := httpc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("%s answered %d", address, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(budget)))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// goServerRoot reports the folder of the Go package that builds the app's
// server, the module root that package is built from, and whether this app is a
// Go server at all. A tree with its own go.mod is the simple case; a demo API
// nested inside a larger module is found by walking up for the go.mod and
// looking for the package that registers routes. The third result is a reason
// when the tree is Go but cannot be built, which the caller reports instead of
// trying a web build that would find nothing.
func goServerRoot(root string) (pkgDir, modRoot, why string) {
	server := root
	if v := inspectApp(store.App{Name: filepath.Base(root), Kind: "desktop", Root: root}); v.lang == "go" && v.muxFile != "" {
		dir := path.Dir(v.muxFile)
		if dir == "." {
			dir = ""
		}
		server = filepath.Join(root, filepath.FromSlash(dir))
	}
	if !hasGoFiles(server) {
		return "", "", ""
	}
	for dir := server; ; dir = filepath.Dir(dir) {
		if fileExists(filepath.Join(dir, "go.mod")) {
			return server, dir, ""
		}
		if parent := filepath.Dir(dir); parent == dir {
			return "", "", "this app is a Go server with no go.mod above " + server +
				", so the package cannot be built; the marks were found in source only"
		}
	}
}

// hasGoFiles reports whether dir holds a Go file that is not a test.
func hasGoFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		return true
	}
	return false
}

// fileExists is a cheap existence check.
func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// searchSource looks for every mark in the app's own source, skipping build
// output: a mark in dist/ is shipped, not in source, and calling it "in source"
// would hide the mark the bundler dropped.
//
// It reuses DecodePath, so a mark is matched the way the decoder matches one
// (a whole identifier, never the inside of a longer name), then drops the hits
// that landed in build output. node_modules and .git are already skipped there.
func searchSource(root string, cans []Canary) map[string]string {
	found := map[string]string{}
	if len(cans) == 0 {
		return found
	}
	dec, err := DecodePath(root, Values(cans), "")
	if err != nil {
		return found
	}
	for _, hit := range dec.Hits {
		if inBuildOutput(hit.Where) {
			continue
		}
		// The honest files (AGENTS.md, llms.txt, robots.txt) are what a copier
		// reads first, so a mark there is never planted on purpose: a hit means
		// somebody wrote our value into the terms, not that the patch worked.
		if honestFile(hit.Where) {
			continue
		}
		if _, ok := found[hit.Canary]; ok {
			continue
		}
		if commentOnly(hit.Where, hit.Canary, root) {
			continue
		}
		found[hit.Canary] = hit.Where
	}
	return found
}

// honestFile names the files that tell an agent the terms of use. A mark in one
// of them advertises itself, which is the opposite of a canary.
func honestFile(where string) bool {
	// A hit is "file:line"; the file is what decides, so the line suffix goes.
	if i := strings.LastIndexByte(where, ':'); i >= 0 {
		where = where[:i]
	}
	base := path.Base(filepath.ToSlash(where))
	switch base {
	case "AGENTS.md", "llms.txt", "robots.txt":
		return true
	}
	return false
}

// commentPrefixes are the line forms that make a whole line a comment: a trimmed
// line starting with one of these carries no code, so a mark on it ships to
// nobody.
var commentPrefixes = []string{"//", "#", "/*", "*", "<!--"}

// commentOnly reports a hit that sits only inside a comment. A mark in a comment
// ships to nobody (Vite and Go strip comments), so it is not "in source" for the
// purposes of protection.
//
// The line's own shape decides the common case: a trimmed line starting with
// "//", "#", "/*", "*" or "<!--" is a comment line, and a line with code before
// the comment ("const x = 1 // note") is code. A body line of a multi-line block
// comment ("/* …" then "the mark" then "*/") or of a multi-line HTML comment
// carries no code either, so the file is read up to the hit line to see whether a
// comment is still open.
func commentOnly(where, value, root string) bool {
	rel, lineText := hitLine(where, root)
	trimmed := strings.TrimSpace(lineText)
	if trimmed == "" || !strings.Contains(lineText, value) {
		return false
	}
	for _, prefix := range commentPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	if line, ok := hitLineNumber(where); ok {
		if body, ok := readText(root, rel); ok {
			if insideBlockComment(body, line) {
				return true
			}
		}
	}
	return false
}

// hitLineNumber reads the 1-based line a "file:line" hit names.
func hitLineNumber(where string) (int, bool) {
	_, lineStr, ok := strings.Cut(where, ":")
	if !ok {
		return 0, false
	}
	var n int
	if _, err := fmt.Sscanf(lineStr, "%d", &n); err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// insideBlockComment reports whether line n of body starts inside a block comment
// that was opened on an earlier line: a "/*" (or "<!--") with no closing "*/"
// (or "-->") before it. Line comments are skipped to the end of their line, so a
// "/*" quoted inside "// note /* x" does not open anything.
func insideBlockComment(body string, n int) bool {
	lines := strings.Split(body, "\n")
	if n > len(lines) {
		return false
	}
	var open []string // the closing token of each open comment, innermost last
	closer := map[string]string{"/*": "*/", "<!--": "-->"}
	for _, text := range lines[:n-1] {
		for i := 0; i < len(text); {
			if len(open) > 0 {
				end := open[len(open)-1]
				if strings.HasPrefix(text[i:], end) {
					open = open[:len(open)-1]
					i += len(end)
					continue
				}
				i++
				continue
			}
			switch {
			case strings.HasPrefix(text[i:], "//"), strings.HasPrefix(text[i:], "#"):
				i = len(text)
			case strings.HasPrefix(text[i:], "/*"):
				open = append(open, closer["/*"])
				i += 2
			case strings.HasPrefix(text[i:], "<!--"):
				open = append(open, closer["<!--"])
				i += 4
			default:
				i++
			}
		}
	}
	return len(open) > 0
}

// hitLine reads the source line a "file:line" hit names.
func hitLine(where, root string) (string, string) {
	rel, lineStr, ok := strings.Cut(where, ":")
	if !ok {
		return "", ""
	}
	var n int
	if _, err := fmt.Sscanf(lineStr, "%d", &n); err != nil || n <= 0 {
		return "", ""
	}
	body, ok := readText(root, rel)
	if !ok {
		return "", ""
	}
	lines := strings.Split(body, "\n")
	if n > len(lines) {
		return rel, ""
	}
	return rel, lines[n-1]
}

// inBuildOutput reports a hit path inside a build-output folder, anywhere along
// the path: "web/dist/assets/app.js" and "dist/app.js" are both output.
func inBuildOutput(where string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(where), "/") {
		if buildSkipDirs[seg] {
			return true
		}
	}
	return false
}

// finishCheck sets the summary counts: a mark is shipped when it reached a build
// or a live page, which is what "a copyist sees it" means.
func finishCheck(res CheckResult) CheckResult {
	res.Shipped = 0
	for _, m := range res.Marks {
		if m.Status == StatusShipped || m.Status == StatusLive {
			res.Shipped++
		}
	}
	if res.Marks == nil {
		res.Marks = []MarkCheck{}
	}
	return res
}

// firstLine is the first non-empty line of a command's output, so a build error
// reads as one reason instead of a wall of log.
func firstLine(output string, fallback error) string {
	for _, line := range strings.Split(output, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			return s
		}
	}
	if fallback != nil {
		return fallback.Error()
	}
	return ""
}

// SaveCheck persists one check's per-mark status. Every mark that was examined
// gets its status and the check time; a value the app no longer holds is skipped
// (UpdateCanaryStatus reports it was not there), because a check must not write
// a status onto a retired mark.
func SaveCheck(ctx context.Context, st *store.Store, appID int64, res CheckResult) error {
	if st == nil {
		return errors.New("tripwire: save check needs a store")
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, m := range res.Marks {
		if m.Value == "" || m.Status == "" || m.Status == StatusNew {
			continue
		}
		if _, err := st.UpdateCanaryStatus(ctx, appID, m.Value, m.Status, now); err != nil {
			return err
		}
	}
	return nil
}
