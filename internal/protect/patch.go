package protect

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// PatchFor builds the reviewable patch for one item from the tree as it is now.
//
// It returns dragnet.Fix — the same shape Tripwire and Perimeter already produce
// — so the UI can render the diff in its existing component and dragnet.Apply can
// write it with the same path guards. ErrApplied when nothing would change,
// ErrNotApplicable when this app has no place for the item, ErrAgentOnly when the
// stack has no generator here.
func PatchFor(app App, s Settings, id string, cans []tripwire.Canary, pub ed25519.PublicKey) (dragnet.Fix, error) {
	if app.Root == "" || app.Kind == "url" {
		return dragnet.Fix{}, ErrNotApplicable
	}
	p := Detect(app.Root)
	switch id {
	case ItemHonest:
		return honestPatch(app, s, p)
	case ItemTrap:
		return trapPatch(app, s, p, pub)
	case ItemCanaries:
		return canariesPatch(app, cans)
	}
	return dragnet.Fix{}, ErrNotApplicable
}

// honestPatch is M-honest: the three honest files into the detected web root.
func honestPatch(app App, s Settings, p Profile) (dragnet.Fix, error) {
	if p.Desktop != "" {
		return dragnet.Fix{}, ErrNotApplicable
	}
	if p.WebRoot == "" {
		return dragnet.Fix{}, ErrNotApplicable
	}
	edits, skipped, err := honestEdits(app, s, p)
	if err != nil {
		return dragnet.Fix{}, err
	}
	return makeFix(ItemHonest, itemTitles[ItemHonest], edits, skipped)
}

// trapPatch is M-trap: the middleware file, its one registration line, and the
// .gitignore entry that keeps the published content out of git.
func trapPatch(app App, s Settings, p Profile, pub ed25519.PublicKey) (dragnet.Fix, error) {
	// A desktop app serves no web root, so there is no URL for a crawler to
	// reach and nothing for a robots trap to answer.
	if p.Desktop != "" {
		return dragnet.Fix{}, ErrNotApplicable
	}
	prefix := strings.TrimSpace(s.TrapPrefix)
	if prefix == "" {
		return dragnet.Fix{}, ErrAgentOnly
	}
	switch p.Server {
	case "go-mux", "express":
	default:
		// A Next/Flask/Rails server is a spec the user's agent implements.
		return dragnet.Fix{}, ErrAgentOnly
	}
	// The generated file verifies the trap content with this key. Writing a
	// middleware with an empty or short key would ship code that can never serve
	// anything, so it is refused here rather than discovered in production.
	if len(pub) != ed25519.PublicKeySize {
		return dragnet.Fix{}, fmt.Errorf("protect: the trap middleware needs the %d-byte Maze public key", ed25519.PublicKeySize)
	}
	if p.Server == "express" {
		return expressTrapPatch(app, p, prefix, pub)
	}
	return goTrapPatch(app, p, prefix, pub)
}

// goTrapPatch registers sentinelTrap() on the app's own mux and adds the file.
func goTrapPatch(app App, p Profile, prefix string, pub ed25519.PublicKey) (dragnet.Fix, error) {
	body, err := os.ReadFile(filepath.Join(app.Root, filepath.FromSlash(p.ServerFile)))
	if err != nil {
		return dragnet.Fix{}, ErrNotApplicable
	}
	server := string(body)
	dir := path.Dir(p.ServerFile)
	if dir == "." {
		dir = ""
	}
	file := path.Join(dir, GoMiddlewareName)
	register := "\tmux.Handle(" + strconv.Quote(prefix+"/") + ", sentinelTrap())\n"
	if usesMethodPatterns(server) {
		// Go 1.22: once any pattern carries a method, every pattern in the mux
		// must, or Handle panics with a conflict on the method-less wildcard this
		// registration would otherwise add. Registering with GET keeps the trap
		// reachable by the only method it answers.
		register = "\tmux.Handle(" + strconv.Quote("GET "+prefix+"/") + ", sentinelTrap())\n"
	}

	// The registration is the ground truth: a file present without it, or a
	// registration without the file, is half-applied, which the plan reports
	// rather than patches over.
	if strings.Contains(server, "sentinelTrap()") {
		return dragnet.Fix{}, ErrApplied
	}
	patched, perr := insertBeforeMuxReturn(server, register)
	if perr != nil {
		return dragnet.Fix{}, ErrNotApplicable
	}

	// A middleware file without its registration is a half-applied state: the
	// file may have been edited since, so rewriting it would overwrite the user's
	// work, and registering it blind could point at a handler that does not exist.
	if exists(filepath.Join(app.Root, filepath.FromSlash(file))) {
		return dragnet.Fix{}, fmt.Errorf("protect: %s is there but %s does not register it; review it or delete it and apply again", file, p.ServerFile)
	}
	var edits []dragnet.Edit
	edits = append(edits, dragnet.Edit{
		Path:   file,
		After:  goMiddleware(pkgName(server), prefix, pub),
		Create: true,
	})
	edits = append(edits, dragnet.Edit{Path: p.ServerFile, Before: server, After: patched})
	gitEdit, err := gitignoreEdit(app.Root)
	if err != nil {
		return dragnet.Fix{}, err
	}
	if gitEdit != nil {
		edits = append(edits, *gitEdit)
	}
	return makeFix(ItemTrap, itemTitles[ItemTrap], edits, nil)
}

// expressTrapPatch imports and mounts the Express middleware.
func expressTrapPatch(app App, p Profile, prefix string, pub ed25519.PublicKey) (dragnet.Fix, error) {
	body, err := os.ReadFile(filepath.Join(app.Root, filepath.FromSlash(p.ServerFile)))
	if err != nil {
		return dragnet.Fix{}, ErrNotApplicable
	}
	server := string(body)
	if strings.Contains(server, "sentinelTrap") {
		return dragnet.Fix{}, ErrApplied
	}
	m := expressAppRe.FindStringSubmatch(server)
	if m == nil {
		return dragnet.Fix{}, ErrAgentOnly
	}
	appVar := m[1]
	dir := path.Dir(p.ServerFile)
	if dir == "." {
		dir = ""
	}
	// A require()-based server cannot load an ES module, so it gets the .cjs file
	// and a require of it: asking a CommonJS app to import would fail at startup.
	cjs := isCommonJS(server)
	file := path.Join(dir, ExpressMiddleware)
	if cjs {
		file = path.Join(dir, ExpressCJS)
	}

	patched, perr := insertExpressTrap(server, appVar, path.Base(file), cjs)
	if perr != nil {
		return dragnet.Fix{}, ErrAgentOnly
	}

	if exists(filepath.Join(app.Root, filepath.FromSlash(file))) {
		return dragnet.Fix{}, fmt.Errorf("protect: %s is there but %s does not mount it; review it or delete it and apply again", file, p.ServerFile)
	}
	var edits []dragnet.Edit
	edits = append(edits, dragnet.Edit{
		Path:   file,
		After:  expressMiddleware(prefix, pub, cjs),
		Create: true,
	})
	edits = append(edits, dragnet.Edit{Path: p.ServerFile, Before: server, After: patched})
	gitEdit, err := gitignoreEdit(app.Root)
	if err != nil {
		return dragnet.Fix{}, err
	}
	if gitEdit != nil {
		edits = append(edits, *gitEdit)
	}
	return makeFix(ItemTrap, itemTitles[ItemTrap], edits, nil)
}

// canariesPatch delegates to Tripwire: planting marks is its job, and the Tripwire
// screen must show what Fortify planted. Its sentinels are mapped onto this
// package's, so a caller has one vocabulary for "already done" and "no source".
func canariesPatch(app App, cans []tripwire.Canary) (dragnet.Fix, error) {
	patch, err := tripwire.Preview(store.App{
		ID: app.ID, Name: app.Name, Kind: "web", Root: app.Root, URL: app.URL,
	}, cans)
	switch {
	case errors.Is(err, tripwire.ErrPlanted):
		return dragnet.Fix{}, ErrApplied
	case errors.Is(err, tripwire.ErrNoSource):
		return dragnet.Fix{}, ErrNotApplicable
	case err != nil:
		return dragnet.Fix{}, err
	}
	return dragnet.Fix{
		FindingID: ItemCanaries,
		Title:     itemTitles[ItemCanaries],
		Kind:      "tripwire",
		Path:      firstOf(patch.Files),
		Diff:      patch.Diff,
		Files:     patch.Files,
	}, nil
}

// makeFix renders the edits as the patch shape dragnet.Apply reads back, and
// folds the skipped files into the followups so a reviewer sees why a file is
// missing from the diff.
func makeFix(id, title string, edits []dragnet.Edit, skipped []string) (dragnet.Fix, error) {
	diff, files := dragnet.BuildPatch(edits)
	if diff == "" {
		return dragnet.Fix{}, ErrApplied
	}
	fx := dragnet.Fix{
		FindingID: id,
		Title:     title,
		Kind:      "protection",
		Path:      files[0],
		Diff:      diff,
		Files:     files,
	}
	for _, s := range skipped {
		fx.Followups = append(fx.Followups, s+" exists and was not written by Sentinel; it is left alone.")
	}
	return fx, nil
}

// trapRegistered reports whether the app's server file already carries the trap
// registration: the mux line for Go, the mount for Express. It is the code half of
// the item's state, and it needs no key: whether the middleware is wired in is a
// fact about the file, not about the trap content.
func trapRegistered(app App, p Profile) bool {
	if app.Root == "" || p.ServerFile == "" {
		return false
	}
	body, err := os.ReadFile(filepath.Join(app.Root, filepath.FromSlash(p.ServerFile)))
	if err != nil {
		return false
	}
	switch p.Server {
	case "go-mux":
		return strings.Contains(string(body), "sentinelTrap()")
	case "express":
		return strings.Contains(string(body), "sentinelTrap")
	}
	return false
}

// gitignoreEdit returns the .gitignore edit that adds .sentinel/, or nil when the
// line is already there. A missing file is created.
func gitignoreEdit(root string) (*dragnet.Edit, error) {
	rel := ".gitignore"
	full := filepath.Join(root, rel)
	body, err := os.ReadFile(full)
	if errors.Is(err, os.ErrNotExist) {
		return &dragnet.Edit{
			Path:   rel,
			After:  "# Sentinel trap content carries Tripwire canaries; never commit it.\n" + GitignoreTrapEntry + "\n",
			Create: true,
		}, nil
	}
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == GitignoreTrapEntry || line == TrapDir || line == "/"+TrapDir || line == "/"+GitignoreTrapEntry {
			return nil, nil
		}
	}
	out := string(body)
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	out += GitignoreTrapEntry + "\n"
	return &dragnet.Edit{Path: rel, Before: string(body), After: out}, nil
}

// insertBeforeMuxReturn adds line before the `return mux` of the function that
// builds the app's mux. Same rule Tripwire uses: the registration belongs in the
// function that calls http.NewServeMux, not in whatever wraps it.
func insertBeforeMuxReturn(body, line string) (string, error) {
	lines := strings.Split(body, "\n")
	start := -1
	for i, l := range lines {
		if !strings.Contains(l, "http.NewServeMux()") {
			continue
		}
		for j := i; j >= 0; j-- {
			if strings.HasPrefix(lines[j], "func ") {
				start = j
				break
			}
		}
		break
	}
	if start < 0 {
		return "", errors.New("protect: cannot find the function that builds the mux")
	}
	for i := start + 1; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "func ") {
			break
		}
		if strings.TrimSpace(lines[i]) == "return mux" {
			out := make([]string, 0, len(lines)+1)
			out = append(out, lines[:i]...)
			out = append(out, strings.TrimSuffix(line, "\n"))
			out = append(out, lines[i:]...)
			return strings.Join(out, "\n"), nil
		}
	}
	return "", errors.New("protect: cannot find the mux-building function's return")
}

// muxMethodPatternRe matches a Go 1.22 method-qualified registration such as
// mux.HandleFunc("GET /api/items", h): a method, a space, then the path.
var muxMethodPatternRe = regexp.MustCompile(`(?:HandleFunc|Handle)\(\s*"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) /`)

// usesMethodPatterns reports whether the route table registers any method
// pattern. A mux that does must receive every further pattern the same way: Go
// 1.22 refuses to mix a method-qualified pattern with a bare wildcard one, and a
// bare "GET /" next to our "<prefix>/" would panic at startup.
func usesMethodPatterns(server string) bool {
	return muxMethodPatternRe.MatchString(server)
}

// importLineRe matches the start of an import block or a single import, so the
// middleware import lands beside the others rather than after the app code.
var (
	importBlockRe   = regexp.MustCompile(`(?m)^import\s*\{[^}]*\}\s*from\s*['"][^'"]+['"]\s*$`)
	importDefaultRe = regexp.MustCompile(`(?m)^import\s+[^{].*from\s*['"][^'"]+['"]\s*$`)
	expressLineRe   = regexp.MustCompile(`(?m)^\s*(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*express\s*\(\s*\)\s*;?\s*$`)
)

// insertExpressTrap adds the middleware's declaration after the last existing
// import (or require) and the mount right after the express() assignment, so the
// trap is registered before any route that might answer the same path.
//
// cjs picks the line the server's module system can actually run: a require
// destructuring sentinelTrap from a .cjs file, or an ES import from a .mjs one.
func insertExpressTrap(body, appVar, file string, cjs bool) (string, error) {
	lines := strings.Split(body, "\n")

	decl := "import { sentinelTrap } from './" + file + "'"
	if cjs {
		decl = "const { sentinelTrap } = require('./" + file + "')"
	}

	// The declaration belongs beside the app's own requires or imports, and the
	// test for those is the module system's own file, not a guess: a CommonJS
	// file may still hold one dynamic import() far below its requires.
	lastDecl := -1
	for i, l := range lines {
		if cjs {
			if requireRe.MatchString(l) {
				lastDecl = i
			}
			continue
		}
		if importBlockRe.MatchString(l) || importDefaultRe.MatchString(l) {
			lastDecl = i
		}
	}
	mountAt := -1
	for i, l := range lines {
		if expressLineRe.MatchString(l) {
			mountAt = i
			break
		}
	}
	if mountAt < 0 {
		return "", errors.New("protect: cannot find the express() assignment")
	}
	out := make([]string, 0, len(lines)+3)
	for i, l := range lines {
		out = append(out, l)
		if i == lastDecl {
			out = append(out, decl)
		}
		if i == mountAt {
			out = append(out, "")
			out = append(out, appVar+".use(sentinelTrap)")
		}
	}
	if lastDecl < 0 {
		// Nothing to sit beside: put the declaration at the top, before any code.
		out = append([]string{decl, ""}, out...)
	}
	return strings.Join(out, "\n"), nil
}

// requireRe matches a CommonJS require assignment or call.
var requireRe = regexp.MustCompile(`(?:const|let|var)\s+[^=]+=\s*require\(|\)\s*require\(|=\s*require\(`)

// isCommonJS reports whether a server file is a CommonJS module: it calls
// require(), and it uses no ES import or export. A .cjs file is CommonJS
// whatever it holds, since that is what the extension means to node.
func isCommonJS(server string) bool {
	if strings.Contains(server, "require(") && !importBlockRe.MatchString(server) &&
		!importDefaultRe.MatchString(server) && !strings.Contains(server, "\nexport ") {
		return true
	}
	return false
}

// pkgName is the package clause of the file the mux lives in.
func pkgName(body string) string {
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "package "); ok {
			if name := strings.TrimSpace(rest); name != "" {
				return name
			}
		}
	}
	return "main"
}

// firstOf returns the first string, or "" when there is none.
func firstOf(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return xs[0]
}
