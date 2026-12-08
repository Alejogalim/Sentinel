package protect

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// BuildPlan assembles the protections plan for one app: the profile, the three
// items in the contract's order, and the trap's state.
//
// The plan is derived on read, never cached: a folder that changed since the last
// look must not be described by a stale plan. Every item is reported with a
// status; a missing file or an unreachable URL is a status, not an error, so the
// screen always has something to show. The one error BuildPlan returns is a
// failure to look at all.
func BuildPlan(ctx context.Context, app App, s Settings, cans []tripwire.Canary, pub ed25519.PublicKey, httpc *http.Client) (Plan, error) {
	plan := Plan{Items: make([]Item, 0, 3)}
	finish := func(p Plan) (Plan, error) {
		// Files is a list the UI maps over: an absent one is the empty list, never
		// null, so a row that writes nothing still has a shape.
		for i := range p.Items {
			if p.Items[i].Files == nil {
				p.Items[i].Files = []string{}
			}
		}
		return p, nil
	}

	if app.Kind == "url" || (app.Root == "" && app.URL != "") {
		// A URL-only app: the honest files are checked live on the wire, and the
		// other two need a folder nobody has given us.
		plan.Profile = Profile{Framework: "unknown", Notes: []string{"this app is a URL; add its source folder to apply anything"}}
		plan.Trap.Prefix = strings.TrimSpace(s.TrapPrefix)
		live := CheckURL(ctx, app, httpc)
		plan.Items = append(plan.Items,
			Item{
				ID: ItemCanaries, Title: itemTitles[ItemCanaries], Why: itemWhys[ItemCanaries],
				Status: StatusNotApplicable, Detail: "add the source folder to plant Tripwire marks",
			},
			Item{
				ID: ItemHonest, Title: itemTitles[ItemHonest], Why: itemWhys[ItemHonest],
				Status: live.Status, Detail: live.Detail, Files: live.Files,
			},
			Item{
				ID: ItemTrap, Title: itemTitles[ItemTrap], Why: itemWhys[ItemTrap],
				Status: StatusNotApplicable, Detail: "add the source folder to set a robots trap",
			},
		)
		return finish(plan)
	}

	plan.Profile = Detect(app.Root)
	p := plan.Profile
	plan.Trap.Prefix = strings.TrimSpace(s.TrapPrefix)
	if plan.Trap.Prefix == "" {
		// The caller persists what this returns; a plan built without a prefix
		// still shows the one TrapPrefixFor would pick.
		plan.Trap.Prefix = TrapPrefixFor(app, serverRoutes(app.Root, p))
	}
	trapSettings := s
	trapSettings.TrapPrefix = plan.Trap.Prefix

	if app.Root != "" {
		plan.Trap = trapState(app.Root, plan.Trap.Prefix, pub)
	}

	for _, item := range []Item{
		canariesItem(app, cans),
		// The honest files carry the resolved prefix, so the robots block the
		// plan shows is the one the middleware will serve.
		honestItem(app, trapSettings, p),
		trapItem(app, trapSettings, p, pub, plan.Trap),
	} {
		plan.Items = append(plan.Items, item)
	}
	return finish(plan)
}

// canariesItem reports whether Tripwire's marks are already in the source.
func canariesItem(app App, cans []tripwire.Canary) Item {
	it := Item{ID: ItemCanaries, Title: itemTitles[ItemCanaries], Why: itemWhys[ItemCanaries]}
	if len(cans) == 0 {
		it.Status = StatusMissing
		it.Detail = "no marks generated yet; Sentinel generates them when you apply"
		it.Autofix = true
		return it
	}
	fx, err := canariesPatch(app, cans)
	switch {
	case err == nil:
		it.Status = StatusMissing
		it.Autofix = true
		it.Detail = "the marks are generated but not planted in the source yet"
		it.Files = fx.Files
	case errIs(err, ErrApplied):
		it.Status = StatusApplied
		it.Detail = "the marks are planted in this app's source"
	case errIs(err, ErrNotApplicable):
		it.Status = StatusNotApplicable
		it.Detail = noSourceReason(app, Detect(app.Root))
	default:
		it.Status = StatusMissing
		it.Detail = err.Error()
	}
	return it
}

// honestItem reports the honest files' state in the detected web root.
func honestItem(app App, s Settings, p Profile) Item {
	it := Item{ID: ItemHonest, Title: itemTitles[ItemHonest], Why: itemWhys[ItemHonest]}
	if p.Desktop != "" {
		it.Status = StatusNotApplicable
		it.Detail = "a desktop app has no web root"
		return it
	}
	if p.WebRoot == "" {
		it.Status = StatusNotApplicable
		it.Detail = "no public web root detected; tell Sentinel where this app serves its public files"
		return it
	}
	edits, skipped, err := honestEdits(app, s, p)
	switch {
	case errIs(err, ErrApplied):
		// Nothing to write. Either Sentinel wrote all of it already, or every
		// file there is the user's and none of it is ours to touch.
		it.Files = honestFileNames(p)
		if len(skipped) > 0 {
			it.Status = StatusPresent
			it.Detail = "these files are yours and are left alone: " + strings.Join(skipped, ", ")
			return it
		}
		it.Status = StatusApplied
		it.Detail = "the honest files are in " + webRootLabel(p.WebRoot)
	case err != nil:
		it.Status = StatusMissing
		it.Detail = err.Error()
	default:
		it.Autofix = true
		it.Files = editPaths(edits)
		it.Status = StatusMissing
		it.Detail = "the honest files are not in " + webRootLabel(p.WebRoot) + " yet"
		if len(skipped) > 0 {
			// Part of the set is the user's: the rest can still be written, but
			// the item is not finished and the detail says which file is theirs.
			it.Status = StatusPartial
			it.Detail = "Sentinel can add " + strings.Join(it.Files, ", ") +
				"; these are yours and stay as they are: " + strings.Join(skipped, ", ")
		}
	}
	return it
}

// editPaths lists the files a set of edits touches, in patch order.
func editPaths(edits []dragnet.Edit) []string {
	out := make([]string, 0, len(edits))
	for _, e := range edits {
		out = append(out, e.Path)
	}
	return out
}

// trapItem reports the trap's state: the code (the middleware and its
// registration) and, once the code is in, whether the content it serves is
// published and verified.
//
// An item with code but no published content is "partial", not "applied": the
// user still has one human-only step in front of them, and saying "applied" would
// hide it.
func trapItem(app App, s Settings, p Profile, pub ed25519.PublicKey, trap TrapState) Item {
	it := Item{ID: ItemTrap, Title: itemTitles[ItemTrap], Why: itemWhys[ItemTrap]}
	if p.Desktop != "" {
		it.Status = StatusNotApplicable
		it.Detail = "a desktop app has no web root"
		return it
	}
	if p.Server != "go-mux" && p.Server != "express" {
		it.Status = StatusAgentOnly
		it.Detail = "no Go ServeMux or Express app found; hand the spec to your coding agent"
		return it
	}
	if !trapRegistered(app, p) {
		it.Autofix = true
		it.Files = trapFileNames(app, p)
		it.Status = StatusMissing
		it.Detail = "the trap middleware is not registered in " + p.ServerFile + " yet"
		return it
	}
	it.Status = StatusApplied
	it.Detail = "the trap middleware is registered in " + p.ServerFile
	it.Files = trapFileNames(app, p)
	switch {
	case !trap.Published:
		// The code is in and the content is not: one human-only step is left, and
		// "applied" would hide it.
		it.Status = StatusPartial
		it.Detail = "the middleware is registered; publish the trap content to serve it"
	case isGitRepo(app.Root) && !trap.Ignored:
		// Publishing content into a repo that does not ignore it would put the
		// canaries one `git add -A` away from a public repository.
		it.Status = StatusPartial
		it.Detail = "the content is published but " + TrapDir + "/ is not git-ignored"
	default:
		it.Detail = fmt.Sprintf("the trap serves %d decoys under %s", trap.Decoys, trap.Prefix)
	}
	return it
}

// trapState is the published side of the trap: whether the content is there and
// verifies, how many decoys it carries, and whether git ignores it.
func trapState(root, prefix string, pub ed25519.PublicKey) TrapState {
	st := TrapState{Prefix: prefix}
	st.Ignored = gitIgnored(root)
	t, err := ReadTrap(root, pub)
	if err != nil {
		return st
	}
	st.Published = true
	st.Decoys = len(t.Decoys)
	st.Rotation = t.Rotation
	return st
}

// gitIgnored reports whether .sentinel/ is ignored by the repo at root. A folder
// that is not a git repo answers false: there is nothing to ignore it from, and
// the contract says so.
func gitIgnored(root string) bool {
	if _, err := exec.LookPath("git"); err != nil {
		return false
	}
	cmd := exec.Command("git", "-C", root, "check-ignore", "-q", TrapDir+"/")
	err := cmd.Run()
	return err == nil
}

// isGitRepo reports whether root is inside a git work tree.
func isGitRepo(root string) bool {
	if _, err := exec.LookPath("git"); err != nil {
		return false
	}
	cmd := exec.Command("git", "-C", root, "rev-parse", "--is-inside-work-tree")
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// LiveFiles is the URL-app answer for M-honest: which of the three files an
// agent would read are actually served.
type LiveFiles struct {
	Status string   `json:"status"` // present | partial | missing | cannot_verify
	Detail string   `json:"detail"` // what was found, or why it could not be checked
	Files  []string `json:"files"`  // the paths that answered 200 with a body
}

// CheckURL fetches /robots.txt, /llms.txt and /AGENTS.md from the app's address.
//
// A file counts as present only when it answers 200, the body is non-empty, and
// the body is not HTML. That third condition is what makes the answer honest: a
// single-page app answers every path with its own index.html, so status and
// length alone would report three files that do not exist while the page served
// in their place told an agent nothing. Such a path is missing, and the detail
// says the site answered with its app page.
//
// cannot_verify is the answer when the app cannot be reached at all; guessing
// there would put a number on screen that came from nowhere.
func CheckURL(ctx context.Context, app App, httpc *http.Client) LiveFiles {
	base := strings.TrimSpace(app.URL)
	if base == "" {
		return LiveFiles{Status: StatusNotApplicable, Detail: "this app has no address"}
	}
	if httpc == nil {
		httpc = &http.Client{Timeout: 5 * time.Second}
	}
	base = strings.TrimRight(base, "/")

	var present, shell, missing []string
	var lastErr error
	for _, name := range []string{"robots.txt", "llms.txt", "AGENTS.md"} {
		target := base + "/" + name
		body, ctype, status, err := fetchText(ctx, httpc, target)
		switch {
		case err != nil:
			lastErr = err
		case status != http.StatusOK || strings.TrimSpace(body) == "":
			missing = append(missing, name)
		case isAppShell(ctype, body):
			// The path exists, but what it answers is the app's own page: an
			// agent that reads it learns nothing, so the file is not there.
			shell = append(shell, name)
			missing = append(missing, name)
		default:
			present = append(present, name)
		}
	}

	switch {
	case len(present) == 3:
		return LiveFiles{Status: StatusPresent, Detail: "all three files are served", Files: present}
	case len(present) > 0:
		detail := "served: " + strings.Join(present, ", ") + "; missing: " + strings.Join(missing, ", ")
		if len(shell) > 0 {
			detail += "; " + shellDetail(shell)
		}
		return LiveFiles{Status: StatusPartial, Detail: detail, Files: present}
	case len(shell) == 3:
		return LiveFiles{Status: StatusMissing, Detail: "the site answers all three paths with its app page, not a file"}
	case lastErr != nil:
		return LiveFiles{Status: "cannot_verify", Detail: "could not reach the app: " + lastErr.Error()}
	}
	if len(shell) > 0 {
		return LiveFiles{Status: StatusMissing, Detail: shellDetail(shell)}
	}
	return LiveFiles{Status: StatusMissing, Detail: "the app serves none of robots.txt, llms.txt or AGENTS.md"}
}

// shellDetail is the sentence for a path the site answered with its own page
// rather than with the file that was asked for.
func shellDetail(names []string) string {
	if len(names) == 1 {
		return "the site answers " + names[0] + " with its app page, not a file"
	}
	return "the site answers " + strings.Join(names, " and ") + " with its app page, not a file"
}

// isAppShell reports whether a body is the app's own HTML page rather than the
// file that was asked for: every single-page app answers /robots.txt with its
// index.html.
//
// The test is deliberately blunt. A Content-Type of text/html is conclusive, and
// a body whose first non-space bytes are a doctype or an <html> tag is an HTML
// document whatever the header said. Nothing else is: an honest file that merely
// mentions HTML (AGENTS.md may) is still a file.
func isAppShell(contentType, body string) bool {
	if strings.Contains(strings.ToLower(contentType), "html") {
		return true
	}
	head := strings.ToLower(strings.TrimSpace(body))
	return strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html")
}

// fetchText does one GET with the caller's client and returns the body, its
// content type and the status, capped so a large page cannot flood the planner.
func fetchText(ctx context.Context, httpc *http.Client, target string) (body, contentType string, status int, err error) {
	if _, perr := url.Parse(target); perr != nil {
		return "", "", 0, perr
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return "", "", 0, err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if rerr != nil {
		return "", resp.Header.Get("Content-Type"), resp.StatusCode, rerr
	}
	return string(raw), resp.Header.Get("Content-Type"), resp.StatusCode, nil
}

// Verify answers whether one item is closed, using the app as it is on disk.
//
// closed is not "a file exists": for M-trap it also needs the content published
// and the signature valid, and .sentinel/ ignored when the folder is a git repo.
// Anything else is still_open with a detail naming what is missing, because a
// verdict that does not say what is left is not actionable.
func Verify(app App, s Settings, id string, pub ed25519.PublicKey) (verdict, detail string) {
	if app.Kind == "url" || (app.Root == "" && app.URL != "") {
		return "cannot_verify", "this app is a URL; add its source folder to verify"
	}
	if app.Root == "" {
		return "cannot_verify", "this app has no source folder"
	}
	p := Detect(app.Root)
	if id == ItemCanaries {
		// The marks are already planted or not: the values live in the store, and
		// a verify call has none of them. What the source carries is Tripwire's
		// own decoy module, which is the durable proof.
		if file, ok := plantedTripwire(app.Root); ok {
			return "closed", "the Tripwire marks are planted in " + file
		}
		return "still_open", "no Tripwire decoy module found in the source"
	}
	// The contract's rule: an item is closed when PatchFor reports it applied.
	// A caller without the Maze public key cannot build the trap patch at all, so
	// the registration is read from the file instead: same question, one input
	// fewer.
	switch id {
	case ItemTrap:
		switch p.Server {
		case "go-mux", "express":
			if !trapApplied(app, s, p, pub) {
				return "still_open", stillOpenDetail(p, id)
			}
		default:
			return "cannot_verify", "no generator for this stack; an agent applies it"
		}
	case ItemHonest:
		if p.Desktop != "" || p.WebRoot == "" {
			return "cannot_verify", "this protection does not apply to this app"
		}
		if done, reason := honestState(app, s, p); !done {
			return "still_open", reason
		}
	default:
		return "cannot_verify", "unknown item id " + id
	}

	switch id {
	case ItemHonest:
		return "closed", "the honest files are in " + webRootLabel(p.WebRoot)
	case ItemTrap:
		// The registration alone proves nothing: the file it registers has to be
		// there, or the app does not build.
		file := middlewarePath(p)
		if p.Server == "express" {
			// Either module form counts: which one is right depends on the
			// server file's module system, not on the stack name.
			file = existingExpressMiddleware(app, p)
			if file == "" {
				return "still_open", "the Express middleware file is missing; run the patch again"
			}
		}
		if _, err := os.Stat(filepath.Join(app.Root, filepath.FromSlash(file))); err != nil {
			return "still_open", "the middleware file " + file + " is missing; run the patch again"
		}
		if len(pub) != ed25519.PublicKeySize {
			// The content is signed, and a verifier without the key would be
			// guessing. Saying "still open" would blame the user for our missing
			// input.
			return "cannot_verify", "the trap content is signed; verifying it needs the Maze public key"
		}
		t, err := ReadTrap(app.Root, pub)
		if err != nil {
			return "still_open", "the middleware is registered; publish the trap content: " + err.Error()
		}
		if len(t.Decoys) == 0 {
			return "still_open", "the trap content carries no decoys; draft and publish it again"
		}
		if isGitRepo(app.Root) && !gitIgnored(app.Root) {
			return "still_open", TrapDir + "/ is not git-ignored; run the patch again or add it to .gitignore"
		}
		return "closed", fmt.Sprintf("the trap serves %d decoys under %s from %s", len(t.Decoys), t.Prefix, TrapPath(app.Root))
	}
	return "cannot_verify", "unknown item id " + id
}

// plantedTripwire finds the decoy module Tripwire writes when it plants marks:
// the TypeScript helpers file or the Go decoy handler, recognised by the header
// both templates carry.
func plantedTripwire(root string) (string, bool) {
	var found string
	_ = walkFiles(root, func(rel, ext string, body []byte) bool {
		switch ext {
		case ".go", ".ts", ".tsx", ".js", ".mjs":
		default:
			return true
		}
		if strings.Contains(string(body), tripwireMarker) {
			found = rel
			return false
		}
		return true
	})
	return found, found != ""
}

// tripwireMarker is the header both Tripwire decoy templates start with.
const tripwireMarker = "Sentinel Tripwire decoy"

// stillOpenDetail says what is left for an item that has not been applied.
func stillOpenDetail(p Profile, id string) string {
	switch id {
	case ItemHonest:
		if p.WebRoot == "" {
			return "no public web root detected"
		}
		return "the honest files are not written yet; apply this item to add them to " + webRootLabel(p.WebRoot)
	case ItemTrap:
		switch p.Server {
		case "go-mux", "express":
			return "the trap middleware is not registered in " + p.ServerFile
		}
		return "this app has no Go ServeMux or Express app; the trap is agent-only"
	}
	return "not applied yet"
}

// noSourceReason explains why Tripwire has nowhere to plant marks.
func noSourceReason(app App, p Profile) string {
	if app.Root == "" {
		return "this app has no source folder"
	}
	return "no TypeScript entry or Go route table found to plant marks in"
}

// webRootLabel renders a root-relative web root for a sentence.
func webRootLabel(webRoot string) string {
	if webRoot == "." {
		return "the repo root"
	}
	return webRoot
}

// honestFileNames lists the files the honest patch writes into the web root.
func honestFileNames(p Profile) []string {
	names := []string{"llms.txt", "robots.txt"}
	if p.WebRoot != "." {
		names = append(names, "AGENTS.md")
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, filepath.ToSlash(filepath.Join(p.WebRoot, n)))
	}
	return out
}

// trapApplied reports whether the trap code is in place, using the patch when the
// caller has the key to build one and the server file when it does not.
func trapApplied(app App, s Settings, p Profile, pub ed25519.PublicKey) bool {
	if len(pub) == ed25519.PublicKeySize {
		_, err := PatchFor(app, s, ItemTrap, nil, pub)
		return errIs(err, ErrApplied)
	}
	return trapRegistered(app, p)
}

// honestState reports whether the honest files are in place, and why they are not.
//
// The contract's rule is the one followed here: the item is closed when the patch
// has nothing left to write. A file that was already the user's is part of "nothing
// left to write" — Sentinel could not improve on it and must not overwrite it — so
// it does not keep the item open, but the reason for the skip is still returned
// when something else is missing.
func honestState(app App, s Settings, p Profile) (bool, string) {
	edits, skipped, err := honestEdits(app, s, p)
	switch {
	case errIs(err, ErrApplied):
		return true, ""
	case err != nil:
		return false, err.Error()
	}
	detail := "not written yet: " + strings.Join(editPaths(edits), ", ")
	if len(skipped) > 0 {
		detail += "; yours and left alone: " + strings.Join(skipped, ", ")
	}
	return false, detail
}

// middlewarePath is the file the trap patch adds, next to the server file.
func middlewarePath(p Profile) string {
	dir := filepath.Dir(p.ServerFile)
	file := GoMiddlewareName
	if p.Server == "express" {
		file = ExpressMiddleware
	}
	return filepath.ToSlash(filepath.Join(dir, file))
}

// existingExpressMiddleware names the Express file the patch would have written,
// .mjs or .cjs. The verify and file-list paths need it because the module system
// of the server file, not the Profile, decides which one exists.
func existingExpressMiddleware(app App, p Profile) string {
	if p.Server != "express" || app.Root == "" {
		return ""
	}
	dir := filepath.Dir(p.ServerFile)
	for _, file := range []string{ExpressMiddleware, ExpressCJS} {
		rel := filepath.ToSlash(filepath.Join(dir, file))
		if exists(filepath.Join(app.Root, filepath.FromSlash(rel))) {
			return rel
		}
	}
	return ""
}

// trapFileNames lists the files the trap patch touches: the middleware, the server
// file it registers with, and .gitignore only when the ignore line is still
// missing, so the list matches the diff a reviewer is about to see.
func trapFileNames(app App, p Profile) []string {
	file := middlewarePath(p)
	if p.Server == "express" {
		if have := existingExpressMiddleware(app, p); have != "" {
			file = have
		}
	}
	files := []string{file, p.ServerFile}
	if edit, err := gitignoreEdit(app.Root); err == nil && edit != nil {
		files = append(files, edit.Path)
	}
	return files
}

// errIs is errors.Is, kept local so a switch case reads the same as its siblings.
func errIs(err, target error) bool { return errors.Is(err, target) }
