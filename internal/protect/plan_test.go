package protect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// planFor builds a plan for a doc with the given canaries.
func planFor(t *testing.T, d doc, cans []tripwire.Canary, pub []byte, httpc *http.Client) Plan {
	t.Helper()
	p, err := BuildPlan(context.Background(), d.app, testSettings(), cans, pub, httpc)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	return p
}

// item finds one item by id in a plan.
func item(t *testing.T, p Plan, id string) Item {
	t.Helper()
	for _, it := range p.Items {
		if it.ID == id {
			return it
		}
	}
	t.Fatalf("plan has no item %q", id)
	return Item{}
}

// TestBuildPlanThreeItemsInOrder is the contract's shape: always the three ids,
// in the table order, with a title and a plain why for each.
func TestBuildPlanThreeItemsInOrder(t *testing.T) {
	pub, _ := newKey(t)
	p := planFor(t, viteDoc(t), nil, pub, nil)

	if len(p.Items) != 3 {
		t.Fatalf("items = %d, want 3", len(p.Items))
	}
	for i, want := range []string{ItemCanaries, ItemHonest, ItemTrap} {
		if p.Items[i].ID != want {
			t.Fatalf("items[%d] = %q, want %q", i, p.Items[i].ID, want)
		}
		if p.Items[i].Title == "" || p.Items[i].Why == "" {
			t.Fatalf("item %q has no title or why: %+v", want, p.Items[i])
		}
	}
	if p.Profile.Framework != "vite" || p.Profile.WebRoot != "public" {
		t.Fatalf("profile = %+v", p.Profile)
	}
	if p.Trap.Prefix == "" || !ValidTrapPrefix(p.Trap.Prefix) {
		t.Fatalf("trap prefix = %q", p.Trap.Prefix)
	}
	if p.Trap.Published {
		t.Fatal("a fresh folder reports published content")
	}
}

// TestBuildPlanStatuses is the status machine: missing before, applied after, and
// partial for the trap whose content nobody published yet.
func TestBuildPlanStatuses(t *testing.T) {
	pub, _ := newKey(t)
	d := viteDoc(t)

	p := planFor(t, d, nil, pub, nil)
	if got := item(t, p, ItemHonest).Status; got != StatusMissing {
		t.Fatalf("M-honest before = %q, want missing", got)
	}

	fx, err := PatchFor(d.app, testSettings(), ItemHonest, nil, pub)
	if err != nil {
		t.Fatalf("PatchFor: %v", err)
	}
	if err := dragnet.Apply(d.root, fx); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	p = planFor(t, d, nil, pub, nil)
	if got := item(t, p, ItemHonest).Status; got != StatusApplied {
		t.Fatalf("M-honest after = %q, want applied", got)
	}
	if got := item(t, p, ItemHonest).Detail; got == "" {
		t.Fatal("M-honest after has no detail")
	}
}

// TestBuildPlanTrapPartialThenApplied is M-trap's three states: missing before the
// code, partial once the code is in and the content is not published, applied
// once it is.
func TestBuildPlanTrapPartialThenApplied(t *testing.T) {
	pub, priv := newKey(t)
	root := copyTree(t, "tradequote")
	d := doc{root: root, app: App{ID: 21, Name: "Tradequote", Root: root, Kind: "folder"}}

	p := planFor(t, d, nil, pub, nil)
	if got := item(t, p, ItemTrap); got.Status != StatusMissing || !got.Autofix {
		t.Fatalf("M-trap before = %+v, want missing + autofix", got)
	}

	fx, err := PatchFor(d.app, testSettings(), ItemTrap, nil, pub)
	if err != nil {
		t.Fatalf("PatchFor(M-trap): %v", err)
	}
	if err := dragnet.Apply(root, fx); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	p = planFor(t, d, nil, pub, nil)
	if got := item(t, p, ItemTrap); got.Status != StatusPartial {
		t.Fatalf("M-trap with code only = %q, want partial", got.Status)
	}
	if p.Trap.Published {
		t.Fatal("the trap reports published content nobody wrote")
	}

	// Publish, then the plan says so.
	tf, problems, err := DraftTrap(context.Background(), nil, d.app, testSettings(), []string{"ledgerAliasV7", "tenantCursor9"}, fixedNowTime())
	if err != nil {
		t.Fatalf("DraftTrap: %v", err)
	}
	for _, pr := range problems {
		if pr.Severity == "block" {
			t.Fatalf("DraftTrap blocked: %s", pr.Detail)
		}
	}
	if _, err := WriteTrap(root, tf, priv); err != nil {
		t.Fatalf("WriteTrap: %v", err)
	}
	p = planFor(t, d, nil, pub, nil)
	if !p.Trap.Published {
		t.Fatal("the plan does not see the published content")
	}
	if got := item(t, p, ItemTrap); got.Status != StatusApplied {
		t.Fatalf("M-trap after publish = %q, want applied", got.Status)
	}
	if p.Trap.Decoys == 0 || p.Trap.Rotation == "" {
		t.Fatalf("trap state = %+v", p.Trap)
	}
	if p.Trap.Prefix != testSettings().TrapPrefix {
		t.Fatalf("trap prefix = %q", p.Trap.Prefix)
	}
}

// TestBuildPlanURLApp covers the URL-only branch: M-honest is checked live, the
// other two need a folder.
func TestBuildPlanURLApp(t *testing.T) {
	pub, _ := newKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\n"))
		case "/llms.txt":
			_, _ = w.Write([]byte("# app\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	app := App{ID: 30, Name: "Live App", URL: srv.URL, Kind: "url"}
	p, err := BuildPlan(context.Background(), app, testSettings(), nil, pub, srv.Client())
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	honest := item(t, p, ItemHonest)
	if honest.Status != StatusPartial {
		t.Fatalf("M-honest on a live app = %q, want partial", honest.Status)
	}
	if !strings.Contains(honest.Detail, "llms.txt") || !strings.Contains(honest.Detail, "AGENTS.md") {
		t.Fatalf("detail does not name what was found: %q", honest.Detail)
	}
	for _, id := range []string{ItemCanaries, ItemTrap} {
		it := item(t, p, id)
		if it.Status != StatusNotApplicable {
			t.Fatalf("%s on a URL app = %q, want not_applicable", id, it.Status)
		}
		if !strings.Contains(it.Detail, "folder") {
			t.Fatalf("%s detail = %q, want it to say the folder is missing", id, it.Detail)
		}
	}
}

// TestBuildPlanURLAppAllThree fetches the full set.
func TestBuildPlanURLAppAllThree(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(r.URL.Path + "\n"))
	}))
	defer srv.Close()

	app := App{ID: 31, Name: "Live App", URL: srv.URL, Kind: "url"}
	live := CheckURL(context.Background(), app, srv.Client())
	if live.Status != StatusPresent {
		t.Fatalf("CheckURL = %q (%s), want present", live.Status, live.Detail)
	}
	if len(live.Files) != 3 {
		t.Fatalf("files = %v, want three", live.Files)
	}
}

// TestBuildPlanURLAppMissingAndUnreachable covers the two other URL answers.
func TestBuildPlanURLAppMissingAndUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	app := App{ID: 32, Name: "Empty", URL: srv.URL, Kind: "url"}
	if live := CheckURL(context.Background(), app, srv.Client()); live.Status != StatusMissing {
		t.Fatalf("CheckURL on a bare server = %q, want missing", live.Status)
	}

	dead := App{ID: 33, Name: "Dead", URL: "http://127.0.0.1:1", Kind: "url"}
	if live := CheckURL(context.Background(), dead, nil); live.Status != "cannot_verify" {
		t.Fatalf("CheckURL on a dead server = %q, want cannot_verify", live.Status)
	}

	// A single-page app that answers every path with its own index.html is not
	// serving the honest files, even though every answer is a 200 with a body.
	spa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>"))
	}))
	defer spa.Close()
	live := CheckURL(context.Background(), App{ID: 35, Kind: "url", URL: spa.URL}, spa.Client())
	if live.Status != StatusMissing {
		t.Fatalf("CheckURL on an SPA fallback = %q (%s), want missing: the page is not a file", live.Status, live.Detail)
	}
	if len(live.Files) != 0 {
		t.Fatalf("CheckURL on an SPA fallback reported files = %v, want none", live.Files)
	}
	if !strings.Contains(live.Detail, "app page, not a file") {
		t.Fatalf("CheckURL on an SPA fallback detail = %q, want it to say the site answered with its app page", live.Detail)
	}

	// The same page served without an HTML Content-Type is still the app page:
	// the body starts with a doctype, and a header a server forgets must not turn
	// a page into an honest file.
	noHeader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("  <!DOCTYPE html>\n<html><body>app</body></html>\n"))
	}))
	defer noHeader.Close()
	if live := CheckURL(context.Background(), App{ID: 36, Kind: "url", URL: noHeader.URL}, noHeader.Client()); live.Status != StatusMissing {
		t.Fatalf("CheckURL on a headerless SPA = %q (%s), want missing", live.Status, live.Detail)
	}

	// Mixed: one real file and two app pages is partial, and the detail names
	// both what is there and what the site answers instead.
	mixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /legacy-export/\n"))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><body>app</body></html>"))
	}))
	defer mixed.Close()
	live = CheckURL(context.Background(), App{ID: 37, Kind: "url", URL: mixed.URL}, mixed.Client())
	if live.Status != StatusPartial {
		t.Fatalf("CheckURL on a mixed site = %q (%s), want partial", live.Status, live.Detail)
	}
	if len(live.Files) != 1 || live.Files[0] != "robots.txt" {
		t.Fatalf("CheckURL on a mixed site reported files = %v, want robots.txt", live.Files)
	}
	if !strings.Contains(live.Detail, "app page") {
		t.Fatalf("CheckURL on a mixed site detail = %q, want the app pages named", live.Detail)
	}

	// A markdown file that mentions HTML is a file, not a page.
	prose := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte("# AGENTS.md\n\nThis file is not HTML. See <html> only as an example.\n"))
	}))
	defer prose.Close()
	if live := CheckURL(context.Background(), App{ID: 38, Kind: "url", URL: prose.URL}, prose.Client()); live.Status != StatusPresent {
		t.Fatalf("CheckURL on a prose file = %q (%s), want present", live.Status, live.Detail)
	}

	// A 200 that carries an empty body is not an honest file.
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer empty.Close()
	if live := CheckURL(context.Background(), App{ID: 34, Kind: "url", URL: empty.URL}, empty.Client()); live.Status != StatusMissing {
		t.Fatalf("CheckURL on empty 200s = %q, want missing", live.Status)
	}
}

// TestBuildPlanDesktopAndAgentOnly covers the two statuses that are not about
// what is on disk being wrong: a desktop app has no web root, and a Next app has
// no generator for the trap.
func TestBuildPlanDesktopAndAgentOnly(t *testing.T) {
	pub, _ := newKey(t)
	root := copyTree(t, "electron")
	p := planFor(t, doc{root: root, app: App{ID: 40, Name: "Desktop", Root: root, Kind: "folder"}}, nil, pub, nil)
	for _, id := range []string{ItemHonest, ItemTrap} {
		it := item(t, p, id)
		if it.Status != StatusNotApplicable {
			t.Fatalf("%s on a desktop app = %q, want not_applicable", id, it.Status)
		}
		if !strings.Contains(it.Detail, "desktop") {
			t.Fatalf("%s detail = %q", id, it.Detail)
		}
	}

	next := copyTree(t, "next")
	p = planFor(t, doc{root: next, app: App{ID: 41, Name: "Next", Root: next, Kind: "folder"}}, nil, pub, nil)
	it := item(t, p, ItemTrap)
	if it.Status != StatusAgentOnly {
		t.Fatalf("M-trap on a Next app = %q, want agent_only", it.Status)
	}
	if it.Autofix {
		t.Fatal("M-trap on a Next app claims Sentinel can write it")
	}
	if item(t, p, ItemHonest).Status != StatusMissing {
		t.Fatalf("M-honest on a Next app = %q, want missing", item(t, p, ItemHonest).Status)
	}
}

// TestBuildPlanKeepsThePrefix is the stability rule at the plan level: a saved
// prefix is reported as-is, and one is invented when it is missing.
func TestBuildPlanKeepsThePrefix(t *testing.T) {
	pub, _ := newKey(t)
	d := viteDoc(t)
	s := testSettings()
	p, err := BuildPlan(context.Background(), d.app, s, nil, pub, nil)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if p.Trap.Prefix != s.TrapPrefix {
		t.Fatalf("prefix = %q, want the saved %q", p.Trap.Prefix, s.TrapPrefix)
	}
	s.TrapPrefix = ""
	p, err = BuildPlan(context.Background(), d.app, s, nil, pub, nil)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if !ValidTrapPrefix(p.Trap.Prefix) {
		t.Fatalf("generated prefix = %q", p.Trap.Prefix)
	}
}

// TestVerifyHonest is the verdict for M-honest: still_open before, closed after.
func TestVerifyHonest(t *testing.T) {
	pub, _ := newKey(t)
	d := viteDoc(t)
	if v, detail := Verify(d.app, testSettings(), ItemHonest, nil, pub); v != "still_open" || detail == "" {
		t.Fatalf("Verify before = %q (%q), want still_open", v, detail)
	}
	fx, err := PatchFor(d.app, testSettings(), ItemHonest, nil, pub)
	if err != nil {
		t.Fatalf("PatchFor: %v", err)
	}
	if err := dragnet.Apply(d.root, fx); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if v, detail := Verify(d.app, testSettings(), ItemHonest, nil, pub); v != "closed" {
		t.Fatalf("Verify after = %q (%q), want closed", v, detail)
	}
}

// TestVerifyTrapNeedsPublishedContent is the contract's demand: the code alone is
// not closed, and the detail says what is missing.
func TestVerifyTrapNeedsPublishedContent(t *testing.T) {
	pub, priv := newKey(t)
	root := copyTree(t, "tradequote")
	d := doc{root: root, app: App{ID: 50, Name: "Tradequote", Root: root, Kind: "folder"}}

	if v, _ := Verify(d.app, testSettings(), ItemTrap, nil, pub); v != "still_open" {
		t.Fatalf("Verify before = %q, want still_open", v)
	}
	fx, err := PatchFor(d.app, testSettings(), ItemTrap, nil, pub)
	if err != nil {
		t.Fatalf("PatchFor: %v", err)
	}
	if err := dragnet.Apply(root, fx); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	v, detail := Verify(d.app, testSettings(), ItemTrap, nil, pub)
	if v != "still_open" {
		t.Fatalf("Verify with code only = %q, want still_open", v)
	}
	if !strings.Contains(detail, "publish") {
		t.Fatalf("detail = %q, want it to say the content is not published", detail)
	}

	tf, _, err := DraftTrap(context.Background(), nil, d.app, testSettings(), []string{"ledgerAliasV7"}, fixedNowTime())
	if err != nil {
		t.Fatalf("DraftTrap: %v", err)
	}
	if _, err := WriteTrap(root, tf, priv); err != nil {
		t.Fatalf("WriteTrap: %v", err)
	}
	// Not a git repo, so there is nothing to ignore it from: that closes.
	if v, detail := Verify(d.app, testSettings(), ItemTrap, nil, pub); v != "closed" {
		t.Fatalf("Verify after publish = %q (%q), want closed", v, detail)
	}
}

// TestVerifyTrapNeedsGitignore is the git half: in a repo that does not ignore
// .sentinel/, the item is still open and the detail names the ignore.
func TestVerifyTrapNeedsGitignore(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not on PATH")
	}
	pub, priv := newKey(t)
	root := copyTree(t, "tradequote")
	gitInit(t, root)
	d := doc{root: root, app: App{ID: 51, Name: "Tradequote", Root: root, Kind: "folder"}}

	fx, err := PatchFor(d.app, testSettings(), ItemTrap, nil, pub)
	if err != nil {
		t.Fatalf("PatchFor: %v", err)
	}
	if err := dragnet.Apply(root, fx); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	tf, _, err := DraftTrap(context.Background(), nil, d.app, testSettings(), []string{"ledgerAliasV7"}, fixedNowTime())
	if err != nil {
		t.Fatalf("DraftTrap: %v", err)
	}
	if _, err := WriteTrap(root, tf, priv); err != nil {
		t.Fatalf("WriteTrap: %v", err)
	}

	// The patch wrote the ignore line; take it away again, which is the state a
	// repo is in when the user reverted it.
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("web/node_modules/\n"), 0o644); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	v, detail := Verify(d.app, testSettings(), ItemTrap, nil, pub)
	if v != "still_open" || !strings.Contains(detail, "ignored") {
		t.Fatalf("Verify = %q (%q), want still_open naming the ignore", v, detail)
	}
	if v, _ := Verify(d.app, testSettings(), ItemTrap, nil, pub); v != "still_open" {
		t.Fatalf("Verify without the ignore line = %q, want still_open", v)
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte(GitignoreTrapEntry+"\n"), 0o644); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	if v, detail := Verify(d.app, testSettings(), ItemTrap, nil, pub); v != "closed" {
		t.Fatalf("Verify with the ignore line = %q (%q), want closed", v, detail)
	}
}

// TestVerifyCannotVerify covers the verdicts that are neither: a URL app and an
// item with no generator.
func TestVerifyCannotVerify(t *testing.T) {
	pub, _ := newKey(t)
	urlApp := App{ID: 60, Name: "Live", URL: "https://app.example.com", Kind: "url"}
	for _, id := range []string{ItemCanaries, ItemHonest, ItemTrap} {
		if v, _ := Verify(urlApp, testSettings(), id, nil, pub); v != "cannot_verify" {
			t.Fatalf("Verify(%s) on a URL app = %q, want cannot_verify", id, v)
		}
	}
	next := copyTree(t, "next")
	if v, _ := Verify(App{ID: 61, Name: "Next", Root: next, Kind: "folder"}, testSettings(), ItemTrap, nil, pub); v != "cannot_verify" {
		t.Fatalf("Verify(M-trap) on a Next app = %q, want cannot_verify", v)
	}
}

// TestVerifyCanaries is the contract's verdict rule: closed only when every mark
// shipped or was served live, closed_source_only when every one is in the source
// and nothing built them, still_open naming what is missing. A module file on
// disk no longer closes it: planted is not the same as shipped.
func TestVerifyCanaries(t *testing.T) {
	root := copyTree(t, "goserver")
	app := App{ID: 70, Name: "Go Server", Root: root, Kind: "folder"}
	cans := canarySet()

	if v, _ := Verify(app, testSettings(), ItemCanaries, nil, nil); v != "still_open" {
		t.Fatalf("Verify with no marks = %q, want still_open", v)
	}
	fx, err := PatchFor(app, testSettings(), ItemCanaries, cans, nil)
	if err != nil {
		t.Fatalf("PatchFor: %v", err)
	}
	if err := dragnet.Apply(root, fx); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// The patch is in the source, but nothing has checked whether the marks ship.
	planted := withStatus(cans, tripwire.StatusInSource)
	if v, detail := Verify(app, testSettings(), ItemCanaries, planted, nil); v != "closed_source_only" {
		t.Fatalf("Verify with the marks in source only = %q (%q), want closed_source_only", v, detail)
	}
	// One mark missing keeps it open, and the detail names it.
	partial := withStatus(cans, tripwire.StatusShipped)
	partial[2].Status = tripwire.StatusMissing
	v, detail := Verify(app, testSettings(), ItemCanaries, partial, nil)
	if v != "still_open" || !strings.Contains(detail, partial[2].Value) {
		t.Fatalf("Verify with a missing mark = %q (%q), want still_open naming %q", v, detail, partial[2].Value)
	}
	if v, detail := Verify(app, testSettings(), ItemCanaries, withStatus(cans, tripwire.StatusShipped), nil); v != "closed" {
		t.Fatalf("Verify with every mark shipped = %q (%q), want closed", v, detail)
	}
}

// withStatus returns cans, each carrying status.
func withStatus(cans []tripwire.Canary, status string) []tripwire.Canary {
	out := make([]tripwire.Canary, len(cans))
	for i, c := range cans {
		c.Status = status
		out[i] = c
	}
	return out
}

// gitInit makes root a git repo with one commit, so check-ignore has a tree to
// consult. The identity is local to the temp repo: the test never touches the
// developer's git config.
func gitInit(t *testing.T, root string) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Sentinel Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Sentinel Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	run("add", "-A")
	run("commit", "-q", "-m", "fixture")
}

// TestBuildPlanHonestPresentAndPartial covers the two statuses hard rule 7
// creates: a file that is the user's makes the item "present" when it is all
// there is, and "partial" when the rest can still be written.
func TestBuildPlanHonestPresentAndPartial(t *testing.T) {
	pub, _ := newKey(t)
	d := viteDoc(t)

	// Every honest file is theirs: nothing to write, nothing to claim.
	for _, name := range []string{"AGENTS.md", "llms.txt"} {
		if err := os.WriteFile(filepath.Join(d.root, "public", name), []byte("# ours\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	// robots.txt with a block already in it is Sentinel's, and it is up to date,
	// so the whole set is accounted for.
	generated := mergeFor(t, d)
	if err := os.WriteFile(filepath.Join(d.root, "public", "robots.txt"), []byte(generated), 0o644); err != nil {
		t.Fatalf("write robots.txt: %v", err)
	}
	p := planFor(t, d, nil, pub, nil)
	if got := item(t, p, ItemHonest); got.Status != StatusPresent {
		t.Fatalf("M-honest with the user's files = %q (%s), want present", got.Status, got.Detail)
	}

	// Now a fresh tree with only AGENTS.md theirs: the item is partial.
	clean := viteDoc(t)
	if err := os.WriteFile(filepath.Join(clean.root, "public", "AGENTS.md"), []byte("# ours\n"), 0o644); err != nil {
		t.Fatalf("write AGENTS.md: %v", err)
	}
	p = planFor(t, clean, nil, pub, nil)
	it := item(t, p, ItemHonest)
	if it.Status != StatusPartial {
		t.Fatalf("M-honest with one of the user's files = %q (%s), want partial", it.Status, it.Detail)
	}
	if !strings.Contains(it.Detail, "public/AGENTS.md") {
		t.Fatalf("the detail does not name the file that is theirs: %q", it.Detail)
	}
}

// mergeFor renders the robots.txt the plan would write for d, so a test can plant
// it verbatim.
func mergeFor(t *testing.T, d doc) string {
	t.Helper()
	files := maze.HonestFilesForApp(maze.HonestOptions{
		App: d.app.Name, License: testSettings().License, Contact: testSettings().Contact,
		CanonicalURL: testSettings().CanonicalURL, TrapPrefix: testSettings().TrapPrefix,
	})
	merged, _ := mergeRobots("", files["robots.txt"])
	return merged
}

// TestPlanJSONShape pins the names the UI reads. A rename here is a broken plan
// screen, and the TypeScript types in lib/api.ts are the other half of the
// contract.
func TestPlanJSONShape(t *testing.T) {
	pub, _ := newKey(t)
	p := planFor(t, viteDoc(t), nil, pub, nil)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got struct {
		Profile map[string]json.RawMessage   `json:"profile"`
		Items   []map[string]json.RawMessage `json:"items"`
		Trap    map[string]json.RawMessage   `json:"trap"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	assertKeys(t, "profile", got.Profile, []string{"framework", "desktop", "webRoot", "server", "serverFile", "deploy", "notes"})
	assertKeys(t, "trap", got.Trap, []string{"prefix", "published", "decoys", "rotation", "ignored"})
	if len(got.Items) != 3 {
		t.Fatalf("items = %d", len(got.Items))
	}
	for _, it := range got.Items {
		assertKeys(t, "item", it, []string{"id", "title", "why", "status", "detail", "files", "autofix"})
	}

	// Files is a list, never null: the UI maps over it.
	for _, it := range p.Items {
		if it.Files == nil {
			t.Fatalf("item %s has a null files list", it.ID)
		}
	}
	if p.Profile.Notes == nil {
		t.Fatal("profile has null notes")
	}
}

// assertKeys checks a JSON object's key set exactly.
func assertKeys(t *testing.T, what string, obj map[string]json.RawMessage, want []string) {
	t.Helper()
	got := make([]string, 0, len(obj))
	for k := range obj {
		got = append(got, k)
	}
	sort.Strings(got)
	want = append([]string(nil), want...)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s keys = %v, want %v", what, got, want)
	}
}

// TestCheckURLSPAIsNotPresent is the rule that keeps the URL answer honest: a
// single-page app answers every path with its own index.html, so a 200 with a
// body is not enough — an HTML answer means the file is not there.
func TestCheckURLSPAIsNotPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><body><div id=\"root\"></div></body></html>"))
	}))
	defer srv.Close()

	live := CheckURL(context.Background(), App{ID: 80, Kind: "url", URL: srv.URL}, srv.Client())
	if live.Status != StatusMissing {
		t.Fatalf("status = %q (%s), want missing", live.Status, live.Detail)
	}
	if len(live.Files) != 0 {
		t.Fatalf("files = %v, want none", live.Files)
	}
	if !strings.Contains(live.Detail, "the site answers this path with its app page, not a file") &&
		!strings.Contains(live.Detail, "app page, not a file") {
		t.Fatalf("detail = %q, want the app page named as the reason", live.Detail)
	}

	// The plan shows the same verdict: a URL app's M-honest is not present.
	pub, _ := newKey(t)
	plan, err := BuildPlan(context.Background(), App{ID: 81, Kind: "url", URL: srv.URL}, testSettings(), nil, pub, srv.Client())
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if got := item(t, plan, ItemHonest).Status; got != StatusMissing {
		t.Fatalf("M-honest on an SPA = %q, want missing", got)
	}
}

// TestBuildPlanCanariesFromStoredStatuses is the T-canaries item's status machine,
// from the statuses the last Tripwire check stored: a plan never builds, so it
// reports what was measured and never claims a mark ships.
func TestBuildPlanCanariesFromStoredStatuses(t *testing.T) {
	pub, _ := newKey(t)
	d := viteDoc(t)

	// Nothing generated yet: missing, and Sentinel can write it.
	p := planFor(t, d, nil, pub, nil)
	if got := item(t, p, ItemCanaries); got.Status != StatusMissing || !got.Autofix {
		t.Fatalf("T-canaries with no marks = %+v, want missing + autofix", got)
	}

	// Generated, never checked: missing, and the detail says nothing proved it.
	unchecked := canarySet()
	p = planFor(t, d, unchecked, pub, nil)
	if got := item(t, p, ItemCanaries); got.Status != StatusMissing || !strings.Contains(got.Detail, "of") {
		t.Fatalf("T-canaries unchecked = %+v, want missing with a count", got)
	}

	// Every mark shipped: applied.
	p = planFor(t, d, withStatus(unchecked, tripwire.StatusShipped), pub, nil)
	if got := item(t, p, ItemCanaries); got.Status != StatusApplied {
		t.Fatalf("T-canaries all shipped = %+v, want applied", got)
	}

	// Some shipped: partial, with the count of what is left.
	mixed := withStatus(unchecked, tripwire.StatusShipped)
	mixed[0].Status = tripwire.StatusInSource
	mixed[1].Status = tripwire.StatusMissing
	p = planFor(t, d, mixed, pub, nil)
	got := item(t, p, ItemCanaries)
	if got.Status != StatusPartial {
		t.Fatalf("T-canaries partly shipped = %+v, want partial", got)
	}
	if !strings.Contains(got.Detail, "2 of 4") {
		t.Errorf("detail = %q, want the shipped count", got.Detail)
	}

	// All in source, no build: still missing, and the detail names the check.
	p = planFor(t, d, withStatus(unchecked, tripwire.StatusInSource), pub, nil)
	if got := item(t, p, ItemCanaries); got.Status != StatusMissing || !strings.Contains(got.Detail, "Check") {
		t.Fatalf("T-canaries all in source = %+v, want missing naming the check", got)
	}
}
