package dragnet

import (
	"path/filepath"
	"strings"
	"testing"
)

// fixAllRepo is the gitRepo fixture plus a second file with a console.log, so a
// run has two debug fixes to apply, one per file.
func fixAllRepo(t *testing.T) string {
	t.Helper()
	dir := gitRepo(t)
	write(t, filepath.Join(dir, "b.ts"), "export const n = 1\nconsole.log(\"b\")\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "--quiet", "-m", "second file")
	return dir
}

func TestApplyAllAutofixCommitsEachFixOnBranch(t *testing.T) {
	dir := fixAllRepo(t)

	out, err := ApplyAllAutofix(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Applied) != 2 {
		t.Fatalf("applied %+v, want the two console.log fixes", out.Applied)
	}
	if out.From != "main" || !strings.HasPrefix(out.Branch, "sentinel/fix-all-") {
		t.Fatalf("from %q, branch %q", out.From, out.Branch)
	}
	if now := git(t, dir, "rev-parse", "--abbrev-ref", "HEAD"); now != out.Branch {
		t.Errorf("on %s, want the fix branch %s", now, out.Branch)
	}
	if n := git(t, dir, "rev-list", "--count", "main.."+out.Branch); n != "2" {
		t.Errorf("fix branch has %s commits over main, want 2", n)
	}
	if n := git(t, dir, "rev-list", "--count", out.Branch+"..main"); n != "0" {
		t.Errorf("main is not an ancestor of the fix branch: %s commits differ", n)
	}
	if fixes := suggest(t, dir, scan(t, dir)); len(fixes) != 0 {
		t.Errorf("rescan still offers %d fixes after the run", len(fixes))
	}
}

func TestApplyAllAutofixSkipsDismissed(t *testing.T) {
	dir := fixAllRepo(t)
	rep := scan(t, dir)
	var appID string
	for _, f := range rep.Findings {
		if f.Location.File == "app.ts" {
			appID = f.ID
		}
	}
	if appID == "" {
		t.Fatal("no finding for app.ts")
	}
	var fp string
	for _, f := range rep.Findings {
		if f.ID == appID {
			fp = Fingerprint(f)
		}
	}

	out, err := ApplyAllAutofix(dir, false, map[string]bool{fp: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Applied) != 1 || out.Applied[0].Path != "b.ts" {
		t.Fatalf("applied %+v, want only b.ts", out.Applied)
	}
	if !strings.Contains(readFile(t, filepath.Join(dir, "app.ts")), "console.log") {
		t.Errorf("dismissed finding was fixed anyway")
	}
}

func TestApplyAllAutofixLeavesNothingWhenFilesAreDirty(t *testing.T) {
	dir := fixAllRepo(t)
	write(t, filepath.Join(dir, "app.ts"), "// wip\n"+readFile(t, filepath.Join(dir, "app.ts")))
	write(t, filepath.Join(dir, "b.ts"), "// wip\n"+readFile(t, filepath.Join(dir, "b.ts")))

	out, err := ApplyAllAutofix(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Applied) != 0 || out.Branch != "" {
		t.Fatalf("applied %+v on branch %q, want nothing", out.Applied, out.Branch)
	}
	if now := git(t, dir, "rev-parse", "--abbrev-ref", "HEAD"); now != "main" {
		t.Errorf("on %s after an empty run, want main", now)
	}
	if branches := git(t, dir, "branch", "--list", "sentinel/fix-all-*"); branches != "" {
		t.Errorf("empty run left branches behind: %s", branches)
	}
}
