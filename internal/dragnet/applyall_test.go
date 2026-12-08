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

	out, err := ApplyAllAutofix(dir, false, map[string]Dismissal{fp: {Kind: DismissFalsePositive}})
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

func TestApplyAllAutofixSkipsDirtyFixesAndAppliesTheRest(t *testing.T) {
	dir := fixAllRepo(t)
	write(t, filepath.Join(dir, "app.ts"), "// wip\n"+readFile(t, filepath.Join(dir, "app.ts")))

	out, err := ApplyAllAutofix(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Applied) != 1 || out.Applied[0].Path != "b.ts" {
		t.Fatalf("applied %+v, want only b.ts", out.Applied)
	}
	if len(out.Skipped) != 1 || out.Skipped[0].Path != "app.ts" || out.Skipped[0].Reason != reasonDirty {
		t.Fatalf("skipped %+v, want app.ts with the uncommitted-changes reason", out.Skipped)
	}
	if out.Mode != ModeBranch || out.Branch == "" {
		t.Fatalf("mode %q branch %q, want a fix branch", out.Mode, out.Branch)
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
	if len(out.Applied) != 0 || out.Branch != "" || len(out.Skipped) != 2 {
		t.Fatalf("applied %+v skipped %+v on branch %q, want nothing applied", out.Applied, out.Skipped, out.Branch)
	}
	if now := git(t, dir, "rev-parse", "--abbrev-ref", "HEAD"); now != "main" {
		t.Errorf("on %s after an empty run, want main", now)
	}
	if branches := git(t, dir, "branch", "--list", "sentinel/fix-all-*"); branches != "" {
		t.Errorf("empty run left branches behind: %s", branches)
	}
}

func TestApplyAllAutofixWritesInPlaceOutsideGit(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "app.ts"), "export const n = 1\nconsole.log(\"a\")\n")

	out, err := ApplyAllAutofix(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Mode != ModeInPlace || out.ModeReason != reasonNotRepo || out.Branch != "" {
		t.Fatalf("mode %q reason %q branch %q, want in place outside git", out.Mode, out.ModeReason, out.Branch)
	}
	if len(out.Applied) != 1 {
		t.Fatalf("applied %+v, want the console.log fix", out.Applied)
	}
	if strings.Contains(readFile(t, filepath.Join(dir, "app.ts")), "console.log") {
		t.Errorf("fix was not written in place")
	}
}

func TestApplyAllAutofixWritesInPlaceWhenHeadIsDetached(t *testing.T) {
	dir := fixAllRepo(t)
	git(t, dir, "checkout", "--quiet", "--detach")

	out, err := ApplyAllAutofix(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Mode != ModeInPlace || out.ModeReason != reasonDetached || out.Branch != "" {
		t.Fatalf("mode %q reason %q branch %q, want in place on detached HEAD", out.Mode, out.ModeReason, out.Branch)
	}
	if len(out.Applied) != 2 {
		t.Fatalf("applied %+v, want both fixes", out.Applied)
	}
}

func TestApplyAllAutofixWritesInPlaceWithoutCommits(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "--quiet")
	write(t, filepath.Join(dir, "app.ts"), "export const n = 1\nconsole.log(\"a\")\n")

	out, err := ApplyAllAutofix(dir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Mode != ModeInPlace || out.ModeReason != reasonNoCommits || out.Branch != "" {
		t.Fatalf("mode %q reason %q branch %q, want in place before the first commit", out.Mode, out.ModeReason, out.Branch)
	}
	if len(out.Applied) != 1 {
		t.Fatalf("applied %+v, want the console.log fix", out.Applied)
	}
}

func TestPlanAllAutofixListsBlockedFixesWithoutWriting(t *testing.T) {
	dir := fixAllRepo(t)
	write(t, filepath.Join(dir, "app.ts"), "// wip\n"+readFile(t, filepath.Join(dir, "app.ts")))
	before := readFile(t, filepath.Join(dir, "app.ts"))

	plan, err := PlanAllAutofix(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mode != ModeBranch || len(plan.Fixes) != 2 {
		t.Fatalf("mode %q fixes %d, want branch mode with both fixes", plan.Mode, len(plan.Fixes))
	}
	if len(plan.Blocked) != 1 || plan.Blocked[0].Path != "app.ts" || plan.Blocked[0].Reason != reasonDirty {
		t.Fatalf("blocked %+v, want app.ts with the uncommitted-changes reason", plan.Blocked)
	}
	if readFile(t, filepath.Join(dir, "app.ts")) != before {
		t.Errorf("plan changed a file on disk")
	}
	if branches := git(t, dir, "branch", "--list", "sentinel/fix-all-*"); branches != "" {
		t.Errorf("plan created branches: %s", branches)
	}
}

// "Fix N automatically" counts the findings flagged Autofix, so it applies exactly
// those: a logic finding's move_to_server fix is a two-step move that an agent or a
// person finishes, and must not be written from apply-all.
func TestApplyAllAutofixNeverMovesLogic(t *testing.T) {
	root := copyDemoTree(t, filepath.Join("..", "..", "demo", "studyforge"))
	out, err := ApplyAllAutofix(root, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Applied) == 0 {
		t.Fatal("apply-all applied nothing on StudyForge")
	}
	for _, a := range out.Applied {
		if strings.HasSuffix(a.Title, "/api/logic/scheduler") || strings.Contains(a.Title, "Move ") {
			t.Errorf("apply-all wrote a logic move: %+v", a)
		}
	}
}
