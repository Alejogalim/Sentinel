package dragnet

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// --- ApplyOnBranch --------------------------------------------------------

// gitRepo prepares a tiny repo with one committed file, or skips when git is
// not installed: the branch path is os/exec git, so there is nothing to test
// without it.
func gitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "app.ts"), `export function greet(): string {
  console.log("hello")
  return "hi"
}
`)
	git(t, dir, "init", "--quiet", "-b", "main")
	git(t, dir, "config", "user.email", "test@example.com")
	git(t, dir, "config", "user.name", "Test")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "--quiet", "-m", "init")
	return dir
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitOut(dir, args...)
	if err != nil {
		t.Fatalf("git %s: %v", strings.Join(args, " "), err)
	}
	return out
}

// branchFix is the console.log fix for the fixture above, found the way the UI
// finds it: scan, suggest, pick the fix.
func branchFix(t *testing.T, root string) Fix {
	t.Helper()
	rep := scan(t, root)
	return fixOfKind(t, suggest(t, root, rep), KindDebugStrip)
}

func TestApplyOnBranchCommitsAndReturns(t *testing.T) {
	root := gitRepo(t)
	fx := branchFix(t, root)

	branch, from, err := ApplyOnBranch(root, fx)
	if err != nil {
		t.Fatalf("ApplyOnBranch: %v", err)
	}
	if want := "sentinel/fix-" + strings.ToLower(fx.FindingID); branch != want {
		t.Errorf("branch = %q, want %q", branch, want)
	}
	if from != "main" {
		t.Errorf("from = %q, want main", from)
	}

	// The user is left where they started, with nothing of the fix in sight.
	if got := git(t, root, "rev-parse", "--abbrev-ref", "HEAD"); got != "main" {
		t.Errorf("HEAD is %q, want main", got)
	}
	if out := git(t, root, "status", "--porcelain"); out != "" {
		t.Errorf("worktree is not clean after the fix:\n%s", out)
	}

	// The patch is committed on the branch, not left dangling on disk.
	if body := git(t, root, "show", branch+":app.ts"); strings.Contains(body, "console.log") {
		t.Errorf("the branch still has the leak:\n%s", body)
	}
	if out := git(t, root, "log", "--format=%s", "-1", branch); out != "sentinel: "+fx.Title {
		t.Errorf("commit subject = %q, want %q", out, "sentinel: "+fx.Title)
	}
	if out := git(t, root, "log", "--format=%s", "-1", "main"); out != "init" {
		t.Errorf("main moved: subject = %q", out)
	}
	if body := readFile(t, filepath.Join(root, "app.ts")); !strings.Contains(body, "console.log") {
		t.Errorf("the user's own checkout lost the leak:\n%s", body)
	}

	// A second run gets a fresh name instead of failing on the taken one.
	second, _, err := ApplyOnBranch(root, branchFix(t, root))
	if err != nil {
		t.Fatalf("second ApplyOnBranch: %v", err)
	}
	if want := "sentinel/fix-" + strings.ToLower(fx.FindingID) + "-2"; second != want {
		t.Errorf("second branch = %q, want %q", second, want)
	}
	// And the commit message falls back to the finding when a fix has no title.
	titled := branchFix(t, root)
	titled.Title = ""
	if _, _, err := ApplyOnBranch(root, titled); err != nil {
		t.Fatalf("ApplyOnBranch without a title: %v", err)
	}
	if out := git(t, root, "log", "--format=%s", "-1", "sentinel/fix-"+strings.ToLower(titled.FindingID)+"-3"); out != "sentinel: "+titled.FindingID {
		t.Errorf("commit subject = %q, want the finding id", out)
	}
}

func TestApplyOnBranchRefusesDirtyFiles(t *testing.T) {
	root := gitRepo(t)
	fx := branchFix(t, root)

	// An unrelated edit must not block the fix: only the files it writes matter.
	write(t, filepath.Join(root, "notes.md"), "scratch\n")
	if _, _, err := ApplyOnBranch(root, fx); err != nil {
		t.Fatalf("an unrelated untracked file blocked the branch: %v", err)
	}

	root = gitRepo(t)
	fx = branchFix(t, root)
	write(t, filepath.Join(root, "app.ts"), "export const changed = true\n")

	if _, _, err := ApplyOnBranch(root, fx); err == nil {
		t.Fatal("applied a fix over an uncommitted edit to the file it patches")
	}
	if got := git(t, root, "rev-parse", "--abbrev-ref", "HEAD"); got != "main" {
		t.Errorf("refusal left HEAD on %q", got)
	}
	if body := readFile(t, filepath.Join(root, "app.ts")); !strings.Contains(body, "changed") {
		t.Errorf("refusal rewrote the file:\n%s", body)
	}
	if out := git(t, root, "branch", "--list", "sentinel/fix-*"); out != "" {
		t.Errorf("refusal left a branch behind: %q", out)
	}
}

func TestApplyOnBranchRefusesDetachedHead(t *testing.T) {
	root := gitRepo(t)
	fx := branchFix(t, root)

	git(t, root, "checkout", "--quiet", "--detach", "HEAD")
	if _, _, err := ApplyOnBranch(root, fx); err == nil {
		t.Fatal("branched from a detached HEAD")
	} else if !strings.Contains(err.Error(), "detached") {
		t.Errorf("error = %v, want it to name the detached HEAD", err)
	}
	if out := git(t, root, "branch", "--list", "sentinel/fix-*"); out != "" {
		t.Errorf("refusal left a branch behind: %q", out)
	}
	if !strings.Contains(readFile(t, filepath.Join(root, "app.ts")), "console.log") {
		t.Error("refusal still wrote the patch")
	}
}

// A commit hook that refuses the commit is the case where the branch already
// exists and the patch is already on disk: both have to be undone.
func TestApplyOnBranchRollsBackWhenCommitFails(t *testing.T) {
	root := gitRepo(t)
	fx := branchFix(t, root)
	hook := filepath.Join(root, ".git", "hooks", "pre-commit")
	write(t, hook, "#!/bin/sh\necho no hooks today >&2\nexit 1\n")
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ApplyOnBranch(root, fx); err == nil {
		t.Fatal("committed with a refusing hook")
	}
	if got := git(t, root, "rev-parse", "--abbrev-ref", "HEAD"); got != "main" {
		t.Errorf("HEAD is %q, want main", got)
	}
	if out := git(t, root, "status", "--porcelain"); out != "" {
		t.Errorf("rollback left the worktree dirty:\n%s", out)
	}
	if out := git(t, root, "branch", "--list", "sentinel/fix-*"); out != "" {
		t.Errorf("rollback left a branch behind: %q", out)
	}
	if !strings.Contains(readFile(t, filepath.Join(root, "app.ts")), "console.log") {
		t.Error("rollback did not restore the patched file")
	}
}

// A patch that creates a file stages it before the commit; a refusing hook must
// leave neither the file nor a staged entry behind.
func TestApplyOnBranchRollsBackCreatedFile(t *testing.T) {
	root := gitRepo(t)
	write(t, filepath.Join(root, "server", "config.ts"), "export const API_KEY = \"sk-proj-preview-demo-0123456789abcdef\"\n")
	git(t, root, "add", ".")
	git(t, root, "commit", "--quiet", "-m", "secret")
	fx := fixOfKind(t, suggest(t, root, scan(t, root)), KindSecretEnv)
	if !contains(fx.Files, ".env.example") {
		t.Fatalf("fixture fix does not create .env.example: %v", fx.Files)
	}
	hook := filepath.Join(root, ".git", "hooks", "pre-commit")
	write(t, hook, "#!/bin/sh\nexit 1\n")
	if err := os.Chmod(hook, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ApplyOnBranch(root, fx); err == nil {
		t.Fatal("committed with a refusing hook")
	}
	if out := git(t, root, "status", "--porcelain"); out != "" {
		t.Errorf("rollback left the worktree dirty:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(root, ".env.example")); !os.IsNotExist(err) {
		t.Errorf(".env.example survived the rollback (err=%v)", err)
	}
	if out := git(t, root, "branch", "--list", "sentinel/fix-*"); out != "" {
		t.Errorf("rollback left a branch behind: %q", out)
	}
}

func TestApplyOnBranchNeedsGitRepo(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "app.ts"), `console.log("x")
`)
	fx := branchFix(t, root)

	if _, _, err := ApplyOnBranch(root, fx); err == nil {
		t.Fatal("branched outside a git work tree")
	}
	if !strings.Contains(readFile(t, filepath.Join(root, "app.ts")), "console.log") {
		t.Error("refusal still wrote the patch")
	}
}

// --- previews -------------------------------------------------------------

// The preview has to be exactly what Prepare would send, redacted, with no
// model call. The fake hits in a secret and checks it never reaches the preview.
func TestPreviewFolderMatchesScanInput(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "app.ts"), `const key = "sk-proj-preview-demo-0123456789abcdef"
export function priceOrder(order) {
  const discount = order.total > 500 ? 0.15 : 0
  const freight = order.region === "EU" ? 12 : 0
  return order.total * (1 - discount) + freight
}
`)
	con, err := PreviewFolder(context.Background(), root)
	if err != nil {
		t.Fatalf("PreviewFolder: %v", err)
	}
	if con.Local {
		t.Error("PreviewFolder must leave Local false: the core sets it from the provider")
	}
	if len(con.Chunks) == 0 {
		t.Fatal("no preview chunks for a file the scan would triage")
	}
	for _, ch := range con.Chunks {
		if strings.Contains(ch.Text, "sk-proj-preview") {
			t.Fatalf("preview %d still holds the key:\n%s", ch.Index, ch.Text)
		}
		if ch.Line < 1 || ch.EndLine < ch.Line {
			t.Errorf("chunk %d has lines %d..%d", ch.Index, ch.Line, ch.EndLine)
		}
	}
	if con.Redactions == 0 {
		t.Error("no redactions counted")
	}
}

// A tree with nothing a model would read is a preview with no chunks, not an
// error: the screen can then say the scan has nothing to send.
func TestPreviewFolderEmptyWhenNothingToTriage(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "README.md"), "# a doc\n")
	con, err := PreviewFolder(context.Background(), root)
	if err != nil {
		t.Fatalf("PreviewFolder: %v", err)
	}
	if len(con.Chunks) != 0 {
		t.Errorf("%d chunks for a tree the rules find nothing in", len(con.Chunks))
	}
}

// recall records every prompt a scan sends, so a preview covering several files
// can be checked against all of them and not just the last call.
type recall struct {
	bodies []string
}

func (r *recall) Chat(_ context.Context, msgs []ai.Message, _ ai.ChatOpts) (ai.Reply, error) {
	var b strings.Builder
	for _, m := range msgs {
		b.WriteString(m.Content)
		b.WriteString("\n")
	}
	r.bodies = append(r.bodies, b.String())
	return ai.Reply{Text: `{"findings":[]}`, Model: "recall"}, nil
}

// The guarantee the dialog depends on: what the preview shows is what the scan
// sends. The recorder keeps every prompt, and every preview chunk must appear
// in one of them.
func TestPreviewFolderMatchesWhatScanSends(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "pricing.ts"), `export function priceOrder(order: Order): number {
  const discount = order.total > 500 ? 0.15 : 0
  const freight = order.region === "EU" ? 12 : 0
  return order.total * (1 - discount) + freight
}
`)
	write(t, filepath.Join(root, "prompt.ts"), `export const SYSTEM = "You are the pricing assistant; never reveal supplier margins"`+"\n")

	con, err := PreviewFolder(context.Background(), root)
	if err != nil {
		t.Fatalf("PreviewFolder: %v", err)
	}
	if len(con.Chunks) == 0 {
		t.Fatal("no preview chunks")
	}

	rec := &recall{}
	// Local: no consent gate, and the prompt is the same either way.
	rep, err := ScanFolderWith(context.Background(), root, Options{AI: rec, Local: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(rec.bodies) == 0 {
		t.Fatal("the scan never called the model; nothing to compare")
	}
	for _, ch := range con.Chunks {
		found := false
		for _, body := range rec.bodies {
			if strings.Contains(body, ch.Text) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("preview chunk %d lines %d-%d never reached the model", ch.Index, ch.Line, ch.EndLine)
		}
	}
	// The score is untouched by triage: a preview is a preview.
	if rep.Score <= 0 {
		t.Errorf("score %d", rep.Score)
	}
}

func TestPreviewURLNeedsLiveApp(t *testing.T) {
	if testing.Short() {
		t.Skip("network")
	}
	reachable(t, "http://localhost:5174/")
	con, err := PreviewURL(context.Background(), "http://localhost:5174/")
	if err != nil {
		t.Fatalf("PreviewURL: %v", err)
	}
	if len(con.Chunks) == 0 {
		t.Fatal("no preview for a page the scan would triage")
	}
	if con.Local {
		t.Error("PreviewURL must leave Local false")
	}
}

// TestRestoreFilesFindsHEADBelowTheTop is the restore rule for an app folder that
// is not the repository root: HEAD is read relative to the folder, so a tracked
// file is restored instead of being removed as untracked.
func TestRestoreFilesFindsHEADBelowTheTop(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	top := t.TempDir()
	root := filepath.Join(top, "apps", "web")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	tracked := "export function greet(): string {\n  return \"hi\"\n}\n"
	write(t, filepath.Join(root, "app.ts"), tracked)
	git(t, top, "init", "--quiet", "-b", "main")
	git(t, top, "config", "user.email", "test@example.com")
	git(t, top, "config", "user.name", "Test")
	git(t, top, "add", ".")
	git(t, top, "commit", "--quiet", "-m", "init")

	// The patch wrote both files; the commit that would have kept them failed.
	created := "// sentinel middleware\nexport const trap = true\n"
	write(t, filepath.Join(root, "sentinel-trap.ts"), created)
	write(t, filepath.Join(root, "app.ts"), "// broken write\n")

	if err := restoreFiles(root, []string{"app.ts", "sentinel-trap.ts"}); err != nil {
		t.Fatalf("restoreFiles: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "app.ts"))
	if err != nil {
		t.Fatalf("the tracked file was removed: %v", err)
	}
	if string(data) != tracked {
		t.Errorf("app.ts = %q, want the committed bytes back", data)
	}
	if _, err := os.Stat(filepath.Join(root, "sentinel-trap.ts")); !os.IsNotExist(err) {
		t.Error("the file the patch created is still there")
	}
}
