package dragnet

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mkRepo copies a demo app into a throwaway git repo so branch tests never
// touch the real one.
func mkRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	src := filepath.Join("..", "..", "demo", "studyforge")
	for _, f := range []string{"vite.config.ts", "src/config.ts"} {
		body, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Skipf("fixture missing: %v", err)
		}
		dst := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "test"},
		{"add", "."},
		{"commit", "-qm", "fixture"},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v %s", strings.Join(args, " "), err, out)
		}
	}
	return dir
}

func currentBranch(t *testing.T, dir string) string {
	t.Helper()
	out, err := gitOutput(dir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

func TestApplyOnBranch(t *testing.T) {
	dir := mkRepo(t)
	rep, err := ScanFolder(context.Background(), dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	fixes, err := Suggest(dir, rep)
	if err != nil || len(fixes) == 0 {
		t.Fatalf("no fixes: %v (findings %d)", err, len(rep.Findings))
	}

	before := currentBranch(t, dir)
	branch, err := ApplyOnBranch(dir, fixes[0])
	if err != nil {
		t.Fatalf("apply on branch: %v", err)
	}
	if !strings.HasPrefix(branch, "sentinel/fix-") {
		t.Errorf("branch %q is not namespaced", branch)
	}
	if got := currentBranch(t, dir); got != branch {
		t.Errorf("now on %q, want %q", got, branch)
	}
	if status, _ := gitOutput(dir, "status", "--porcelain"); strings.TrimSpace(status) == "" {
		t.Errorf("expected the fix to produce a change on the new branch")
	}
	if _, err := gitOutput(dir, "rev-parse", "--verify", before); err != nil {
		t.Errorf("original branch %q disappeared: %v", before, err)
	}
	t.Logf("branched %s -> %s (%d fixes available)", before, branch, len(fixes))
}

func TestApplyOnBranchRefusesDirtyTree(t *testing.T) {
	dir := mkRepo(t)
	rep, err := ScanFolder(context.Background(), dir)
	if err != nil || len(rep.Findings) == 0 {
		t.Fatalf("scan: %v", err)
	}
	fixes, err := Suggest(dir, rep)
	if err != nil || len(fixes) == 0 {
		t.Skip("no fixes to apply")
	}
	if err := os.WriteFile(filepath.Join(dir, "scratch.txt"), []byte("dirty"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := currentBranch(t, dir)
	if _, err := ApplyOnBranch(dir, fixes[0]); err == nil {
		t.Fatal("expected a refusal on a dirty tree")
	}
	if got := currentBranch(t, dir); got != before {
		t.Errorf("branch changed to %q on a refusal", got)
	}
}

func TestApplyOnBranchOutsideGit(t *testing.T) {
	dir := t.TempDir() // no git init
	if _, err := ApplyOnBranch(dir, Fix{Kind: "sourcemap", Path: "x"}); err == nil {
		t.Fatal("expected an error outside a git repo")
	}
}
