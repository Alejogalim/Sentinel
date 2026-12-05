package dragnet

import (
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ApplyOnBranch applies a fix on a fresh git branch, so the user's working tree
// on the current branch is untouched until they choose to merge it. This is the
// "simple mode" promise: a fix you can throw away with one command.
//
// The returned branch name is what the UI shows. If the patch fails, the
// original branch is restored and the new branch is deleted, so a failed apply
// leaves no trace.
func ApplyOnBranch(root string, fx Fix) (string, error) {
	repo, err := gitOutput(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("not a git repository: %w", err)
	}
	repo = strings.TrimSpace(repo)

	original, err := gitOutput(repo, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", fmt.Errorf("read current branch: %w", err)
	}
	original = strings.TrimSpace(original)
	if original == "HEAD" {
		return "", fmt.Errorf("detached HEAD: check out a branch first")
	}

	// A dirty tree is fine for a new branch, but a patch on top of someone's
	// uncommitted work is not something to do silently.
	if status, err := gitOutput(repo, "status", "--porcelain"); err == nil && strings.TrimSpace(status) != "" {
		return "", fmt.Errorf("working tree has uncommitted changes: commit or stash them first")
	}

	branch := fmt.Sprintf("sentinel/fix-%s-%s", fx.Kind, time.Now().UTC().Format("20060102-150405"))
	if _, err := gitOutput(repo, "checkout", "-b", branch); err != nil {
		return "", fmt.Errorf("create branch %s: %w", branch, err)
	}

	if err := Apply(root, fx); err != nil {
		// Undo the branch so the failure is invisible to the user.
		_, _ = gitOutput(repo, "checkout", original)
		_, _ = gitOutput(repo, "branch", "-D", branch)
		return "", err
	}
	return branch, nil
}

func gitOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
