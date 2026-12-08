package dragnet

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// ApplyOnBranch writes a fix onto a branch of its own, commits it there, and
// leaves the user on the branch they started on, so a patch they are unsure
// about never lands on top of the work they are doing.
//
// The tree has to be a git work tree and the files the fix touches have to be
// committed: a branch cut from HEAD would otherwise either carry someone
// else's half-finished edit into the commit or refuse the hunk mid-way. Other
// files may be dirty — fixing one finding should not demand a clean repo, and
// the commit names the files the patch touched so nothing else rides along.
//
// On any failure after the branch was cut, the patched files are put back, the
// original branch is checked out again and the branch is deleted: the caller
// gets an error, never a half-applied tree.
//
// from is the branch the user was on, which is what makes the review command
// ("git diff <from>..<branch>") exact without asking git again.
func ApplyOnBranch(root string, fx Fix) (branch, from string, err error) {
	abs, err := fixRoot(root)
	if err != nil {
		return "", "", err
	}
	if _, err := gitOut(abs, "rev-parse", "--show-toplevel"); err != nil {
		return "", "", fmt.Errorf("fix: %s is not inside a git work tree: %w", abs, err)
	}
	if err := refuseDirty(abs, fx); err != nil {
		return "", "", err
	}

	was, err := gitOut(abs, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", "", fmt.Errorf("fix: read current branch: %w", err)
	}
	if was == "HEAD" {
		// Detached HEAD has no branch to come back to, and the commit would be
		// the only thing holding the fix.
		return "", "", fmt.Errorf("fix: detached HEAD: check out a branch before applying a fix")
	}
	branch, err = freeBranch(abs, "sentinel/fix-"+strings.ToLower(fx.FindingID))
	if err != nil {
		return "", "", err
	}
	if _, err := gitOut(abs, "checkout", "-b", branch); err != nil {
		return "", "", fmt.Errorf("fix: create branch %s: %w", branch, err)
	}

	files := append([]string(nil), fx.Files...)
	// fail undoes everything done since the branch was cut, best effort, and
	// reports what could not be undone instead of hiding it.
	fail := func(cause error) (string, string, error) {
		var undo []string
		if err := restoreFiles(abs, files); err != nil {
			undo = append(undo, "restore files: "+err.Error())
		}
		if _, err := gitOut(abs, "checkout", was); err != nil {
			undo = append(undo, "checkout "+was+": "+err.Error())
		}
		if _, err := gitOut(abs, "branch", "-D", branch); err != nil {
			undo = append(undo, "delete "+branch+": "+err.Error())
		}
		if len(undo) > 0 {
			return "", "", fmt.Errorf("%w (cleanup stopped: %s)", cause, strings.Join(undo, "; "))
		}
		return "", "", cause
	}

	if err := Apply(abs, fx); err != nil {
		return fail(err)
	}

	msg := "sentinel: " + fx.FindingID
	if title := strings.TrimSpace(fx.Title); title != "" {
		msg = "sentinel: " + title
	}
	// Stage first: a commit pathspec does not pick up a file the patch created.
	// The files are clean on the original branch, so only the patch is staged,
	// and hooks run as they would for any other commit (no --no-verify).
	if _, err := gitOut(abs, append([]string{"add", "--"}, files...)...); err != nil {
		return fail(fmt.Errorf("fix: stage %s: %w", strings.Join(files, ", "), err))
	}
	if _, err := gitOut(abs, append([]string{"commit", "-m", msg, "--"}, files...)...); err != nil {
		return fail(fmt.Errorf("fix: commit on %s: %w", branch, err))
	}
	if _, err := gitOut(abs, "checkout", was); err != nil {
		return fail(fmt.Errorf("fix: return to %s: %w", was, err))
	}
	return branch, was, nil
}

// restoreFiles puts the files a patch touched back the way HEAD has them. A
// file the patch created is not in HEAD, so it is removed instead. Anything
// staged for the commit that failed is unstaged first, or the index would keep
// the patch alive after the file is gone.
//
// HEAD is read relative to root (`HEAD:./rel`), never to the repository top: a
// folder below the top would otherwise look untracked and its tracked files
// would be deleted rather than restored.
func restoreFiles(root string, files []string) error {
	if len(files) == 0 {
		return nil
	}
	_, _ = gitOut(root, append([]string{"reset", "--quiet", "--"}, files...)...)
	for _, rel := range files {
		if !inHead(root, rel) {
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil && !os.IsNotExist(err) {
				return err
			}
			continue
		}
		if _, err := gitOut(root, "checkout", "HEAD", "--", rel); err != nil {
			return err
		}
	}
	return nil
}

// inHead reports whether rel exists in HEAD as seen from root.
func inHead(root, rel string) bool {
	if _, err := gitOut(root, "cat-file", "-e", "HEAD:./"+rel); err == nil {
		return true
	}
	top, err := gitOut(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return false
	}
	abs := filepath.Join(root, filepath.FromSlash(rel))
	fromTop, err := filepath.Rel(top, abs)
	if err != nil {
		return false
	}
	_, err = gitOut(root, "cat-file", "-e", "HEAD:"+filepath.ToSlash(fromTop))
	return err == nil
}

// refuseDirty fails when any file the fix would rewrite has changes that are
// not in HEAD. Paths are root-relative, which git resolves against the working
// directory it runs in.
func refuseDirty(root string, fx Fix) error {
	dirty, err := dirtyFiles(root, fx.Files)
	if err != nil {
		return err
	}
	if len(dirty) > 0 {
		return fmt.Errorf("fix: refusing to branch: uncommitted changes to %s", strings.Join(dirty, ", "))
	}
	return nil
}

// dirtyFiles lists the files among files that have changes not in HEAD: the
// rule refuseDirty enforces, for callers that skip a fix instead of failing.
func dirtyFiles(root string, files []string) ([]string, error) {
	if len(files) == 0 {
		return nil, nil
	}
	args := append([]string{"status", "--porcelain", "--untracked-files=normal", "--"}, files...)
	out, err := gitOut(root, args...)
	if err != nil {
		return nil, fmt.Errorf("fix: check the tree: %w", err)
	}
	var dirty []string
	for _, line := range strings.Split(out, "\n") {
		if len(line) < 4 {
			continue
		}
		// Porcelain v1: two status columns, a space, then the path.
		dirty = append(dirty, strings.Trim(strings.TrimSpace(line[3:]), `"`))
	}
	return dirty, nil
}

// freeBranch returns base, or base-2, base-3… when an earlier branch already
// has that name. A branch that exists means the user already ran this fix.
func freeBranch(root, base string) (string, error) {
	for n := 1; n < 100; n++ {
		name := base
		if n > 1 {
			name = base + "-" + strconv.Itoa(n)
		}
		if _, err := gitOut(root, "rev-parse", "--verify", "--quiet", "refs/heads/"+name); err != nil {
			return name, nil
		}
	}
	return "", fmt.Errorf("fix: no free branch name for %s", base)
}

// gitOut runs git in dir and returns its trimmed stdout. Stderr goes into the
// error so a refusal says what git said, not just the exit code.
func gitOut(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return strings.TrimSpace(string(out)), nil
}
