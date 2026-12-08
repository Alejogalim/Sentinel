package dragnet

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// maxFixRounds bounds the rescans of ApplyAllAutofix, so a folder whose fixes
// keep changing cannot loop forever.
const maxFixRounds = 20

// AppliedFix is one automatic fix ApplyAllAutofix wrote.
type AppliedFix struct {
	FindingID string `json:"findingId"`
	Title     string `json:"title"`
	Path      string `json:"path"`
}

// ApplyAllOutcome is what ApplyAllAutofix did. From is the branch the user was
// on in branch mode; Branch is the fix branch, empty when nothing was committed.
type ApplyAllOutcome struct {
	Applied []AppliedFix
	Branch  string
	From    string
}

// ApplyAllAutofix applies the automatic fixes of the folder at root, one per
// rescan, until a rescan offers none that applies. Findings in dismissed are
// left alone, and each fix is tried once.
//
// With branch set, every fix is committed on its own, on a fresh branch cut
// right before the first one, and the user is left on that branch so the rescan
// sees the fixes. A fix whose files have uncommitted changes is skipped, not
// refused. If nothing was committed, the branch is removed again and the user
// goes back to where they were. Without branch, the fixes are written into the
// working tree.
func ApplyAllAutofix(root string, branch bool, dismissed map[string]bool) (ApplyAllOutcome, error) {
	var out ApplyAllOutcome
	abs, err := fixRoot(root)
	if err != nil {
		return out, err
	}
	if branch {
		if _, err := gitOut(abs, "rev-parse", "--show-toplevel"); err != nil {
			return out, fmt.Errorf("fix all: %s is not inside a git work tree: %w", abs, err)
		}
		from, err := gitOut(abs, "rev-parse", "--abbrev-ref", "HEAD")
		if err != nil {
			return out, fmt.Errorf("fix all: read current branch: %w", err)
		}
		if from == "HEAD" {
			return out, fmt.Errorf("fix all: detached HEAD: check out a branch before applying fixes")
		}
		out.From = from
	}

	tried := map[string]bool{}
	for range maxFixRounds {
		rep, err := ScanFolder(context.Background(), abs)
		if err != nil {
			return out, err
		}
		fixes, err := Suggest(abs, ApplyDismissals(rep, dismissed))
		if err != nil {
			return out, err
		}
		applied, err := applyNext(abs, fixes, tried, branch, &out)
		if err != nil {
			return out, err
		}
		if !applied {
			break
		}
	}

	if branch && out.Branch != "" && len(out.Applied) == 0 {
		if _, err := gitOut(abs, "checkout", out.From); err != nil {
			return out, fmt.Errorf("fix all: return to %s: %w", out.From, err)
		}
		if _, err := gitOut(abs, "branch", "-D", out.Branch); err != nil {
			return out, fmt.Errorf("fix all: delete %s: %w", out.Branch, err)
		}
		out.Branch = ""
	}
	return out, nil
}

// applyNext applies the first fix of the list that was not tried yet and that
// applies cleanly. It reports whether it applied one.
func applyNext(abs string, fixes []Fix, tried map[string]bool, branch bool, out *ApplyAllOutcome) (bool, error) {
	for _, fx := range fixes {
		key := fx.Kind + "\x00" + fx.Path + "\x00" + fx.Diff
		if tried[key] {
			continue
		}
		tried[key] = true
		if branch {
			if refuseDirty(abs, fx) != nil {
				continue
			}
			if out.Branch == "" {
				if err := startFixBranch(abs, out); err != nil {
					return false, err
				}
			}
		}
		if Apply(abs, fx) != nil {
			continue
		}
		if branch {
			if err := commitFix(abs, fx); err != nil {
				if rerr := restoreFiles(abs, fx.Files); rerr != nil {
					return false, fmt.Errorf("%w (restore %s: %v)", err, fx.Path, rerr)
				}
				continue
			}
		}
		out.Applied = append(out.Applied, AppliedFix{FindingID: fx.FindingID, Title: fx.Title, Path: fx.Path})
		return true, nil
	}
	return false, nil
}

// startFixBranch cuts the fix branch from the branch the user is on.
func startFixBranch(abs string, out *ApplyAllOutcome) error {
	name, err := freeBranch(abs, "sentinel/fix-all-"+time.Now().UTC().Format("20060102-150405"))
	if err != nil {
		return err
	}
	if _, err := gitOut(abs, "checkout", "-b", name); err != nil {
		return fmt.Errorf("fix all: create branch %s: %w", name, err)
	}
	out.Branch = name
	return nil
}

// commitFix commits the files one fix wrote, the same way ApplyOnBranch does:
// the files are staged by name, and hooks run as for any other commit.
func commitFix(abs string, fx Fix) error {
	msg := "sentinel: " + fx.FindingID
	if title := strings.TrimSpace(fx.Title); title != "" {
		msg = "sentinel: " + title
	}
	if _, err := gitOut(abs, append([]string{"add", "--"}, fx.Files...)...); err != nil {
		return fmt.Errorf("fix all: stage %s: %w", fx.Path, err)
	}
	if _, err := gitOut(abs, append([]string{"commit", "-m", msg, "--"}, fx.Files...)...); err != nil {
		return fmt.Errorf("fix all: commit %s: %w", fx.Path, err)
	}
	return nil
}
