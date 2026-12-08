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

// Where a fix run writes. Branch mode commits each fix on its own branch; in
// place mode writes the fixes into the working tree.
const (
	ModeBranch  = "branch"
	ModeInPlace = "in_place"
)

// Why a requested branch run wrote in place, or why a fix was skipped.
const (
	reasonNotRepo   = "this folder is not a git repository"
	reasonDetached  = "HEAD is detached"
	reasonNoCommits = "the repository has no commits yet"
	reasonDirty     = "has uncommitted changes: commit or stash them first"
)

// AppliedFix is one automatic fix ApplyAllAutofix wrote.
type AppliedFix struct {
	FindingID string `json:"findingId"`
	Title     string `json:"title"`
	Path      string `json:"path"`
}

// SkippedFix is one automatic fix a run did not write, and why. Blocked fixes
// in a FixPlan have the same shape.
type SkippedFix struct {
	FindingID string `json:"findingId"`
	Title     string `json:"title"`
	Path      string `json:"path"`
	Reason    string `json:"reason"`
}

// GitState is what git says about a folder. Branch is empty when HEAD is
// detached or the folder is not a repository.
type GitState struct {
	Repo       bool
	Branch     string
	Detached   bool
	HasCommits bool
}

// ApplyAllOutcome is what ApplyAllAutofix did. From is the branch the user was
// on in branch mode; Branch is the fix branch, empty when nothing was committed.
// ModeReason says why a requested branch run wrote in place instead.
type ApplyAllOutcome struct {
	Applied    []AppliedFix
	Skipped    []SkippedFix
	Mode       string
	ModeReason string
	Branch     string
	From       string
}

// FixPlan is what ApplyAllAutofix would try, found without writing anything.
// Blocked lists the fixes whose files have uncommitted changes; they are
// skipped when the plan runs in branch mode.
type FixPlan struct {
	Fixes      []Fix
	Git        GitState
	Mode       string
	ModeReason string
	Blocked    []SkippedFix
}

// ApplyAllAutofix applies the automatic fixes of the folder at root, one per
// rescan, until a rescan offers none that applies. Findings the dismissals in
// ds drop, findings the user accepted, and structural findings are left alone,
// and each fix is tried once.
//
// With branch set and the folder a git repository with a branch checked out
// and commits, every fix is committed on its own, on a fresh branch cut right
// before the first one, and the user is left on that branch so the rescan sees
// the fixes. A fix whose files have uncommitted changes is skipped. If the
// folder cannot take a branch, the fixes are written in place and ModeReason
// says why. If nothing was committed, the branch is removed again and the user
// goes back to where they were.
//
// A fix that no longer applies cleanly, or cannot be committed, is skipped with
// its reason; the run goes on.
func ApplyAllAutofix(root string, branch bool, ds map[string]Dismissal) (ApplyAllOutcome, error) {
	var out ApplyAllOutcome
	abs, err := fixRoot(root)
	if err != nil {
		return out, err
	}
	var git GitState
	if branch {
		git = InspectGit(abs)
	}
	out.Mode, out.ModeReason = fixModeFor(git, branch)
	inBranch := out.Mode == ModeBranch
	if inBranch {
		out.From = git.Branch
	}

	tried := map[string]bool{}
	for range maxFixRounds {
		rep, err := ScanFolder(context.Background(), abs)
		if err != nil {
			return out, err
		}
		fixes, err := Suggest(abs, actionable(rep, ds))
		if err != nil {
			return out, err
		}
		applied, err := applyNext(abs, fixes, tried, inBranch, &out)
		if err != nil {
			return out, err
		}
		if !applied {
			break
		}
	}

	if inBranch && out.Branch != "" && len(out.Applied) == 0 {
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

// actionable applies the dismissals and drops the findings the user accepted or
// marked structural, and the ones no automatic fix is promised for (Autofix is
// false): "Fix N automatically" counts the Autofix findings, so it must apply
// exactly those. A move_to_server fix for a logic finding is a two-step move an
// agent or person finishes; it never runs from here.
func actionable(rep Report, ds map[string]Dismissal) Report {
	rep = ApplyDismissals(rep, ds)
	kept := make([]Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.Accepted || f.Class == classStructural || !f.Autofix {
			continue
		}
		kept = append(kept, f)
	}
	rep.Findings = kept
	return rep
}

// PlanAllAutofix says which fixes ApplyAllAutofix would try on the folder at
// root, in order, and where they would be written, without writing anything.
// The fixes are the ones Suggest offers on a fresh scan with dismissed findings
// left out; the plan is for a branch run.
func PlanAllAutofix(root string, ds map[string]Dismissal) (FixPlan, error) {
	var plan FixPlan
	abs, err := fixRoot(root)
	if err != nil {
		return plan, err
	}
	rep, err := ScanFolder(context.Background(), abs)
	if err != nil {
		return plan, err
	}
	fixes, err := Suggest(abs, actionable(rep, ds))
	if err != nil {
		return plan, err
	}
	plan.Git = InspectGit(abs)
	plan.Mode, plan.ModeReason = fixModeFor(plan.Git, true)
	plan.Fixes = fixes
	plan.Blocked = []SkippedFix{}
	if plan.Mode != ModeBranch {
		return plan, nil
	}
	for _, fx := range fixes {
		dirty, err := dirtyFiles(abs, fx.Files)
		if err != nil {
			return plan, err
		}
		if len(dirty) > 0 {
			plan.Blocked = append(plan.Blocked, skippedFix(fx, reasonDirty))
		}
	}
	return plan, nil
}

// InspectGit reads the git state of the folder at abs. It writes nothing.
func InspectGit(abs string) GitState {
	if out, err := gitOut(abs, "rev-parse", "--is-inside-work-tree"); err != nil || out != "true" {
		return GitState{}
	}
	st := GitState{Repo: true}
	if name, err := gitOut(abs, "symbolic-ref", "--quiet", "--short", "HEAD"); err == nil {
		st.Branch = name
	} else {
		st.Detached = true
	}
	_, err := gitOut(abs, "rev-parse", "--verify", "--quiet", "HEAD")
	st.HasCommits = err == nil
	return st
}

// fixModeFor decides where a run writes: in branch mode only when a branch was
// asked for and the repository can take one. A run that did not ask for a
// branch writes in place without a reason to report.
func fixModeFor(git GitState, branch bool) (mode, reason string) {
	switch {
	case !branch:
		return ModeInPlace, ""
	case !git.Repo:
		return ModeInPlace, reasonNotRepo
	case git.Detached:
		return ModeInPlace, reasonDetached
	case !git.HasCommits:
		return ModeInPlace, reasonNoCommits
	}
	return ModeBranch, ""
}

// applyNext applies the first fix of the list that was not tried yet and that
// applies cleanly. A fix that is skipped is recorded in out, and the next fix
// is tried. It reports whether it applied one.
func applyNext(abs string, fixes []Fix, tried map[string]bool, branch bool, out *ApplyAllOutcome) (bool, error) {
	for _, fx := range fixes {
		key := fx.Kind + "\x00" + fx.Path + "\x00" + fx.Diff
		if tried[key] {
			continue
		}
		tried[key] = true
		if branch {
			dirty, err := dirtyFiles(abs, fx.Files)
			if err != nil {
				return false, err
			}
			if len(dirty) > 0 {
				out.Skipped = append(out.Skipped, skippedFix(fx, reasonDirty))
				continue
			}
			if out.Branch == "" {
				if err := startFixBranch(abs, out); err != nil {
					return false, err
				}
			}
		}
		if err := Apply(abs, fx); err != nil {
			out.Skipped = append(out.Skipped, skippedFix(fx, "does not apply cleanly: "+err.Error()))
			continue
		}
		if branch {
			if err := commitFix(abs, fx); err != nil {
				if rerr := restoreFiles(abs, fx.Files); rerr != nil {
					return false, fmt.Errorf("%w (restore %s: %v)", err, fx.Path, rerr)
				}
				out.Skipped = append(out.Skipped, skippedFix(fx, "could not commit: "+err.Error()))
				continue
			}
		}
		out.Applied = append(out.Applied, AppliedFix{FindingID: fx.FindingID, Title: fx.Title, Path: fx.Path})
		return true, nil
	}
	return false, nil
}

func skippedFix(fx Fix, reason string) SkippedFix {
	return SkippedFix{FindingID: fx.FindingID, Title: fx.Title, Path: fx.Path, Reason: reason}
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
