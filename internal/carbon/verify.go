package carbon

// Verify proves that a hardened working tree still works and that the planned
// change is actually there.
//
// The baseline is the commit the plan was written against; the hardened side is
// the working tree. Build, tests and smoke run on both, because a difference is
// the point: the hardened side must build where the baseline built, pass every
// test the baseline passed, and show no screen the baseline did not. Packaging
// is reported as not checked. The measurement of the hardened artifact is
// attached so the screen can show what changed.
//
// A plan item is closed only when build, tests and smoke all pass and its
// change is proven from the artifact: a new source map would fail
// C-sourcemaps, a shrinking artifact would close C-js-strings, and a control
// Sentinel cannot read from the build (an auth check, a rate limit, a fuse) is
// cannot_verify when its files changed, never closed on the diff alone. A
// failed gate makes every item broke_app, because the agent has to revert; a
// gate that was skipped for a reason other than "no tests" leaves the item
// cannot_verify, and an item whose evidence cannot be read is never closed.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/store"
)

// Verify runs the verification gates for plan against the app's working tree
// and returns one verdict per requested item (every item when ids is empty).
func Verify(ctx context.Context, app store.App, plan Plan, ids []string, progress Progress) (VerifyResult, error) {
	res := VerifyResult{AppID: app.ID, Base: plan.Commit, Created: time.Now().UTC()}
	root := strings.TrimSpace(app.Root)
	if root == "" {
		return res, errors.New("carbon: verify needs the app folder")
	}

	verifyProgress(progress, "build", "copying the working tree")
	head, err := Snapshot(ctx, root, "")
	if err != nil {
		return res, fmt.Errorf("carbon: verify: copy the working tree: %w", err)
	}
	defer head.Close()
	res.Head = head.Commit

	var base *Tree
	if plan.Commit != "" {
		verifyProgress(progress, "build", "copying the baseline "+verifyShort(plan.Commit))
		base, err = Snapshot(ctx, root, plan.Commit)
		if err != nil {
			return res, fmt.Errorf("carbon: verify: copy the baseline %s: %w", verifyShort(plan.Commit), err)
		}
		defer base.Close()
	}

	var baseOut []BuildOutput
	if base != nil {
		verifyProgress(progress, "build", "building the baseline")
		baseOut = BuildTree(ctx, base, plan.Profile)
	}
	verifyProgress(progress, "build", "building the working tree")
	headOut := BuildTree(ctx, head, plan.Profile)
	res.Gates = append(res.Gates, verifyBuildGate(base != nil, baseOut, headOut))

	verifyProgress(progress, "tests", "running the test suite")
	var baseTests *testrunReport
	if base != nil {
		verifyProgress(progress, "tests", "running the baseline test suite")
		report := testrunDetailed(ctx, base, plan.Profile)
		baseTests = &report
	}
	headTests := testrunDetailed(ctx, head, plan.Profile)
	res.Gates = append(res.Gates, verifyTestsGate(baseTests, headTests))

	verifyProgress(progress, "smoke", "comparing the screens before and after")
	var smokeGate Gate
	if base != nil {
		smokeGate = Smoke(ctx, base, head, baseOut, headOut, plan.Profile)
	} else {
		// Without a baseline commit there is nothing to compare, so the
		// hardened tree has to load cleanly against itself: the errors it
		// shows are subtracted from the errors it shows, which leaves a pass
		// for a tree that loads at all and still fails one that does not.
		smokeGate = Smoke(ctx, head, head, headOut, headOut, plan.Profile)
		if smokeGate.Status == GatePass {
			smokeGate.Detail = "no baseline commit: the working tree only had to load without errors"
		}
	}
	res.Gates = append(res.Gates, smokeGate)

	if gate, ok := verifyPackageGate(plan.Profile); ok {
		res.Gates = append(res.Gates, gate)
	}

	verifyProgress(progress, "measure", "measuring what the hardened build ships")
	var measurement *Measurement
	var measureErr error
	if got, err := Measure(ctx, app, plan, "", progress); err != nil {
		measureErr = err
	} else {
		measurement = &got
		res.Measurement = measurement
	}

	res.Items = verifyItems(ctx, app, plan, ids, res.Gates, base, head, headOut, measurement, measureErr)
	res.OK = true
	for _, gate := range res.Gates {
		if gate.Status == GateFail {
			res.OK = false
			break
		}
	}
	return res, nil
}

// verifyBuildGate checks that the hardened tree builds wherever the baseline
// built. With no baseline commit the gate is judged on the working tree alone.
func verifyBuildGate(hasBase bool, base, head []BuildOutput) Gate {
	gate := Gate{Name: GateBuild}
	gate.Command = verifyBuildCommand(head)
	gate.Seconds = verifyBuildSeconds(head)

	if len(base) == 0 && len(head) == 0 {
		gate.Status = GateSkipped
		gate.Detail = "no build command found"
		return gate
	}
	if !hasBase {
		ran, failures := verifyCountRuns(head)
		if ran == 0 {
			gate.Status = GateFail
			gate.Detail = "the build failed: " + verifyFirstReason(head)
			gate.Errors = verifyCap(failures)
			return gate
		}
		gate.Status = GatePass
		gate.Detail = fmt.Sprintf("%d of %d builds ran", ran, len(head))
		return gate
	}

	var required []BuildOutput
	for _, o := range base {
		if o.Ran {
			required = append(required, o)
		}
	}
	if len(required) == 0 {
		gate.Status = GateSkipped
		gate.Detail = "the baseline build did not run: " + verifyFirstReason(base)
		return gate
	}
	var failures []string
	for _, b := range required {
		h, ok := verifyMatchOutput(head, b)
		if ok && h.Ran {
			continue
		}
		reason := "it did not run"
		if ok && h.Reason != "" {
			reason = h.Reason
		}
		failures = append(failures, fmt.Sprintf("%s: %s", verifyOutputName(b), reason))
	}
	if len(failures) > 0 {
		gate.Status = GateFail
		gate.Detail = "the working tree does not build where the baseline did"
		gate.Errors = verifyCap(failures)
		return gate
	}
	gate.Status = GatePass
	gate.Detail = fmt.Sprintf("%d of %d builds ran", len(required), len(required))
	return gate
}

// verifyCountRuns counts the builds that ran and collects the reasons of the
// ones that did not.
func verifyCountRuns(outs []BuildOutput) (int, []string) {
	ran := 0
	var failures []string
	for _, o := range outs {
		if o.Ran {
			ran++
			continue
		}
		reason := o.Reason
		if reason == "" {
			reason = "it did not run"
		}
		failures = append(failures, verifyOutputName(o)+": "+reason)
	}
	return ran, failures
}

// verifyMatchOutput finds the head output that corresponds to a base output.
func verifyMatchOutput(head []BuildOutput, b BuildOutput) (BuildOutput, bool) {
	for _, h := range head {
		if h.Kind == b.Kind && h.Dir == b.Dir {
			return h, true
		}
	}
	return BuildOutput{}, false
}

// verifyOutputName names one build in a plain sentence.
func verifyOutputName(o BuildOutput) string {
	if o.Dir != "" && o.Dir != "." {
		return o.Kind + " build in " + o.Dir
	}
	return o.Kind + " build"
}

// verifyFirstReason is the first non-empty reason among the builds.
func verifyFirstReason(outs []BuildOutput) string {
	for _, o := range outs {
		if o.Reason != "" {
			return o.Reason
		}
	}
	return "no reason reported"
}

// verifyBuildCommand joins the commands a side ran.
func verifyBuildCommand(outs []BuildOutput) string {
	var cmds []string
	for _, o := range outs {
		if o.Command != "" {
			cmds = append(cmds, o.Command)
		}
	}
	return strings.Join(cmds, " && ")
}

// verifyBuildSeconds is the build time a side spent.
func verifyBuildSeconds(outs []BuildOutput) float64 {
	var total float64
	for _, o := range outs {
		total += o.Seconds
	}
	return total
}

// verifyTestsGate compares the hardened test run with the baseline: every test
// the baseline passed must pass, by name when the runner reported names and by
// count otherwise. A failing head command is never turned into a pass: a test
// that did not exist at the baseline is the agent's to keep green too, so a new
// failure still fails the gate.
func verifyTestsGate(base *testrunReport, head testrunReport) Gate {
	gate := head.Gate
	if base == nil || base.Gate.Status == GateSkipped {
		return gate
	}
	regressions := verifyTestRegressions(base, head)
	seen := make(map[string]bool, len(gate.Errors)+len(regressions))
	for _, line := range gate.Errors {
		seen[line] = true
	}
	for _, name := range regressions {
		line := "FAIL " + name
		if seen[line] {
			continue
		}
		seen[line] = true
		gate.Errors = append(gate.Errors, line)
	}
	if len(regressions) > 0 {
		gate.Status = GateFail
		gate.Detail = fmt.Sprintf("%d tests that passed before now fail", len(regressions))
		gate.Errors = verifyCap(gate.Errors)
		return gate
	}
	if gate.Status == GateFail {
		// The head command failed on its own: a new failing test still keeps
		// the gate red, and its own detail and error lines already say why.
		return gate
	}
	if gate.Status == GatePass && base.Gate.Passed > 0 && gate.Passed < base.Gate.Passed {
		gate.Status = GateFail
		gate.Detail = fmt.Sprintf("%d of the baseline's %d tests passed", gate.Passed, base.Gate.Passed)
		gate.Errors = append(gate.Errors, fmt.Sprintf("%d tests passed before the change and %d now", base.Gate.Passed, gate.Passed))
		return gate
	}
	if gate.Status == GatePass {
		if gate.Passed > 0 || gate.Total > 0 {
			gate.Detail = fmt.Sprintf("%d of %d tests passed", gate.Passed, gate.Total)
		} else {
			gate.Detail = "the test command passed"
		}
	}
	return gate
}

// verifyTestRegressions names the tests the baseline passed that the hardened
// run did not. It is empty when either runner reported no per-test results,
// which is when the gate falls back to comparing counts.
func verifyTestRegressions(base *testrunReport, head testrunReport) []string {
	if base == nil || base.Tests == nil || head.Tests == nil {
		return nil
	}
	var regressions []string
	for name, ok := range base.Tests {
		if ok && !head.Tests[name] {
			regressions = append(regressions, name)
		}
	}
	sort.Strings(regressions)
	return regressions
}

// verifyPackageGate reports a packaged desktop launch as not checked. It is
// omitted for anything that is not Electron or Tauri.
func verifyPackageGate(p Profile) (Gate, bool) {
	desktop := strings.ToLower(strings.TrimSpace(p.Desktop))
	electron := desktop == "electron" || slices.Contains(p.Stacks, StackElectron)
	tauri := desktop == "tauri" || slices.Contains(p.Stacks, StackTauri)
	if !electron && !tauri {
		return Gate{}, false
	}
	what := "desktop"
	switch {
	case electron:
		what = "Electron"
	case tauri:
		what = "Tauri"
	}
	return Gate{
		Name:   GatePackage,
		Status: GateNotChecked,
		Detail: "a packaged " + what + " launch is not checked in this version",
	}, true
}

// verifyItems decides one verdict per requested plan item.
func verifyItems(ctx context.Context, app store.App, plan Plan, ids []string, gates []Gate,
	base, head *Tree, headOut []BuildOutput, m *Measurement, measureErr error) []ItemVerdict {
	var out []ItemVerdict
	if len(ids) == 0 {
		for _, item := range plan.Items {
			out = append(out, verifyItem(ctx, app, plan, item, gates, base, head, headOut, m, measureErr))
		}
		return out
	}
	byID := map[string]Item{}
	for _, item := range plan.Items {
		byID[item.ID] = item
	}
	for _, id := range ids {
		item, ok := byID[id]
		if !ok {
			out = append(out, ItemVerdict{ID: id, Verdict: VerdictCannotVerify, Detail: "the item is not in the plan"})
			continue
		}
		out = append(out, verifyItem(ctx, app, plan, item, gates, base, head, headOut, m, measureErr))
	}
	return out
}

// verifyItem decides one item: a failed gate breaks the app, a required gate
// that did not run leaves the item unproven, and otherwise the evidence decides
// between closed, still_open and cannot_verify.
func verifyItem(ctx context.Context, app store.App, plan Plan, item Item, gates []Gate,
	base, head *Tree, headOut []BuildOutput, m *Measurement, measureErr error) ItemVerdict {
	for _, gate := range gates {
		if gate.Status == GateFail {
			return ItemVerdict{
				ID:      item.ID,
				Verdict: VerdictBrokeApp,
				Detail:  fmt.Sprintf("the %s gate failed: %s", gate.Name, gate.Detail),
			}
		}
	}
	if reason, ok := verifyGatesProve(gates); !ok {
		return ItemVerdict{ID: item.ID, Verdict: VerdictCannotVerify, Detail: reason}
	}
	if len(headOut) == 0 {
		return ItemVerdict{
			ID:      item.ID,
			Verdict: VerdictCannotVerify,
			Detail:  "the app produced no build output, so the change cannot be checked",
		}
	}
	ev := verifyEvidence(ctx, app, plan, item, base, head, headOut, m, measureErr)
	switch ev.state {
	case VerdictClosed, VerdictStillOpen:
		return ItemVerdict{ID: item.ID, Verdict: ev.state, Detail: ev.detail}
	default:
		return ItemVerdict{ID: item.ID, Verdict: VerdictCannotVerify, Detail: ev.detail}
	}
}

// verifyGatesProve reports whether the gates that must vouch for a change all
// pass. Build and smoke are required; tests may be skipped only when the
// project has none. A gate skipped for any other reason (no browser, a build
// that did not run) leaves the change unverified, never closed.
func verifyGatesProve(gates []Gate) (string, bool) {
	byName := make(map[string]Gate, len(gates))
	for _, gate := range gates {
		byName[gate.Name] = gate
	}
	for _, name := range []string{GateBuild, GateTests, GateSmoke} {
		gate, ok := byName[name]
		if !ok {
			return fmt.Sprintf("the %s gate did not run", name), false
		}
		if gate.Status == GatePass {
			continue
		}
		if name == GateTests && gate.Status == GateSkipped && strings.Contains(strings.ToLower(gate.Detail), "no tests") {
			continue
		}
		return fmt.Sprintf("the %s gate did not pass: %s", name, gate.Detail), false
	}
	return "", true
}

// verifyEvidenceResult is what one item's evidence says.
type verifyEvidenceResult struct {
	state  string
	detail string
}

// verifyEvidence reads the artifact or the diff that proves an item's change.
func verifyEvidence(ctx context.Context, app store.App, plan Plan, item Item,
	base, head *Tree, headOut []BuildOutput, m *Measurement, measureErr error) verifyEvidenceResult {
	switch item.ID {
	case TechSourcemaps:
		maps, first := verifySourcemaps(headOut)
		if maps == 0 {
			return verifyEvidenceResult{VerdictClosed, "the build ships no source maps"}
		}
		return verifyEvidenceResult{VerdictStillOpen, fmt.Sprintf("%d source map files still ship (first: %s)", maps, first)}
	case TechServerLogic, TechJSIsolate, TechWASM:
		measured, reason := verifyMeasurement(m, measureErr)
		if measured == nil {
			return verifyEvidenceResult{VerdictCannotVerify, reason}
		}
		if measured.Counts.LogicTotal == 0 {
			return verifyEvidenceResult{VerdictCannotVerify, "the measurement found no crown-jewel logic to protect"}
		}
		if measured.Counts.LogicShipped == 0 {
			return verifyEvidenceResult{VerdictClosed, "no crown-jewel function ships in the client artifact"}
		}
		return verifyEvidenceResult{VerdictStillOpen, fmt.Sprintf("%d of %d crown-jewel functions still ship", measured.Counts.LogicShipped, measured.Counts.LogicTotal)}
	case TechJSStrings:
		measured, reason := verifyMeasurement(m, measureErr)
		if measured == nil {
			return verifyEvidenceResult{VerdictCannotVerify, reason}
		}
		if measured.Counts.TextTotal == 0 {
			return verifyEvidenceResult{VerdictCannotVerify, "the measurement found no business strings to protect"}
		}
		if measured.Counts.TextFound == 0 {
			return verifyEvidenceResult{VerdictClosed, "the shipped text no longer contains the protected business strings"}
		}
		return verifyEvidenceResult{VerdictStillOpen, fmt.Sprintf("%d of %d business strings still appear in the shipped text", measured.Counts.TextFound, measured.Counts.TextTotal)}
	case TechSecrets:
		measured, reason := verifyMeasurement(m, measureErr)
		if measured == nil {
			return verifyEvidenceResult{VerdictCannotVerify, reason}
		}
		var leaks int
		var first string
		for _, leak := range measured.Leaks {
			if leak.Kind != LeakSecret {
				continue
			}
			leaks++
			if first == "" {
				first = leak.File
			}
		}
		if leaks == 0 {
			return verifyEvidenceResult{VerdictClosed, "no secret ships with the artifact"}
		}
		return verifyEvidenceResult{VerdictStillOpen, fmt.Sprintf("%d secrets still ship (first: %s)", leaks, first)}
	case TechGoGarble:
		measured, reason := verifyMeasurement(m, measureErr)
		if measured == nil {
			return verifyEvidenceResult{VerdictCannotVerify, reason}
		}
		if measured.Counts.NamesTotal == 0 {
			return verifyEvidenceResult{VerdictCannotVerify, "the measurement found no sensitive names to protect"}
		}
		if measured.Counts.NamesFound == 0 {
			return verifyEvidenceResult{VerdictClosed, "the built binary no longer contains the crown-jewel identifiers"}
		}
		return verifyEvidenceResult{VerdictStillOpen, fmt.Sprintf("%d of %d sensitive names still appear in the binary", measured.Counts.NamesFound, measured.Counts.NamesTotal)}
	}

	files := item.Files
	if len(files) == 0 {
		for _, ev := range item.Evidence {
			if ev.File != "" {
				files = append(files, ev.File)
			}
		}
	}
	if len(files) == 0 {
		return verifyEvidenceResult{VerdictCannotVerify, "the plan item names no files, so the change cannot be confirmed"}
	}
	if base == nil {
		return verifyEvidenceResult{VerdictStillOpen, "the plan has no baseline commit, so the change cannot be compared"}
	}
	differs, err := verifyFilesDiffer(ctx, app.Root, plan.Commit, files, base, head)
	if err != nil {
		return verifyEvidenceResult{VerdictCannotVerify, "the change could not be compared: " + err.Error()}
	}
	if differs {
		// A file diff says the agent edited the planned files; it does not say
		// the control is there. These techniques are proven in source review
		// and by hand, not from the build, so the item stays unverified.
		return verifyEvidenceResult{VerdictCannotVerify,
			"Changed and the app still works; Sentinel can't prove this control from the build — review the commit"}
	}
	return verifyEvidenceResult{VerdictStillOpen, "the planned files are unchanged from the baseline"}
}

// verifyMeasurement reads the hardened measurement once, so every item that
// needs it reports the same reason when it is missing.
func verifyMeasurement(m *Measurement, err error) (*Measurement, string) {
	if err != nil {
		return nil, "the hardened build could not be measured: " + err.Error()
	}
	if m == nil || !m.Built.Ran {
		reason := "the build did not run"
		if m != nil && m.Built.Reason != "" {
			reason = m.Built.Reason
		}
		return nil, "the hardened build did not run: " + reason
	}
	return m, ""
}

// verifySourcemaps counts the source maps reachable in the build output.
func verifySourcemaps(outs []BuildOutput) (int, string) {
	count := 0
	first := ""
	for _, o := range outs {
		if o.OutDir == "" {
			continue
		}
		_ = filepath.WalkDir(o.OutDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if count >= 1000 {
				return fs.SkipAll
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".map") {
				count++
				if first == "" {
					first = p
				}
			}
			return nil
		})
	}
	return count, first
}

// verifyFilesDiffer compares the item's files between the baseline and the
// working tree: git first (which also sees committed changes), then the two
// snapshots, which sees an untracked new file git diff would not list.
func verifyFilesDiffer(ctx context.Context, root, baseCommit string, files []string, base, head *Tree) (bool, error) {
	var safe []string
	for _, f := range files {
		f = strings.TrimSpace(filepath.ToSlash(f))
		if f == "" || strings.HasPrefix(f, "/") || f == ".." || strings.HasPrefix(f, "../") {
			continue
		}
		safe = append(safe, f)
	}
	if len(safe) == 0 {
		return false, errors.New("no usable file paths")
	}
	if baseCommit != "" && root != "" {
		gctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		args := append([]string{"-C", root, "diff", "--name-only", baseCommit, "--"}, safe...)
		out, err := exec.CommandContext(gctx, "git", args...).Output()
		cancel()
		if err == nil && len(strings.Fields(string(out))) > 0 {
			return true, nil
		}
	}
	if base == nil || head == nil {
		return false, errors.New("there is no baseline tree to compare")
	}
	for _, f := range safe {
		b, berr := os.ReadFile(filepath.Join(base.Dir, filepath.FromSlash(f)))
		h, herr := os.ReadFile(filepath.Join(head.Dir, filepath.FromSlash(f)))
		if (berr == nil) != (herr == nil) {
			return true, nil
		}
		if berr == nil && herr == nil && !bytes.Equal(b, h) {
			return true, nil
		}
	}
	return false, nil
}

// verifyProgress reports a step when the caller wants progress.
func verifyProgress(p Progress, step, detail string) {
	if p != nil {
		p(step, detail)
	}
}

// verifyCap keeps the actionable lines bounded.
func verifyCap(lines []string) []string {
	if len(lines) > 10 {
		return lines[:10]
	}
	return lines
}

// verifyShort is a commit as a person reads it.
func verifyShort(commit string) string {
	commit = strings.TrimSpace(commit)
	if len(commit) > 8 {
		return commit[:8]
	}
	return commit
}
