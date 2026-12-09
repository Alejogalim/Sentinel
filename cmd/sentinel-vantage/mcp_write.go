package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/protect"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// Item states, as get_fix_plan and apply_fix report them.
const (
	stateOpen       = "open"
	stateApplied    = "applied"
	stateVerified   = "verified"
	stateNeedsHuman = "needs_human"
)

// Audit file modes: the directory is private to the user, and so is the file.
const (
	auditDirMode  = 0o700
	auditFileMode = 0o600
)

// writeTools are the tools that change code or what Sentinel believes about it.
// apply_fix is the only one that writes a file, and it writes only when the
// call says dryRun:false, into a folder under a --write root.
func (e *mcpEnv) writeTools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name:        "preview_fix",
			Description: "Preview the fix for one item (D-... Dragnet, H-build, T-canaries or P-perimeter): its unified diff, the diffHash apply_fix needs, and a self-check on a scratch copy of the folder that says whether the fix closes the finding. A move_to_server fix (logic in client code) skips the scratch check: it answers selfCheck {partial, followups} and followups, the call sites to switch by hand before verify_fix. P-perimeter needs upstream. Changes nothing.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"itemId":{"type":"string","minLength":1},"upstream":{"type":"string","minLength":1}}`, []string{"appId", "itemId"}),
			Call:        e.toolPreviewFix,
		},
		{
			Name:        "apply_fix",
			Write:       true,
			Description: "Apply a previewed fix. dryRun defaults to true and only answers what would change. With dryRun:false it writes the fix on a new git branch (branch:false writes in place). The folder must be under a --write root, and diffHash must match the current diff from preview_fix.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"itemId":{"type":"string","minLength":1},"upstream":{"type":"string","minLength":1},"diffHash":{"type":"string","minLength":1},"dryRun":{"type":"boolean"},"branch":{"type":"boolean"}}`, []string{"appId", "itemId", "diffHash"}),
			Call:        e.toolApplyFix,
		},
		{
			Name:        "verify_fix",
			Description: "Check whether a fix worked: a fresh Dragnet scan for a D- item (for a logic_in_client item, the import graph and the built bundle instead: closed once the client no longer reaches the module), a live Red Team re-probe for an R- item (the app needs a URL), a fresh check of the Vite config for H-build, for T-canaries a Tripwire check of the source and, with build:true, of the real build output (closed only when every mark ships, closed_source_only when they are all in source but nothing was built), and for P-perimeter whether its gateway answers and Sentinel's own self-test goes through it with no bypass (an unreachable gateway, a missing public address and a bypass are all still_open, and the detail says which). With build:true a Dragnet item's production build runs the project's own build script on a scratch copy: that is project code, so it needs --write, and it runs inside bwrap without network when bwrap is installed, otherwise unsandboxed. Its output is searched for the finding and for sourcemaps; without build:true the verdict is closed_source_only. A secret closes as closed_pending_rotation until a person records the rotation in Sentinel; MCP cannot record it. Records the verdict. An item still open after two checks is needs_human. For a C- item (Carbon's hardening plan) it runs the build, test and smoke gates for that item and answers closed, still_open, cannot_verify, or still_open with a detail starting BROKE THE APP: when the change broke the app, which the agent must revert.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"itemId":{"type":"string","minLength":1},"upstream":{"type":"string","minLength":1},"build":{"type":"boolean"}}`, []string{"appId", "itemId"}),
			Call:        e.toolVerifyFix,
		},
		{
			Name:        "harden_build",
			Description: "Preview the hardened production build for a folder with a Vite config at its root (item H-build): source maps off and console and debugger dropped from the bundle. Answers the same shape as preview_fix, with a self-check on a scratch copy. Changes no file.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1}}`, []string{"appId"}),
			Call:        e.toolHardenBuild,
		},
		{
			// Write is set because the call stores the app's canary set when it has none.
			Name:        "plant_canaries",
			Write:       true,
			Description: "Preview planting Tripwire marks in the app's source (item T-canaries). Keeps the app's mark set if it has one, else proposes one from the app (AI when a provider is configured, templates otherwise) and stores it, then answers the diff, the diffHash and a self-check that finds every mark on a scratch copy. Changes no file: apply_fix with the diffHash writes it.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1}}`, []string{"appId"}),
			Call:        e.toolPlantCanaries,
		},
		{
			// Write is set because the call stores a plan and starts a measurement;
			// no file is written and no --write root is needed.
			Name:        "submit_hardening_plan",
			Write:       true,
			Description: "Submit the hardening plan you read from the app's folder (the analysis prompt's deliverable). Sentinel runs the same gates as its cloud scan — catalog ids only, stack match, evidence file:line that exists inside the folder, at most six items, catalog strength and risk — stores the plan with origin agent, and starts a measurement of the app. Changes no file. A rejected plan answers isError with the problems to fix. If Sentinel is already running a job on the app, nothing is stored and the call answers a retryable conflict: submit the same plan again in a minute. At most 10 submissions per session.",
			InputSchema: submitPlanSchema(),
			Call:        e.toolSubmitHardeningPlan,
		},
		{
			// Write is set because the call stores a dismissal; no file changes and no --write is needed.
			Name:        "dismiss_finding",
			Write:       true,
			Description: "Mark one Dragnet finding (D-... item) as a false positive. Use it only when the finding is not a leak: the code it describes is not in the folder, the file only declares data shapes or calls its own API, or it is tooling, a test or a fixture that does not ship, or a public-by-design key. Give a reason of 20 to 300 characters that names what you searched and why it is not shipped or holds no rule. The finding leaves the report and the score, stays out of later scans, and shows in Sentinel as dismissed by agent until a person restores it. Changes no file; at most 10 dismissals per session.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"itemId":{"type":"string","minLength":1},"reason":{"type":"string","minLength":1,"maxLength":300}}`, []string{"appId", "itemId", "reason"}),
			Call:        e.toolDismissFinding,
		},
	}
}

// readOnlyDropped are the tools an analysis hand-off (a session with no --write
// root) is not offered: apply_fix writes a file, verify_fix with build:true runs
// the project's own build, and plant_canaries / dismiss_finding change the
// user's Tripwire and Dragnet state, which an analysis has no business touching.
// submit_hardening_plan, which stores only the analysis result, stays.
var readOnlyDropped = map[string]bool{"apply_fix": true, "verify_fix": true, "plant_canaries": true, "dismiss_finding": true}

// allTools is every tool the server offers: the read tools, then the fix tools,
// then the setup and measure tools. In a read-only session the app-writing tools
// are dropped from the list.
func (e *mcpEnv) allTools() []mcp.Tool {
	out := append(e.tools(), e.writeTools()...)
	out = append(out, e.setupTools()...)
	if !e.readOnly {
		return out
	}
	kept := make([]mcp.Tool, 0, len(out))
	for _, t := range out {
		if !readOnlyDropped[t.Name] {
			kept = append(kept, t)
		}
	}
	return kept
}

// toolProtect is protect: the P-perimeter preview, with the command that starts
// the gateway. It changes nothing; apply_fix with the diffHash writes the file.
func (e *mcpEnv) toolProtect(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a struct {
		AppID    int64  `json:"appId"`
		Upstream string `json:"upstream"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	hash := ""
	defer func() { e.audit("protect", a.AppID, itemPerimeter, hash, true, err == nil, errCodeOf(err)) }()

	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	res, hash, err := e.preview(ctx, app, itemPerimeter, a.Upstream)
	if err != nil {
		return nil, err
	}
	res["run"] = perimeterRun
	return res, nil
}

// fixArgs is what the fix tools take. apply_fix adds its own fields. Upstream is
// only read for P-perimeter, the one item whose content depends on a value the
// caller names.
type fixArgs struct {
	AppID    int64  `json:"appId"`
	ItemID   string `json:"itemId"`
	Upstream string `json:"upstream"`
	Build    bool   `json:"build"`
}

func (e *mcpEnv) toolPreviewFix(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a fixArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	hash := ""
	defer func() { e.audit("preview_fix", a.AppID, a.ItemID, hash, true, err == nil, errCodeOf(err)) }()

	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	out, hash, err = e.preview(ctx, app, a.ItemID, a.Upstream)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// preview answers the shape preview_fix, harden_build and plant_canaries share:
// the item's diff, the hash apply_fix must echo, and the self-check result.
func (e *mcpEnv) preview(ctx context.Context, app store.App, itemID, upstream string) (map[string]any, string, error) {
	item, err := e.resolveItem(ctx, app, itemID, upstream)
	if err != nil {
		return nil, "", err
	}
	hash := tripwire.DiffHash(item.Diff)

	var check any
	if res, cerr := item.SelfCheck(ctx); cerr != nil {
		check = map[string]string{"error": cerr.Error()}
	} else {
		check = res
	}
	out := map[string]any{
		"itemId":    itemID,
		"kind":      item.Kind,
		"diff":      item.Diff,
		"files":     item.Files,
		"diffHash":  hash,
		"selfCheck": check,
	}
	if item.Kind == dragnet.KindMoveLogic {
		out["followups"] = item.Followups
	}
	return out, hash, nil
}

func (e *mcpEnv) toolHardenBuild(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a struct {
		AppID int64 `json:"appId"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	hash := ""
	defer func() { e.audit("harden_build", a.AppID, itemHardenBuild, hash, true, err == nil, errCodeOf(err)) }()

	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	out, hash, err = e.preview(ctx, app, itemHardenBuild, "")
	if err != nil {
		return nil, err
	}
	return out, nil
}

// toolPlantCanaries stores the app's canary set if it has none, then previews
// planting it. The stored marks are never written to the audit file.
func (e *mcpEnv) toolPlantCanaries(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a struct {
		AppID int64 `json:"appId"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	hash := ""
	defer func() { e.audit("plant_canaries", a.AppID, itemCanaries, hash, true, err == nil, errCodeOf(err)) }()

	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(app.Root) == "" {
		return nil, &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there are no source files to plant canaries in"}
	}
	// Generate answers {canaries, origin, aiError?}; a plain call keeps the set the
	// app already holds, so this is the place a first plant invents one.
	var gen struct {
		Canaries []tripwire.Canary `json:"canaries"`
		Origin   string            `json:"origin"`
		AICount  int               `json:"aiCount"`
		Total    int               `json:"total"`
		AIError  string            `json:"aiError"`
	}
	if err := e.call(ctx, http.MethodPost, "/api/tripwire/generate", map[string]any{"appId": app.ID}, &gen); err != nil {
		return nil, err
	}
	out, hash, err = e.preview(ctx, app, itemCanaries, "")
	if err != nil {
		return nil, err
	}
	// The caller sees which set it got, how much of it a model wrote, and when the
	// model was unusable, why: the origin decides whether the values read like this
	// app or like the templates.
	if m, ok := out.(map[string]any); ok {
		m["origin"] = gen.Origin
		m["aiCount"] = gen.AICount
		if gen.AIError != "" {
			m["aiError"] = gen.AIError
		}
	}
	return out, nil
}

func (e *mcpEnv) toolApplyFix(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a struct {
		fixArgs
		DiffHash string `json:"diffHash"`
		DryRun   *bool  `json:"dryRun"`
		Branch   *bool  `json:"branch"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	dryRun := a.DryRun == nil || *a.DryRun
	onBranch := a.Branch == nil || *a.Branch
	hash := a.DiffHash
	defer func() { e.audit("apply_fix", a.AppID, a.ItemID, hash, dryRun, err == nil, errCodeOf(err)) }()

	// The refusals, in this order. Each one is cheaper than the next and
	// none of them writes anything.
	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(app.Root) == "" {
		return nil, &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is nothing to patch"}
	}
	if !e.writable(app.Root) {
		return nil, &mcp.ToolError{Code: "read_only", Message: "this folder is not under a --write root; restart the server with --write <folder> to let apply_fix change it"}
	}
	st, err := e.state(ctx, app.ID, a.ItemID)
	if err != nil {
		return nil, err
	}
	if st == stateNeedsHuman {
		return nil, &mcp.ToolError{Code: "needs_human", Message: "this item failed verification twice; a person has to decide what happens next"}
	}
	item, err := e.resolveItem(ctx, app, a.ItemID, a.Upstream)
	if err != nil {
		return nil, err
	}
	// The hash is recomputed here, from the tree as it is now. A caller cannot
	// apply a diff nobody previewed by echoing back a hash.
	hash = tripwire.DiffHash(item.Diff)
	if hash != a.DiffHash {
		return nil, &mcp.ToolError{Code: "stale_diff", Message: "the fix now produces a different diff; run preview_fix again and review the new one"}
	}
	rows, err := e.st.LedgerFor(ctx, app.ID, a.ItemID)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.DiffHash == hash {
			return nil, &mcp.ToolError{Code: "already_applied", Message: "this diff is already applied to this item; call verify_fix"}
		}
	}

	if dryRun {
		return map[string]any{"applied": false, "dryRun": true, "diffHash": hash, "files": item.Files}, nil
	}

	res := map[string]any{"applied": true, "files": item.Files, "next": "verify_fix"}
	branch := ""
	if onBranch {
		b, from, err := item.Apply(ctx, true)
		if err != nil {
			return nil, applyError(err)
		}
		branch = b
		res["branch"] = b
		res["from"] = from
		res["next"] = "git switch " + b + " (or merge it), then verify_fix"
		res["note"] = "the fix is committed on " + b + " and the folder is still on " + from + "; check the branch out or merge it, then verify_fix"
	} else if _, _, err := item.Apply(ctx, false); err != nil {
		return nil, applyError(err)
	}
	if err := e.st.RecordApply(ctx, app.ID, a.ItemID, hash, branch); err != nil {
		if errors.Is(err, store.ErrAlreadyApplied) {
			return nil, &mcp.ToolError{Code: "already_applied", Message: "this diff is already applied to this item; call verify_fix"}
		}
		return nil, err
	}
	return res, nil
}

// applyError keeps the code a route or a patch gave a refused write. Anything
// else is a conflict: the write was refused, not the request.
func applyError(err error) error {
	var te *mcp.ToolError
	if errors.As(err, &te) {
		return te
	}
	return &mcp.ToolError{Code: "conflict", Message: err.Error()}
}

func (e *mcpEnv) toolVerifyFix(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a fixArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	defer func() { e.audit("verify_fix", a.AppID, a.ItemID, "", false, err == nil, errCodeOf(err)) }()

	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	// A fix committed on its own branch is not in the folder yet. Scanning the
	// unchanged tree would record a false still_open, so wait for the branch.
	rows, err := e.st.LedgerFor(ctx, app.ID, a.ItemID)
	if err != nil {
		return nil, err
	}
	if n := len(rows); n > 0 && rows[n-1].Branch != "" && strings.TrimSpace(app.Root) != "" {
		if contained, ok := branchInHead(ctx, app.Root, rows[n-1].Branch); ok && !contained {
			b := rows[n-1].Branch
			return map[string]any{
				"verdict": "pending_checkout",
				"branch":  b,
				"detail":  "The fix is committed on " + b + ", which is not checked out or merged here. Check it out (git switch " + b + ") or merge it, then call verify_fix again.",
				"status":  itemState(rows),
			}, nil
		}
	}

	var verdict, detail string
	switch {
	case strings.HasPrefix(a.ItemID, "D-"):
		verdict, detail, err = e.verifyDragnet(ctx, app, a.ItemID, a.Build)
	case strings.HasPrefix(a.ItemID, "R-"):
		verdict, detail, err = e.verifyRedTeam(ctx, app, a.ItemID)
	case a.ItemID == itemHardenBuild:
		verdict, detail, err = e.verifyHarden(ctx, app)
	case a.ItemID == itemCanaries:
		verdict, detail, err = e.verifyCanaries(ctx, app, a.Build)
	case a.ItemID == itemPerimeter:
		verdict, detail, err = e.verifyPerimeter(ctx, app)
	case a.ItemID == itemHonest, a.ItemID == itemTrap:
		verdict, detail, err = e.verifyProtection(ctx, app, a.ItemID)
	case carbonItemID.MatchString(a.ItemID):
		verdict, detail, err = e.verifyHardening(ctx, app, a.ItemID)
	default:
		err = &mcp.ToolError{Code: "not_found", Message: "item ids start with D- (Dragnet), R- (Red Team) or C- (Carbon hardening), or are H-build, T-canaries, P-perimeter, M-honest or M-trap"}
	}
	if err != nil {
		return nil, err
	}
	if verdict == "cannot_verify" {
		// Nothing was checked, so no verdict is recorded and the count stays.
		count := 0
		if n := len(rows); n > 0 {
			count = rows[n-1].VerifyCount
		}
		return map[string]any{
			"itemId":      a.ItemID,
			"verdict":     verdict,
			"detail":      detail,
			"verifyCount": count,
			"status":      itemState(rows),
		}, nil
	}
	row, err := e.st.RecordVerdict(ctx, app.ID, a.ItemID, verdict)
	if err != nil {
		return nil, err
	}
	status, err := e.state(ctx, app.ID, a.ItemID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"itemId":      a.ItemID,
		"verdict":     verdict,
		"detail":      detail,
		"verifyCount": row.VerifyCount,
		"status":      status,
	}, nil
}

// verifyHardening proves one Carbon plan item the way POST /api/carbon/verify
// does: the plan is loaded, the item's gates run against the working tree, and
// the result is stored with the plan's statuses updated and the after
// measurement saved when the build produced one. The MCP verdict uses the
// contract's mapping: a change that broke the app reads still_open with a detail
// starting BROKE THE APP:, so the prompt's revert rule can fire on it.
func (e *mcpEnv) verifyHardening(ctx context.Context, app store.App, itemID string) (string, string, error) {
	if strings.TrimSpace(app.Root) == "" {
		return "", "", &mcp.ToolError{Code: "conflict", Message: "this app has no source folder: Carbon verifies a folder, not a URL"}
	}
	plan, ok, err := carbon.LoadPlan(ctx, e.st, app.ID)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", &mcp.ToolError{Code: "conflict", Message: "this app has no hardening plan yet: scan it in Carbon first"}
	}
	known := false
	for _, item := range plan.Items {
		if item.ID == itemID {
			known = true
			break
		}
	}
	if !known {
		return "", "", &mcp.ToolError{Code: "not_found", Message: fmt.Sprintf("hardening item %s is not in this app's plan", itemID)}
	}

	// Run the same job POST /api/carbon/verify starts, so an HTTP verify and
	// this call cannot rewrite the plan at the same time. A job already holding
	// the app is a refused resource: the agent calls again when it finishes
	// instead of racing a second build over the same folder.
	var result carbon.VerifyResult
	job, err := carbon.Start(app.ID, carbon.JobKindVerify, func(ctx context.Context, progress carbon.Progress) error {
		var runErr error
		result, runErr = carbonVerifyRun(ctx, e.st, app, []string{itemID}, progress)
		return runErr
	})
	if err != nil {
		if errors.Is(err, carbon.ErrJobRunning) {
			return "", "", &mcp.ToolError{
				Code:    "conflict",
				Message: fmt.Sprintf("Carbon is already working on this app (%s); call verify_fix again when it finishes", job.Kind),
			}
		}
		return "", "", err
	}
	if _, err := carbon.Wait(ctx, app.ID); err != nil {
		return "", "", err
	}
	for _, v := range result.Items {
		if v.ID != itemID {
			continue
		}
		verdict, detail := carbonMCPVerdict(v)
		return verdict, detail, nil
	}
	return carbon.VerdictCannotVerify, "Sentinel's verification answered no verdict for " + itemID, nil
}

// carbonMCPVerdict maps one Carbon verdict to verify_fix's answer. A change that
// broke the app reads still_open with the BROKE THE APP: prefix the agent prompt
// looks for; cannot_verify is passed through, never rounded to a pass.
func carbonMCPVerdict(v carbon.ItemVerdict) (string, string) {
	switch v.Verdict {
	case carbon.VerdictClosed, carbon.VerdictStillOpen, carbon.VerdictCannotVerify:
		return v.Verdict, v.Detail
	case carbon.VerdictBrokeApp:
		return carbon.VerdictStillOpen, "BROKE THE APP: " + v.Detail
	}
	return carbon.VerdictCannotVerify, v.Detail
}

// branchInHead reports whether the commit at the tip of branch is contained in
// the folder's HEAD. ok is false when git cannot answer (not a repo, branch
// deleted); the caller then falls through to the normal scan.
func branchInHead(ctx context.Context, root, branch string) (contained, ok bool) {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "merge-base", "--is-ancestor", branch, "HEAD")
	err := cmd.Run()
	if err == nil {
		return true, true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return false, true // a valid answer: branch is not an ancestor of HEAD
	}
	return false, false
}

// verifyDragnet re-scans the folder and asks whether the finding is still there.
// An item that was never in a scan and never applied is refused: a missing
// finding is only "closed" when there was one to close. A logic finding's verdict
// is its module's reachability and built bundle; the folder is still re-scanned,
// so the stored report follows the fix.
func (e *mcpEnv) verifyDragnet(ctx context.Context, app store.App, itemID string, build bool) (string, string, error) {
	fp := strings.TrimPrefix(itemID, "D-")
	known := false
	var priorCategory dragnet.Category
	logicFile := ""
	if prior, ok, err := e.st.LoadReport(ctx, app.ID); err != nil {
		return "", "", err
	} else if ok {
		for _, f := range prior.Findings {
			if fixplan.DragnetItemID(f) == itemID {
				known = true
				priorCategory = f.Category
				if f.Category == dragnet.CatLogic && f.Location.File != "" && strings.TrimSpace(app.Root) != "" {
					logicFile = f.Location.File
				}
			}
		}
	}
	if !known {
		rows, err := e.st.LedgerFor(ctx, app.ID, itemID)
		if err != nil {
			return "", "", err
		}
		known = len(rows) > 0
		// A dismissed finding has left the stored report but was still a finding: a
		// fresh scan drops it again, so it verifies as closed.
		if !known && strings.HasPrefix(itemID, "D-") {
			dismissed, err := e.st.DismissedSet(ctx, app.ID)
			if err != nil {
				return "", "", err
			}
			_, known = dismissed[fp]
		}
		// A finding an earlier scan reported and a later one no longer does (an earlier
		// verify rescanned the folder after its fix) was still a finding.
		if !known && strings.HasPrefix(itemID, "D-") {
			seen, err := e.st.SeenFinding(ctx, app.ID, fp)
			if err != nil {
				return "", "", err
			}
			known = seen
		}
	}
	if !known {
		return "", "", &mcp.ToolError{Code: "not_found", Message: "no finding or applied fix has that item id on this app"}
	}
	if logicFile != "" {
		verdict, detail, err := verifyLogic(app.Root, logicFile)
		if err != nil {
			return "", "", err
		}
		if _, rerr := e.rescan(ctx, app); rerr != nil {
			detail += "; the stored report was not refreshed: " + rerr.Error()
		}
		return verdict, detail, nil
	}

	if build && !e.writable(app.Root) {
		return "cannot_verify", "build verification needs write access to this app (start the MCP server with --write)", nil
	}

	// The atoms and the suppression baseline are read before the rescan, which
	// replaces both with what it finds now.
	atoms, err := e.st.LoadAtoms(ctx, app.ID, fp)
	if err != nil {
		return "", "", err
	}
	baseline, hasBaseline, err := e.st.LoadSuppressedBaseline(ctx, app.ID, fp)
	if err != nil {
		return "", "", err
	}

	rep, err := e.rescan(ctx, app)
	if err != nil {
		return "", "", err
	}
	for _, f := range rep.Findings {
		if fixplan.DragnetItemID(f) == itemID {
			return "still_open", "a fresh scan still finds it", nil
		}
	}
	// A finding that left the report because a comment or .sentinelignore now hides
	// it has not been fixed: the suppression count grew while it vanished.
	suppressed := rep.Coverage.Suppressed.Inline + rep.Coverage.Suppressed.IgnoreFile
	if hasBaseline && suppressed > baseline {
		return "still_open", fmt.Sprintf("silenced, not fixed: the finding left the report while suppressions grew from %d to %d", baseline, suppressed), nil
	}

	// The built output is searched only when asked: the build runs the project's
	// own build script in a scratch copy, so a verify with no build reports
	// closed_source_only rather than claiming the bundle is clean.
	ran := false
	buildDetail := "built output was not checked (verify_fix with build:true checks it)"
	if build {
		scan, err := dragnet.VerifyBuild(ctx, app.Root, dragnet.BuildOptions{Atoms: atoms})
		switch {
		case errors.Is(err, dragnet.ErrBuildRefused):
			return "cannot_verify", "build refused: " + err.Error(), nil
		case err != nil:
			return "cannot_verify", "build could not run: " + err.Error(), nil
		case scan.Command == "":
			buildDetail = "no buildable command, so built output was not checked: " + scan.Reason
		case !scan.Ran:
			return "cannot_verify", "build produced no output to check: " + scan.Reason, nil
		case scan.Maps > 0:
			return "still_open", fmt.Sprintf("the built output ships %d sourcemap file(s)", scan.Maps), nil
		case dragnet.AtomsFoundIn(atoms, scan.Found):
			return "still_open", "the built output still carries the finding's content", nil
		default:
			ran = len(atoms) > 0 || priorCategory == dragnet.CatSourcemap
			buildDetail = "the built output holds none of its content and no sourcemap"
			if !ran {
				buildDetail = "this finding has no content fingerprint, so the built output could not be checked for it"
			}
		}
	}

	// A secret is clean in source once removed, but it stays exposed until its
	// credential is rotated; only a person or agent can attest that.
	secret, attested, err := e.st.RotationState(ctx, app.ID, fp)
	if err != nil {
		return "", "", err
	}
	verdict, detail := "closed", "a fresh scan no longer finds it; "+buildDetail
	if !ran {
		verdict = "closed_source_only"
	}
	if (secret || priorCategory == dragnet.CatSecret) && !attested {
		verdict = "closed_pending_rotation"
		detail = "a fresh scan no longer finds it; tell the user to rotate the credential, since only a person can mark it rotated in Sentinel; " + buildDetail
	}
	return verdict, detail, nil
}

// rescan runs a fresh Dragnet scan of the app; the scan route stores its report.
func (e *mcpEnv) rescan(ctx context.Context, app store.App) (dragnet.Report, error) {
	var rep dragnet.Report
	err := e.call(ctx, http.MethodPost, "/api/dragnet/scan", map[string]any{
		"appId": app.ID, "ai": false, "consent": false,
	}, &rep)
	return rep, err
}

// verifyLogic asks the code whether a client module is still shipped: reached
// from a client entry, or still carrying its numeric constants in dist/. With no
// client entry nothing can be proven, so the answer is cannot_verify, not closed.
func verifyLogic(root, rel string) (string, string, error) {
	lc, err := dragnet.LogicShipped(root, rel)
	if err != nil {
		return "", "", err
	}
	if lc.Entries == 0 {
		return "cannot_verify", "no client entry (index.html with a module script) was found, so reachability cannot be proven; Sentinel will not call this closed", nil
	}
	if lc.Reachable {
		chain := strings.Join(lc.Chain, " → ")
		present, err := dragnet.LogicStillPresent(root, rel)
		if err != nil {
			return "", "", err
		}
		if present {
			return "still_open", "reachable: " + chain, nil
		}
		return "closed", fmt.Sprintf("still imported (%s) but the file no longer carries the logic signal", chain), nil
	}
	verdict := "still_open"
	if lc.Closed {
		verdict = "closed"
	}
	detail := "not reachable from the client entry; no dist/ to check"
	if lc.DistChecked {
		detail = fmt.Sprintf("not reachable from the client entry; %d/%d constants in dist", lc.InDist, lc.Constants)
	}
	return verdict, detail, nil
}

// verifyRedTeam runs the live check behind one Red Team finding and takes its verdict.
func (e *mcpEnv) verifyRedTeam(ctx context.Context, app store.App, itemID string) (string, string, error) {
	if strings.TrimSpace(app.URL) == "" {
		return "", "", &mcp.ToolError{Code: "no_url", Message: "verifying a Red Team item needs the app's live address; a folder proves nothing until it is served"}
	}
	rows, err := e.st.ListVantageFindings(ctx, app.ID, "")
	if err != nil {
		return "", "", err
	}
	fp := ""
	for _, f := range rows {
		if fixplan.RedTeamItemID(f.Fingerprint) == itemID {
			fp = f.Fingerprint
			break
		}
	}
	if fp == "" {
		return "", "", &mcp.ToolError{Code: "not_found", Message: "no Red Team finding has that item id on this app"}
	}

	var out struct {
		Verdicts []struct {
			Fingerprint string `json:"fingerprint"`
			Verdict     string `json:"verdict"`
			Detail      string `json:"detail"`
		} `json:"verdicts"`
	}
	if err := e.call(ctx, http.MethodPost, "/api/vantage/verify", map[string]any{
		"appId": app.ID, "fingerprints": []string{fp},
	}, &out); err != nil {
		return "", "", err
	}
	for _, v := range out.Verdicts {
		if v.Fingerprint == fp {
			return v.Verdict, v.Detail, nil
		}
	}
	return "", "", &mcp.ToolError{Code: "internal", Message: "the verification gave no verdict for the finding"}
}

// dragnetFix finds the stored Dragnet finding an item names, and the fix Suggest
// builds for it from the tree as it is now. Only D- items have a fix here; a
// Red Team item is fixed by the agent and proven with verify_fix.
func (e *mcpEnv) dragnetFix(ctx context.Context, app store.App, itemID string) (dragnet.Finding, dragnet.Fix, error) {
	if !strings.HasPrefix(itemID, "D-") {
		return dragnet.Finding{}, dragnet.Fix{}, &mcp.ToolError{Code: "no_autofix", Message: "only Dragnet items (D-) have an automatic fix; a Red Team item is fixed by hand and checked with verify_fix"}
	}
	if strings.TrimSpace(app.Root) == "" {
		return dragnet.Finding{}, dragnet.Fix{}, &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is nothing to patch"}
	}
	rep, ok, err := e.st.LoadReport(ctx, app.ID)
	if err != nil {
		return dragnet.Finding{}, dragnet.Fix{}, err
	}
	if !ok {
		return dragnet.Finding{}, dragnet.Fix{}, &mcp.ToolError{Code: "not_found", Message: "no Dragnet scan is stored for this app; run scan first"}
	}
	var found *dragnet.Finding
	for i := range rep.Findings {
		if fixplan.DragnetItemID(rep.Findings[i]) == itemID {
			found = &rep.Findings[i]
			break
		}
	}
	if found == nil {
		return dragnet.Finding{}, dragnet.Fix{}, &mcp.ToolError{Code: "not_found", Message: "the last scan has no finding with that item id"}
	}
	fixes, err := dragnet.Suggest(app.Root, rep)
	if err != nil {
		return dragnet.Finding{}, dragnet.Fix{}, fmt.Errorf("suggesting fixes: %w", err)
	}
	for _, fx := range fixes {
		if fx.FindingID == found.ID {
			return *found, fx, nil
		}
	}
	return dragnet.Finding{}, dragnet.Fix{}, &mcp.ToolError{Code: "no_autofix", Message: "Dragnet has no automatic fix for this finding; the fix text in get_fix_plan says what to change"}
}

// Item ids that are not a finding's fingerprint: the two fixes Sentinel plans for
// a folder as a whole.
const (
	itemHardenBuild = "H-build"
	itemCanaries    = "T-canaries"
	itemPerimeter   = "P-perimeter"
	// Fortify's two protections. T-canaries is shared with plant_canaries above,
	// so one id names one item wherever it is shown.
	itemHonest = protect.ItemHonest
	itemTrap   = protect.ItemTrap
)

// carbonItemID is Carbon's plan item ids, the ^C-[a-z0-9-]+$ shape the catalog
// defines. Matching it here routes a C- id to Carbon's gates instead of letting
// it fall through to the not_found answer.
var carbonItemID = regexp.MustCompile(`^C-[a-z0-9-]+$`)

// resolvedItem is one fix the fix tools can preview, check and apply, whatever
// kind of item it is. Diff and Files are what a reviewer reads; SelfCheck proves
// the fix on a scratch copy; Apply writes it, on a branch when branch is true.
// Followups are the call sites a move_to_server fix leaves for the agent.
type resolvedItem struct {
	Kind      string
	Diff      string
	Files     []string
	Followups []string
	SelfCheck func(ctx context.Context) (any, error)
	Apply     func(ctx context.Context, branch bool) (branchName, from string, err error)
}

// resolveItem finds the fix an item names, from the tree as it is now. Every
// prefix keeps the refusals in the order the fix tools document: no_folder
// first, then whatever the item itself refuses.
func (e *mcpEnv) resolveItem(ctx context.Context, app store.App, itemID, upstream string) (resolvedItem, error) {
	switch {
	case strings.HasPrefix(itemID, "D-"):
		return e.resolveDragnet(ctx, app, itemID)
	case itemID == itemHardenBuild:
		return e.resolveHarden(ctx, app)
	case itemID == itemCanaries:
		return e.resolveCanaries(ctx, app)
	case itemID == itemPerimeter:
		return e.resolvePerimeter(ctx, app, upstream)
	case itemID == itemHonest, itemID == itemTrap:
		return e.resolveProtection(ctx, app, itemID)
	}
	return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: "only Dragnet items (D-), H-build, T-canaries, M-honest and M-trap have an automatic fix; a Red Team item is fixed by hand and checked with verify_fix"}
}

// resolveDragnet is the D- item: the stored finding and the fix Suggest builds for it.
func (e *mcpEnv) resolveDragnet(ctx context.Context, app store.App, itemID string) (resolvedItem, error) {
	finding, fx, err := e.dragnetFix(ctx, app, itemID)
	if err != nil {
		return resolvedItem{}, err
	}
	followups := fx.Followups
	if followups == nil {
		followups = []string{}
	}
	return resolvedItem{
		Kind:      fx.Kind,
		Diff:      fx.Diff,
		Files:     fx.Files,
		Followups: followups,
		SelfCheck: func(ctx context.Context) (any, error) {
			if fx.Kind == dragnet.KindMoveLogic {
				// A scratch copy with the new server file proves nothing about the
				// imports; the move is proven by verify_fix once they are switched.
				return map[string]any{"partial": true, "followups": len(followups)}, nil
			}
			return dragnet.SelfCheck(ctx, app.Root, fx, finding)
		},
		Apply: func(ctx context.Context, branch bool) (string, string, error) {
			if branch {
				return dragnet.ApplyOnBranch(app.Root, fx)
			}
			return "", "", dragnet.Apply(app.Root, fx)
		},
	}, nil
}

// resolveHarden is H-build: the Vite config at the root, hardened. Its self-check
// applies the fix to a copy and asks whether there is still anything to harden.
func (e *mcpEnv) resolveHarden(ctx context.Context, app store.App) (resolvedItem, error) {
	if strings.TrimSpace(app.Root) == "" {
		return resolvedItem{}, &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is nothing to patch"}
	}
	fx, err := dragnet.HardenBuild(app.Root)
	if dragnet.IsNoFix(err) {
		return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: "there is nothing to harden: the root has no Vite config, or the build is already hardened"}
	}
	if err != nil {
		return resolvedItem{}, err
	}
	return resolvedItem{
		Kind:  fx.Kind,
		Diff:  fx.Diff,
		Files: fx.Files,
		SelfCheck: func(ctx context.Context) (any, error) {
			dir, cleanup, err := dragnet.CopyTree(app.Root)
			if err != nil {
				return nil, err
			}
			defer cleanup()
			if err := dragnet.Apply(dir, fx); err != nil {
				return nil, err
			}
			_, err = dragnet.HardenBuild(dir)
			return map[string]any{"closed": dragnet.IsNoFix(err)}, nil
		},
		Apply: func(ctx context.Context, branch bool) (string, string, error) {
			if branch {
				return dragnet.ApplyOnBranch(app.Root, fx)
			}
			return "", "", dragnet.Apply(app.Root, fx)
		},
	}, nil
}

// resolveCanaries is T-canaries: Tripwire's patch, asked of the core so the
// diff and the write are the ones the Vantage screen shows. The core applies
// only the diff whose hash is sent, so Apply passes diffHash through.
func (e *mcpEnv) resolveCanaries(ctx context.Context, app store.App) (resolvedItem, error) {
	if strings.TrimSpace(app.Root) == "" {
		return resolvedItem{}, &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there are no source files to plant canaries in"}
	}
	var prev struct {
		Diff  string   `json:"diff"`
		Files []string `json:"files"`
	}
	if err := e.call(ctx, http.MethodPost, "/api/tripwire/patch/preview", map[string]any{"appId": app.ID}, &prev); err != nil {
		return resolvedItem{}, err
	}
	if strings.TrimSpace(prev.Diff) == "" {
		return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: "the canaries are already planted in this app"}
	}
	hash := tripwire.DiffHash(prev.Diff)
	return resolvedItem{
		Kind:  "tripwire",
		Diff:  prev.Diff,
		Files: prev.Files,
		SelfCheck: func(ctx context.Context) (any, error) {
			cans, err := tripwire.List(ctx, e.st, app.ID)
			if err != nil {
				return nil, err
			}
			// The deterministic patch plants only the marks this app has a place
			// for: a copy sentence, a storage key or a record for a data source
			// that is not JSON has to land inside a screen or a loader, which is
			// the agent's job. Places is the per-mark answer, so the self-check
			// proves exactly what the patch can and names what it cannot.
			places := tripwire.Places(app, cans)
			var planted []string
			for _, c := range cans {
				if places[c.Value] {
					planted = append(planted, c.Value)
				}
			}
			dir, cleanup, err := dragnet.CopyTree(app.Root)
			if err != nil {
				return nil, err
			}
			defer cleanup()
			scratch := app
			scratch.Root = dir
			if _, err := tripwire.Apply(scratch, cans); err != nil {
				return nil, err
			}
			dec, err := tripwire.DecodePath(dir, planted, "")
			if err != nil {
				return nil, err
			}
			hits := distinctHits(dec.Hits, planted)
			return map[string]any{
				"closed":       len(planted) > 0 && hits == len(planted),
				"marksDecoded": hits,
				"marks":        len(planted),
				"agentPlaced":  len(cans) - len(planted),
			}, nil
		},
		Apply: func(ctx context.Context, branch bool) (string, string, error) {
			var out struct {
				Branch string `json:"branch"`
				From   string `json:"from"`
			}
			err := e.call(ctx, http.MethodPost, "/api/tripwire/patch/apply", map[string]any{
				"appId": app.ID, "branch": branch, "diffHash": hash,
			}, &out)
			return out.Branch, out.From, err
		},
	}, nil
}

// distinctHits counts how many of the planted values a decode found, each once.
func distinctHits(hits []tripwire.Hit, values []string) int {
	want := map[string]bool{}
	for _, v := range values {
		want[v] = true
	}
	seen := map[string]bool{}
	for _, h := range hits {
		if want[h.Canary] {
			seen[h.Canary] = true
		}
	}
	return len(seen)
}

// perimeterRel is where protect writes the gateway config, root-relative.
const perimeterRel = "sentinel/perimeter.yaml"

// perimeterRun is the command the agent runs to start the gateway. Sentinel does
// not start processes; the caller does.
const perimeterRun = "sentinel-perimeter serve -config sentinel/perimeter.yaml"

// resolvePerimeter is P-perimeter: sentinel/perimeter.yaml that fronts upstream
// with the app's approved Maze bundle and the Vouch key when they exist. A file
// already there with other content is refused, never overwritten. The
// self-check loads the generated bytes with the gateway's own loader.
func (e *mcpEnv) resolvePerimeter(ctx context.Context, app store.App, upstream string) (resolvedItem, error) {
	if strings.TrimSpace(app.Root) == "" {
		return resolvedItem{}, &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is nothing to write a gateway config into"}
	}
	upstream = strings.TrimSpace(upstream)
	if upstream == "" {
		return resolvedItem{}, &mcp.ToolError{Code: "bad_request", Message: "upstream is required: the http:// or https:// address the gateway fronts, for example http://127.0.0.1:8080"}
	}
	gen := perimeter.GenOpts{Upstream: upstream}
	if mazeFile := filepath.Join(perimeter.DefaultMazeDir(), bundleFileName(app.Name, app.ID)+".bundle.json"); fileExists(mazeFile) {
		gen.MazeBundle = mazeFile
	}
	if key := perimeter.DefaultVouchPub(); key != "" && fileExists(key) {
		gen.VouchPub = key
	}
	body, err := perimeter.GenerateConfig(gen)
	if err != nil {
		return resolvedItem{}, &mcp.ToolError{Code: "bad_request", Message: err.Error()}
	}

	existing, err := os.ReadFile(filepath.Join(app.Root, perimeterRel))
	switch {
	case err == nil && string(existing) == string(body):
		return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: perimeterRel + " already matches this upstream: nothing to apply, run verify_fix"}
	case err == nil:
		return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: perimeterRel + " exists with other content and is not overwritten; edit it by hand or remove it, then protect again"}
	case !errors.Is(err, os.ErrNotExist):
		return resolvedItem{}, err
	}

	diff, files := dragnet.BuildPatch([]dragnet.Edit{{Path: perimeterRel, After: string(body), Create: true}})
	fx := dragnet.Fix{
		FindingID: "PROTECT",
		Title:     "Front the app with the Perimeter gateway",
		Kind:      "wire_gateway",
		Path:      perimeterRel,
		Diff:      diff,
		Files:     files,
	}
	return resolvedItem{
		Kind:  fx.Kind,
		Diff:  diff,
		Files: files,
		SelfCheck: func(ctx context.Context) (any, error) {
			return selfCheckPerimeter(body, upstream)
		},
		Apply: func(ctx context.Context, branch bool) (string, string, error) {
			if branch {
				return dragnet.ApplyOnBranch(app.Root, fx)
			}
			return "", "", dragnet.Apply(app.Root, fx)
		},
	}, nil
}

// selfCheckPerimeter writes the generated bytes to a temp file and loads them with
// LoadConfig, the same loader sentinel-perimeter serve uses. The answer says what
// the loader resolved; it holds no paths.
func selfCheckPerimeter(body []byte, upstream string) (any, error) {
	f, err := os.CreateTemp("", "perimeter-check-*.yaml")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(body); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	cfg, err := perimeter.LoadConfig(f.Name())
	if err != nil {
		return nil, err
	}
	if cfg.Upstream != upstream {
		return nil, fmt.Errorf("the generated config fronts %s, not %s", cfg.Upstream, upstream)
	}
	return map[string]any{
		"loads":      true,
		"upstream":   cfg.Upstream,
		"mazePinned": cfg.MazeBundle != "",
		"vouchGate":  cfg.VouchPub != "",
	}, nil
}

// verifyPerimeter is closed when the app's gateway answers, Sentinel's own
// self-test reaches the app through it, and no request reaches the app around
// it. A saved config is not a fix, and neither is a gateway that is up: the
// scripted client is what proves a copier cannot skip the gateway. When it
// cannot prove that, the verdict names the one thing in the way in plain words.
func (e *mcpEnv) verifyPerimeter(ctx context.Context, app store.App) (string, string, error) {
	if strings.TrimSpace(app.Root) == "" {
		return "", "", &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is no gateway config to check"}
	}

	var overview struct {
		Connected bool `json:"connected"`
		Target    *struct {
			LastError string `json:"lastError"`
		} `json:"target"`
	}
	if err := e.call(ctx, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil, &overview); err != nil {
		return "", "", err
	}
	if !overview.Connected {
		reason := "Perimeter is not connected for this app"
		if overview.Target != nil && strings.TrimSpace(overview.Target.LastError) != "" {
			reason += ": " + strings.TrimSpace(overview.Target.LastError)
		}
		return "still_open", reason + ". Start the gateway on the server, then paste its admin address in Live → Perimeter and press Connect; after that, call verify_fix again.", nil
	}

	// The self-test is run here rather than read from the store: a stored pass
	// can belong to a gateway that is no longer the one in front, and the tool
	// must answer for the path as it is now.
	var test selftestResult
	if err := e.call(ctx, http.MethodPost, "/api/perimeter/selftest", map[string]any{"app": app.ID}, &test); err != nil {
		var te *mcp.ToolError
		if errors.As(err, &te) {
			return "still_open", "Perimeter is connected, but Sentinel's self-test could not run: " + strings.TrimSpace(te.Message) + ". Fix that, then call verify_fix again.", nil
		}
		return "", "", err
	}

	if test.Bypass {
		reason := "Traffic reaches the app without going through Perimeter"
		if step := selftestStepNamed(test.Steps, "GET the app directly"); step != nil {
			reason += ": " + step.Result
		}
		return "still_open", reason + ". Serve the app only behind the gateway and close its old public address, then call verify_fix again.", nil
	}
	if !test.Pass {
		reason := "Sentinel's self-test did not prove traffic goes through the gateway"
		if step := firstFailedSelftestStep(test.Steps); step != nil {
			reason += ": " + step.What + " — " + step.Result
		}
		if action := strings.TrimSpace(test.FirstAction); action != "" && action != "none" {
			reason += " (" + action + ")"
		}
		return "still_open", reason + ". Fix that, then call verify_fix again.", nil
	}
	return "closed", "the gateway answered, Sentinel's self-test went through it, and no request reached the app around it", nil
}

// selftestStepNamed is the recorded step with this label, or nil when the test
// never got that far.
func selftestStepNamed(steps []selftestStep, what string) *selftestStep {
	for i := range steps {
		if steps[i].What == what {
			return &steps[i]
		}
	}
	return nil
}

// firstFailedSelftestStep is the first step that did not hold, in the order the
// scripted client took them: that is the line the verdict quotes.
func firstFailedSelftestStep(steps []selftestStep) *selftestStep {
	for i := range steps {
		if !steps[i].OK {
			return &steps[i]
		}
	}
	return nil
}

// protectionInputs is the pair every Fortify answer is built from: the app as the
// planner sees it, and the settings the plan is personalised with.
func (e *mcpEnv) protectionInputs(ctx context.Context, app store.App) (protect.App, protect.Settings, error) {
	row, _, err := e.st.FortifySettings(ctx, app.ID)
	if err != nil {
		return protect.App{}, protect.Settings{}, err
	}
	papp := protect.App{ID: app.ID, Name: app.Name, Root: app.Root, URL: app.URL, Kind: "url"}
	if strings.TrimSpace(app.Root) != "" {
		papp.Kind = "folder"
	}
	return papp, protect.Settings{
		CanonicalURL: row.CanonicalURL,
		Contact:      row.Contact,
		License:      row.License,
		TrapPrefix:   row.TrapPrefix,
	}, nil
}

// resolveProtection is M-honest or M-trap: the patch protect builds from the tree
// as it is now, made reviewable and applicable with the same shape every other
// fix tool answers.
//
// Applying M-trap writes code only. The trap's content is signed content, and
// publishing it is a human action in the Vantage screen: an agent that wrote its
// own decoys would be putting words on the owner's server that no person read.
func (e *mcpEnv) resolveProtection(ctx context.Context, app store.App, itemID string) (resolvedItem, error) {
	if strings.TrimSpace(app.Root) == "" {
		return resolvedItem{}, &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is no source to patch"}
	}
	papp, settings, err := e.protectionInputs(ctx, app)
	if err != nil {
		return resolvedItem{}, err
	}
	cans, err := tripwire.List(ctx, e.st, app.ID)
	if err != nil {
		return resolvedItem{}, err
	}
	// The trap middleware embeds the install's public key, so a preview of M-trap
	// needs one; generating it here is a step toward writing, and the key lives
	// beside the database rather than in the app's folder.
	pub := e.protectPublicOrCreate()
	// The prefix the middleware embeds is generated once and saved, the same way
	// the plan route resolves it, so the MCP tool and the screen never disagree.
	if settings.TrapPrefix == "" {
		plan, perr := protect.BuildPlan(ctx, papp, settings, cans, pub, nil)
		if perr != nil {
			return resolvedItem{}, perr
		}
		settings.TrapPrefix = plan.Trap.Prefix
		row, _, rerr := e.st.FortifySettings(ctx, app.ID)
		if rerr != nil {
			return resolvedItem{}, rerr
		}
		row.TrapPrefix = settings.TrapPrefix
		if rerr := e.st.SaveFortifySettings(ctx, app.ID, row); rerr != nil {
			return resolvedItem{}, rerr
		}
	}

	fx, err := protect.PatchFor(papp, settings, itemID, cans, pub)
	switch {
	case errors.Is(err, protect.ErrApplied):
		return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: "this protection is already applied to this app: nothing to write; call verify_fix"}
	case errors.Is(err, protect.ErrNotApplicable):
		return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: "this protection does not apply to this app"}
	case errors.Is(err, protect.ErrAgentOnly):
		return resolvedItem{}, &mcp.ToolError{Code: "no_autofix", Message: "Sentinel has no generator for this stack; get_fix_plan's protections carry the spec for a coding agent"}
	case err != nil:
		return resolvedItem{}, err
	}

	files := fx.Files
	if files == nil {
		files = []string{}
	}
	return resolvedItem{
		Kind:  fx.Kind,
		Diff:  fx.Diff,
		Files: files,
		SelfCheck: func(ctx context.Context) (any, error) {
			// The proof a protection gives is not a scratch-copy scan: it is
			// whether the patch would still write something after itself. A
			// scratch copy answers that for the code; the trap's published
			// content is checked by verify_fix, once a person publishes it.
			dir, cleanup, err := dragnet.CopyTree(app.Root)
			if err != nil {
				return nil, err
			}
			defer cleanup()
			if err := dragnet.Apply(dir, fx); err != nil {
				return nil, err
			}
			scratch := papp
			scratch.Root = dir
			_, perr := protect.PatchFor(scratch, settings, itemID, cans, pub)
			return map[string]any{
				"closed":     errors.Is(perr, protect.ErrApplied),
				"writesCode": true,
			}, nil
		},
		Apply: func(ctx context.Context, branch bool) (string, string, error) {
			if branch {
				return dragnet.ApplyOnBranch(app.Root, fx)
			}
			return "", "", dragnet.Apply(app.Root, fx)
		},
	}, nil
}

// verifyProtection asks protect whether one protection is closed, using the app
// as it is on disk. M-trap stays open until its content is published and its
// signature verifies: the code alone serves nothing.
func (e *mcpEnv) verifyProtection(ctx context.Context, app store.App, itemID string) (string, string, error) {
	if strings.TrimSpace(app.Root) == "" {
		return "", "", &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is no source to check"}
	}
	papp, settings, err := e.protectionInputs(ctx, app)
	if err != nil {
		return "", "", err
	}
	cans, err := tripwire.List(ctx, e.st, app.ID)
	if err != nil {
		return "", "", err
	}
	verdict, detail := protect.Verify(papp, settings, itemID, cans, e.protectPublic())
	return verdict, detail, nil
}

// protectPublic is the install's Maze public key, which the trap middleware
// embeds and every trap verification needs. A key is not created here: reading
// whether a protection is in place must not write to the user's home.
func (e *mcpEnv) protectPublic() ed25519.PublicKey {
	if _, err := os.Stat(maze.KeyPath()); err != nil {
		return nil
	}
	key, err := maze.LoadOrCreateKey()
	if err != nil {
		return nil
	}
	return key.Public().(ed25519.PublicKey)
}

// protectPublicOrCreate is protectPublic for a call that is about to build a
// patch: without a key the generated middleware could never serve its content,
// so the first preview makes one.
func (e *mcpEnv) protectPublicOrCreate() ed25519.PublicKey {
	key, err := maze.LoadOrCreateKey()
	if err != nil {
		return nil
	}
	return key.Public().(ed25519.PublicKey)
}

// fileExists reports whether p names an existing regular file.
func fileExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// verifyHarden asks the build config again. Nothing left to harden is closed.
func (e *mcpEnv) verifyHarden(ctx context.Context, app store.App) (string, string, error) {
	if strings.TrimSpace(app.Root) == "" {
		return "", "", &mcp.ToolError{Code: "no_folder", Message: "this app has no folder, so there is no build config to check"}
	}
	_, err := dragnet.HardenBuild(app.Root)
	switch {
	case dragnet.IsNoFix(err):
		return "closed", "the root's Vite config has no source maps and drops console and debugger", nil
	case err != nil:
		return "", "", err
	}
	return "still_open", "the root's Vite config still ships source maps or keeps console and debugger", nil
}

// verifyCanaries answers whether the marks actually ship, through Tripwire's own
// check so the MCP verdict and the Tripwire screen's cannot disagree.
//
// The contract's three outcomes: closed only when every mark is shipped (a build
// found it) or live (a URL served it); closed_source_only when every mark is in
// the source but the build could not run, with the reason; still_open naming the
// values that were not found at all. A mark that is merely in source is not
// protected — a bundler that drops it drops the evidence with it.
func (e *mcpEnv) verifyCanaries(ctx context.Context, app store.App, build bool) (string, string, error) {
	if strings.TrimSpace(app.Root) == "" && strings.TrimSpace(app.URL) == "" {
		return "", "", &mcp.ToolError{Code: "no_folder", Message: "this app has no folder and no address, so there is nothing to check"}
	}
	cans, err := tripwire.List(ctx, e.st, app.ID)
	if err != nil {
		return "", "", err
	}
	if len(cans) == 0 {
		return "still_open", "no canaries are planted: run plant_canaries first", nil
	}
	// A build is project code and needs a throwaway copy, so it only runs when the
	// caller asked and the folder is writable; without it the check still answers,
	// from source, and says so.
	runBuild := build && strings.TrimSpace(app.Root) != ""
	note := ""
	if runBuild && !e.writable(app.Root) {
		runBuild = false
		note = "the build was not run because this folder is not under a --write root; "
	}
	res, err := tripwire.Check(ctx, app, cans, runBuild, nil)
	if err != nil {
		return "", "", err
	}
	if err := tripwire.SaveCheck(ctx, e.st, app.ID, res); err != nil {
		return "", "", err
	}
	return canaryVerdict(res, note)
}

// canaryVerdict turns one check into the ledger's verdict vocabulary.
//
// closed needs the check to have actually measured something (a build or a live
// fetch, res.Ran) and every mark to be shipped or live. A source search alone
// proves where a mark is written, not that it survives the bundler, so it can
// close at most closed_source_only, and only with the real reason no build ran.
// A check that could not look at all is cannot_verify, never a claim. The values
// that are open are named, because "still open" without them is not actionable.
func canaryVerdict(res tripwire.CheckResult, note string) (string, string, error) {
	if res.Total == 0 {
		return "still_open", "no marks are planted for this app: run plant_canaries first", nil
	}
	// A check that filled no mark at all never looked: a site that could not be
	// read returns before it examines anything, while a source search always
	// reports every mark it was given.
	if len(res.Marks) == 0 {
		return "cannot_verify", "the check could not look: " + orDash(strings.TrimSpace(res.Reason)), nil
	}
	var shipped, inSource, missing []string
	for _, m := range res.Marks {
		switch m.Status {
		case tripwire.StatusShipped, tripwire.StatusLive:
			shipped = append(shipped, m.Value)
		case tripwire.StatusInSource:
			inSource = append(inSource, m.Value)
		default:
			missing = append(missing, m.Value)
		}
	}
	// The caller's note wins over the check's own sentence: when the build was
	// suppressed for a reason the check cannot know (no --write root, no consent),
	// Check reports "not requested", which would blame the caller for our refusal.
	reason := strings.TrimSpace(note)
	if reason == "" {
		reason = strings.TrimSpace(res.Reason)
	}

	switch {
	case len(missing) == 0 && len(inSource) == 0:
		if !res.Ran {
			// Statuses say "shipped" but nothing measured it: that cannot be
			// closed on, and the reason is what makes the verdict actionable.
			return "cannot_verify", "the marks read as shipped but no build or fetch ran: " + orDash(reason), nil
		}
		return "closed", fmt.Sprintf("all %d marks ship: %s", res.Total, shipList(res, shipped)), nil

	case len(missing) == 0:
		if res.Ran {
			// The build ran and these marks did not reach its output. They are
			// written in source that the bundler drops, which is fixable.
			detail := fmt.Sprintf("%d of %d marks are built but not in the output — move them to code that ships: %s",
				len(inSource), res.Total, joinNames(inSource))
			if reason != "" {
				detail += "; " + reason
			}
			return "still_open", detail, nil
		}
		// Every mark is in the source and no build or fetch ran: the honest answer
		// is the source-only close, with the reason the build did not happen.
		if reason == "" {
			reason = "no build or fetch was run, so shipping is unproven"
		}
		return "closed_source_only", fmt.Sprintf("all %d marks are in the source, but shipping was not verified: %s", res.Total, reason), nil

	case len(shipped) == 0 && len(inSource) == 0:
		// Every mark is absent from a source search that did run: nothing is
		// planted, which is open, not unverifiable (a check that could not look
		// returned no marks at all, above).
		detail := fmt.Sprintf("none of the %d marks are in the source: %s", res.Total, joinNames(missing))
		if reason != "" {
			detail += "; " + reason
		}
		return "still_open", detail, nil
	}

	detail := fmt.Sprintf("%d of %d marks are not in the source", len(missing), res.Total)
	if len(missing) > 0 {
		detail += ": " + joinNames(missing)
	}
	if len(inSource) > 0 {
		detail += fmt.Sprintf("; %d more are only in source and may not survive a build: %s", len(inSource), joinNames(inSource))
	}
	if reason != "" {
		detail += "; " + reason
	}
	return "still_open", detail, nil
}

// orDash is a reason, or a placeholder when none was recorded: an empty sentence
// after a colon reads as a bug.
func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "no reason was recorded"
	}
	return s
}

// joinNames lists at most eight values, so a detail stays readable while still
// naming what to go and fix.
func joinNames(xs []string) string {
	sorted := append([]string(nil), xs...)
	sort.Strings(sorted)
	if len(sorted) <= 8 {
		return strings.Join(sorted, ", ")
	}
	return strings.Join(sorted[:8], ", ") + fmt.Sprintf(" and %d more", len(sorted)-8)
}

// shipList says where the marks were found, so "closed" is not a claim without a
// source: a build and a live fetch are different evidence.
func shipList(res tripwire.CheckResult, live []string) string {
	switch res.Mode {
	case "build":
		return fmt.Sprintf("%d found in the built output", len(live))
	case "live":
		return fmt.Sprintf("%d found in what the app serves live", len(live))
	}
	return fmt.Sprintf("%d found", len(live))
}

// state says where one item stands, from its ledger rows: needs_human when it
// failed verification twice or was applied in two different ways; verified when
// the newest verdict is closed; applied when a diff was written; else open.
func (e *mcpEnv) state(ctx context.Context, appID int64, itemID string) (string, error) {
	rows, err := e.st.LedgerFor(ctx, appID, itemID)
	if err != nil {
		return "", err
	}
	return itemState(rows), nil
}

func itemState(rows []store.LedgerRow) string {
	if len(rows) == 0 {
		return stateOpen
	}
	newest := rows[len(rows)-1]
	hashes := map[string]bool{}
	for _, r := range rows {
		if r.DiffHash != "" {
			hashes[r.DiffHash] = true
		}
	}
	switch {
	case (newest.Verdict == "still_open" && newest.VerifyCount >= 2) || len(hashes) >= 2:
		return stateNeedsHuman
	case newest.Verdict == "closed":
		return stateVerified
	case newest.Verdict == "closed_source_only" || newest.Verdict == "closed_pending_rotation":
		// The source is clean, but the built output was not checked or the
		// credential is not rotated: not verified yet.
		return stateApplied
	case len(hashes) > 0:
		return stateApplied
	}
	return stateOpen
}

// writable reports whether root is inside one of the --write folders. Both sides
// are resolved through symlinks, so a link cannot point out of a write root, and
// a root with no write folders at all is read-only.
func (e *mcpEnv) writable(root string) bool {
	target, err := resolveDir(root)
	if err != nil {
		return false
	}
	for _, w := range e.writeRoots {
		if strings.TrimSpace(w) == "" {
			continue // "" would resolve to the working directory
		}
		base, err := resolveDir(w)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(base, target)
		if err != nil {
			continue
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return true
	}
	return false
}

func resolveDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// auditLine is one call in the audit file. It holds ids, a hash and an outcome,
// never a diff, a file body or a value.
type auditLine struct {
	TS       string `json:"ts"`
	Tool     string `json:"tool"`
	AppID    int64  `json:"appId"`
	ItemID   string `json:"itemId"`
	DiffHash string `json:"diffHash"`
	DryRun   bool   `json:"dryRun"`
	OK       bool   `json:"ok"`
	Error    string `json:"error"`
}

var (
	auditItemRe = regexp.MustCompile(`^(?:[DR]-[0-9a-f]{12}|H-build|T-canaries|P-perimeter|M-honest|M-trap)$`)
	auditHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// audit appends one line for a tool call. An id or hash that is not in the shape
// Sentinel issues is not written, so a mistyped value cannot leak into the file.
// A failed write is reported on stderr: stdout carries the protocol only.
func (e *mcpEnv) audit(tool string, appID int64, itemID, diffHash string, dryRun, ok bool, errCode string) {
	if !auditItemRe.MatchString(itemID) {
		itemID = ""
	}
	if !auditHashRe.MatchString(diffHash) {
		diffHash = ""
	}
	line, err := json.Marshal(auditLine{
		TS: time.Now().UTC().Format(time.RFC3339), Tool: tool, AppID: appID,
		ItemID: itemID, DiffHash: diffHash, DryRun: dryRun, OK: ok, Error: errCode,
	})
	if err != nil {
		return
	}
	p := auditPath()
	if p == "" {
		fmt.Fprintln(os.Stderr, "mcp: no audit path; a call was not recorded")
		return
	}
	if err := appendAuditLine(p, line); err != nil {
		fmt.Fprintln(os.Stderr, "mcp: audit:", err)
	}
}

func appendAuditLine(path string, line []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), auditDirMode); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, auditFileMode)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// errCodeOf is the error code a failed call reports in the audit file.
func errCodeOf(err error) string {
	if err == nil {
		return ""
	}
	var te *mcp.ToolError
	if errors.As(err, &te) {
		return te.Code
	}
	return "internal"
}

// mcpSubmitPlanCap is how many hardening plans one MCP session may submit. The
// analysis prompt asks for at most three; the cap is the hard edge behind it, so
// a loop that keeps resubmitting the same rejected plan spends its budget and
// stops, and Sentinel never measures the same app without end.
const mcpSubmitPlanCap = 10

// submitPlanSchema is the tool's input schema: the app, the agent the user picked
// and the plan in the shape carbon.AcceptPlan reads. The plan's own schema comes
// from carbon, so the ids the tool advertises are the catalog's, not a copy.
func submitPlanSchema() json.RawMessage {
	return schema(`{"appId":{"type":"integer","minimum":1},"agent":{"type":"string","minLength":1},"model":{"type":"string","minLength":1},"plan":`+string(carbon.SubmittedPlanSchema())+`}`, []string{"appId", "plan"})
}

// toolSubmitHardeningPlan takes the analysis the agent did and turns it into
// Carbon's stored plan: the same validation gates as the cloud scan (AcceptPlan),
// then the plan is saved and the app is measured, exactly as POST
// /api/carbon/measure does. A rejected plan is a tool error that lists every
// problem, so the agent can fix what was dropped and submit again. Nothing here
// writes a file in the app's folder.
func (e *mcpEnv) toolSubmitHardeningPlan(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a struct {
		AppID int64                `json:"appId"`
		Agent string               `json:"agent"`
		Model string               `json:"model"`
		Plan  carbon.SubmittedPlan `json:"plan"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	defer func() {
		e.audit("submit_hardening_plan", a.AppID, "", "", false, err == nil, errCodeOf(err))
	}()

	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	if e.submitted >= mcpSubmitPlanCap {
		return nil, &mcp.ToolError{
			Code:    "budget_spent",
			Message: fmt.Sprintf("this session has submitted %d hardening plans; the limit is %d", e.submitted, mcpSubmitPlanCap),
		}
	}

	plan, problems, err := carbon.AcceptPlan(ctx, app, a.Plan, strings.TrimSpace(a.Agent), strings.TrimSpace(a.Model))
	if errors.Is(err, carbon.ErrPlanRejected) {
		e.submitted++ // a rejected plan spends one of the session's tries
		msg := "the plan was rejected and nothing was stored"
		if len(problems) > 0 {
			msg += ": " + strings.Join(problems, "; ")
		}
		return nil, &mcp.ToolError{Code: "invalid_input", Message: msg}
	}
	if err != nil {
		return nil, err
	}
	if problems == nil {
		problems = []string{}
	}

	// The app's job slot is taken before anything is stored: the plan and its
	// measurement are one unit, so a scan, a measure or a verify already holding
	// the app refuses this submission instead of racing it over the same folder.
	// Saving the plan is the job's first step, and the tool answers only once it
	// is written; the measurement follows in the background.
	saved := make(chan error, 1)
	job, err := carbon.Start(app.ID, carbon.JobKindMeasure, func(ctx context.Context, progress carbon.Progress) error {
		if err := carbon.SavePlan(ctx, e.st, plan); err != nil {
			saved <- err
			return err
		}
		saved <- nil
		return carbonMeasureRun(e.st, app, plan)(ctx, progress)
	})
	switch {
	case errors.Is(err, carbon.ErrJobRunning):
		// Nothing was stored and the try is not spent: the same plan can be
		// submitted again once that job ends.
		return nil, &mcp.ToolError{
			Code:    "conflict",
			Message: fmt.Sprintf("Sentinel is busy with a %s on this app; submit again in a minute", job.Kind),
		}
	case err != nil:
		return nil, err
	}
	e.submitted++
	select {
	case err := <-saved:
		if err != nil {
			return nil, err
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	items := make([]map[string]any, 0, len(plan.Items))
	for _, item := range plan.Items {
		items = append(items, map[string]any{"id": item.ID, "title": item.Title})
	}
	return map[string]any{
		"accepted":  true,
		"items":     items,
		"problems":  problems,
		"measuring": true,
		"next":      "Your plan is in Sentinel → Fortify → Carbon. Do not change any file: the user starts hardening from there.",
	}, nil
}
