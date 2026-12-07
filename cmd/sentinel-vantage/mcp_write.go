package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
	"github.com/Alejogalim/sentinel/internal/mcp"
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
			Description: "Preview the Dragnet fix for one item (D-...): its unified diff, the diffHash apply_fix needs, and a self-check on a scratch copy of the folder that says whether the fix closes the finding. Changes nothing.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"itemId":{"type":"string","minLength":1}}`, []string{"appId", "itemId"}),
			Call:        e.toolPreviewFix,
		},
		{
			Name:        "apply_fix",
			Write:       true,
			Description: "Apply a previewed fix. dryRun defaults to true and only answers what would change. With dryRun:false it writes the fix on a new git branch (branch:false writes in place). The folder must be under a --write root, and diffHash must match the current diff from preview_fix.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"itemId":{"type":"string","minLength":1},"diffHash":{"type":"string","minLength":1},"dryRun":{"type":"boolean"},"branch":{"type":"boolean"}}`, []string{"appId", "itemId", "diffHash"}),
			Call:        e.toolApplyFix,
		},
		{
			Name:        "verify_fix",
			Description: "Check whether a fix worked: a fresh Dragnet scan for a D- item, a live Red Team re-probe for an R- item (the app needs a URL). Records the verdict. An item still open after two checks is needs_human.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"itemId":{"type":"string","minLength":1}}`, []string{"appId", "itemId"}),
			Call:        e.toolVerifyFix,
		},
	}
}

// allTools is every tool the server offers: the read tools, then the fix tools.
func (e *mcpEnv) allTools() []mcp.Tool {
	return append(e.tools(), e.writeTools()...)
}

// fixArgs is what the fix tools take. apply_fix adds its own fields.
type fixArgs struct {
	AppID  int64  `json:"appId"`
	ItemID string `json:"itemId"`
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
	finding, fx, err := e.dragnetFix(ctx, app, a.ItemID)
	if err != nil {
		return nil, err
	}
	hash = tripwire.DiffHash(fx.Diff)

	var check any
	if res, cerr := dragnet.SelfCheck(ctx, app.Root, fx, finding); cerr != nil {
		check = map[string]string{"error": cerr.Error()}
	} else {
		check = res
	}
	return map[string]any{
		"itemId":    a.ItemID,
		"kind":      fx.Kind,
		"diff":      fx.Diff,
		"files":     fx.Files,
		"diffHash":  hash,
		"selfCheck": check,
	}, nil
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
	_, fx, err := e.dragnetFix(ctx, app, a.ItemID)
	if err != nil {
		return nil, err
	}
	// The hash is recomputed here, from the tree as it is now. A caller cannot
	// apply a diff nobody previewed by echoing back a hash.
	hash = tripwire.DiffHash(fx.Diff)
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
		return map[string]any{"applied": false, "dryRun": true, "diffHash": hash, "files": fx.Files}, nil
	}

	res := map[string]any{"applied": true, "files": fx.Files, "next": "verify_fix"}
	branch := ""
	if onBranch {
		b, from, err := dragnet.ApplyOnBranch(app.Root, fx)
		if err != nil {
			return nil, &mcp.ToolError{Code: "conflict", Message: err.Error()}
		}
		branch = b
		res["branch"] = b
		res["from"] = from
		res["next"] = "git switch " + b + " (or merge it), then verify_fix"
		res["note"] = "the fix is committed on " + b + " and the folder is still on " + from + "; check the branch out or merge it, then verify_fix"
	} else if err := dragnet.Apply(app.Root, fx); err != nil {
		return nil, &mcp.ToolError{Code: "conflict", Message: err.Error()}
	}
	if err := e.st.RecordApply(ctx, app.ID, a.ItemID, hash, branch); err != nil {
		if errors.Is(err, store.ErrAlreadyApplied) {
			return nil, &mcp.ToolError{Code: "already_applied", Message: "this diff is already applied to this item; call verify_fix"}
		}
		return nil, err
	}
	return res, nil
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
		verdict, detail, err = e.verifyDragnet(ctx, app, a.ItemID)
	case strings.HasPrefix(a.ItemID, "R-"):
		verdict, detail, err = e.verifyRedTeam(ctx, app, a.ItemID)
	default:
		err = &mcp.ToolError{Code: "not_found", Message: "item ids start with D- (Dragnet) or R- (Red Team)"}
	}
	if err != nil {
		return nil, err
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
// finding is only "closed" when there was one to close.
func (e *mcpEnv) verifyDragnet(ctx context.Context, app store.App, itemID string) (string, string, error) {
	known := false
	if prior, ok, err := e.st.LoadReport(ctx, app.ID); err != nil {
		return "", "", err
	} else if ok {
		for _, f := range prior.Findings {
			if fixplan.DragnetItemID(f) == itemID {
				known = true
			}
		}
	}
	if !known {
		rows, err := e.st.LedgerFor(ctx, app.ID, itemID)
		if err != nil {
			return "", "", err
		}
		known = len(rows) > 0
	}
	if !known {
		return "", "", &mcp.ToolError{Code: "not_found", Message: "no finding or applied fix has that item id on this app"}
	}

	var rep dragnet.Report
	if err := e.call(ctx, http.MethodPost, "/api/dragnet/scan", map[string]any{
		"appId": app.ID, "ai": false, "consent": false,
	}, &rep); err != nil {
		return "", "", err
	}
	for _, f := range rep.Findings {
		if fixplan.DragnetItemID(f) == itemID {
			return "still_open", "a fresh scan still finds it", nil
		}
	}
	return "closed", "a fresh scan no longer finds it", nil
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
	auditItemRe = regexp.MustCompile(`^[DR]-[0-9a-f]{12}$`)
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
