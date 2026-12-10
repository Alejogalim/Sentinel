package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/protect"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// mcpEnv is what the MCP tools reach the install through. Routes go through the
// core's own handler, so a tool and the screen cannot disagree about a result.
type mcpEnv struct {
	st         *store.Store
	h          http.Handler
	writeRoots []string
	readOnly   bool // no --write root: the tools that change a folder are not offered
	dismissed  int  // findings this session has dismissed as false positives, for dismiss_finding's budget
	submitted  int  // hardening plans this session has submitted, for submit_hardening_plan's budget
}

// mcpHost is the Host header the in-process calls carry. The core's guard
// checks it on the network path; these calls never reach that path.
const mcpHost = "127.0.0.1:7710"

// redTeamWait bounds how long scan waits for a live Red Team run; redTeamPoll
// is how often it asks. Vars so a test can shorten them.
var (
	redTeamWait = 300 * time.Second
	redTeamPoll = time.Second
)

// call runs one core route in-process and decodes its JSON answer into out.
// A status of 400 or more comes back as a *mcp.ToolError, so a tool passes it
// straight through.
func (e *mcpEnv) call(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr).WithContext(ctx)
	req.Host = mcpHost
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)

	if rec.Code >= http.StatusBadRequest {
		var msg struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &msg)
		if msg.Error == "" {
			msg.Error = http.StatusText(rec.Code)
		}
		return routeError(rec.Code, msg.Error)
	}
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			return fmt.Errorf("decode %s %s: %w", method, path, err)
		}
	}
	return nil
}

// routeError maps a core status to a tool error code.
func routeError(status int, msg string) *mcp.ToolError {
	switch status {
	case http.StatusNotFound:
		return &mcp.ToolError{Code: "not_found", Message: msg}
	case http.StatusBadRequest:
		return &mcp.ToolError{Code: "invalid_input", Message: msg}
	case http.StatusConflict:
		return &mcp.ToolError{Code: "conflict", Message: msg}
	case http.StatusPaymentRequired:
		return &mcp.ToolError{Code: "locked", Message: msg}
	case http.StatusBadGateway:
		return &mcp.ToolError{Code: "unreachable", Message: msg}
	default:
		return &mcp.ToolError{Code: "internal", Message: msg}
	}
}

// app loads the app a tool names. A missing or non-positive id is the caller's
// mistake; an id with no app is not_found.
func (e *mcpEnv) app(ctx context.Context, id int64) (store.App, error) {
	if id <= 0 {
		return store.App{}, &mcp.ToolError{Code: "invalid_input", Message: "appId is required"}
	}
	app, err := e.st.GetApp(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.App{}, &mcp.ToolError{Code: "not_found", Message: fmt.Sprintf("no app with id %d", id)}
	}
	return app, err
}

// decodeArgs reads a tool's arguments. Unknown fields are refused, the same as
// the input schema says.
func decodeArgs(args json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &mcp.ToolError{Code: "invalid_input", Message: err.Error()}
	}
	return nil
}

// tools lists what an agent can call. All are read-only except scan, which
// stores a report the same way the Dragnet screen does.
func (e *mcpEnv) tools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name:        "status",
			Description: "List the apps and their posture (what Red Team proved and what Dragnet found). Pass appId for one app.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1}}`, nil),
			Call:        e.toolStatus,
		},
		{
			Name:        "scan",
			Description: "Run a Dragnet scan of the app's folder or URL and store the report. With live:true and a URL, also run a Red Team attack and wait for it. Scans never send source to a cloud model.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"live":{"type":"boolean"}}`, []string{"appId"}),
			Call:        e.toolScan,
		},
		{
			Name:        "list_findings",
			Description: "List open findings: Dragnet from the last scan, Red Team from the last run. Each row has a key that get_fix_plan items reuse.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"source":{"type":"string","enum":["all","dragnet","redteam"]},"minSeverity":{"type":"string","enum":["critical","high","medium","low"]}}`, []string{"appId"}),
			Call:        e.toolListFindings,
		},
		{
			Name:        "get_fix_plan",
			Description: "Ordered fix plan (schema sentinel.fixplan/v1) from the stored findings: severity first, autofix first, at most maxItems (default 10, cap 25). Risk is reported as unknown. Also answers protections: Fortify's plan items (T-canaries, M-honest, M-trap) with their status, detail and files. They are not findings — never scored, never counted in Exposure, and not cut by maxItems — and each one is previewed and applied with preview_fix/apply_fix by its item id. A `hardening` array carries Carbon's stored plan items (C-...) for the app, empty when it was never scanned; verify_fix accepts each of those ids.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"maxItems":{"type":"integer","minimum":1,"maximum":25}}`, []string{"appId"}),
			Call:        e.toolFixPlan,
		},
		{
			Name:        "maze_status",
			Description: "What Maze published for an app and what is happening now: whether Perimeter serves the same signed bundle, the honest files the protected public URL answers, whether the app's git-tracked files leak a trap route or a canary or hidden Unicode, and the real honest reads, traps served and flagged sessions from Perimeter. Read-only; the checks carry a self-test nonce so they never score as a copier or a reader.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1}}`, []string{"appId"}),
			Call:        e.toolMazeStatus,
		},
	}
}

// toolMazeStatus calls the core's own status route, so the tool and the Maze
// screen always answer from the same reads.
func (e *mcpEnv) toolMazeStatus(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		AppID int64 `json:"appId"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if _, err := e.app(ctx, a.AppID); err != nil {
		return nil, err
	}
	var out mazeStatus
	if err := e.call(ctx, http.MethodGet, fmt.Sprintf("/api/maze/status?appId=%d", a.AppID), nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// setupTools are the tools added after the fix tools: registering an app, the
// gateway preview, and the measured numbers. None changes a folder. add_app and
// measure write or read only the store, and protect only previews.
func (e *mcpEnv) setupTools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name:        "add_app",
			Description: "Register a folder or URL as an app, so an agent working in a repo can scan and fix it. root must be an absolute existing folder. kind is web (a URL scan) or desktop (a folder scan); when omitted it is web if there is a url and desktop otherwise, the same default the store uses. If an app with the same root already exists, it is returned (created:false) instead of a duplicate.",
			InputSchema: schema(`{"name":{"type":"string","minLength":1},"root":{"type":"string","minLength":1},"url":{"type":"string","minLength":1},"kind":{"type":"string","enum":["web","desktop"]}}`, []string{"name"}),
			Call:        e.toolAddApp,
		},
		{
			Name:        "protect",
			Description: "Preview sentinel/perimeter.yaml for an app: a Perimeter gateway that fronts upstream (http or https address), with the app's approved Maze bundle and the Vouch key when they exist. Answers the apply_fix shape (itemId P-perimeter, diff, diffHash, selfCheck that loads the config) and run, the command that starts the gateway. Changes nothing; apply_fix with upstream and the diffHash writes the file.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1},"upstream":{"type":"string","minLength":1}}`, []string{"appId", "upstream"}),
			Call:        e.toolProtect,
		},
		{
			Name:        "measure",
			Description: "Every number Sentinel holds for an app, each with its source and at: the stored Dragnet score and finding count, the last Red Team run, the active canaries, the fix ledger counts, and the live Perimeter gateway counts (one gateway for all apps). Anything not measured is listed in missing, never estimated.",
			InputSchema: schema(`{"appId":{"type":"integer","minimum":1}}`, []string{"appId"}),
			Call:        e.toolMeasure,
		},
	}
}

// addAppRow is the answer to add_app: the app, and whether this call created it.
type addAppRow struct {
	App     store.App `json:"app"`
	Created bool      `json:"created"`
}

// toolAddApp registers an app through the core's POST /api/apps, the same route the
// Dragnet screen uses, unless an app with the same folder is already there.
func (e *mcpEnv) toolAddApp(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		Name string `json:"name"`
		Root string `json:"root"`
		URL  string `json:"url"`
		Kind string `json:"kind"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(a.Name)
	if name == "" {
		return nil, &mcp.ToolError{Code: "bad_request", Message: "name is required"}
	}
	root := strings.TrimSpace(a.Root)
	kind := strings.TrimSpace(a.Kind)
	if kind == "" {
		// A web app scans its URL and a desktop app scans its folder, so the
		// default follows what the app was given, as the store's own default does.
		kind = "desktop"
		if strings.TrimSpace(a.URL) != "" {
			kind = "web"
		}
	}
	if kind != "web" && kind != "desktop" {
		return nil, &mcp.ToolError{Code: "bad_request", Message: "kind must be web or desktop"}
	}

	if root != "" {
		if !filepath.IsAbs(root) {
			return nil, &mcp.ToolError{Code: "bad_request", Message: "root must be an absolute folder path"}
		}
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			return nil, &mcp.ToolError{Code: "bad_request", Message: "root must be an existing folder"}
		}
		root = filepath.Clean(root)
		want := root
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			want = resolved
		}
		apps, err := e.st.ListApps(ctx)
		if err != nil {
			return nil, err
		}
		for _, app := range apps {
			if app.Root == "" {
				continue
			}
			have, err := filepath.EvalSymlinks(app.Root)
			if err != nil {
				have = filepath.Clean(app.Root)
			}
			if have == want {
				return addAppRow{App: app, Created: false}, nil
			}
		}
	}

	var app store.App
	if err := e.call(ctx, http.MethodPost, "/api/apps", map[string]any{
		"name": name, "kind": kind, "root": root, "url": strings.TrimSpace(a.URL),
	}, &app); err != nil {
		return nil, err
	}
	return addAppRow{App: app, Created: true}, nil
}

// measured is one number in the measure answer. Source names where it came from
// and At is when it was stored, or when it was read for a value with no stored
// timestamp of its own.
type measured struct {
	Name   string    `json:"name"`
	Value  any       `json:"value"`
	Unit   string    `json:"unit,omitempty"`
	Source string    `json:"source"`
	At     time.Time `json:"at"`
}

// toolMeasure answers only what is stored or read live now. Every value below is
// a result of a query or a live call; a source that has nothing is named in
// missing, not given a number.
func (e *mcpEnv) toolMeasure(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		AppID int64 `json:"appId"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	nums := []measured{}
	missing := []string{}
	now := time.Now().UTC().Truncate(time.Second)
	add := func(name string, value any, unit, source string, at time.Time) {
		nums = append(nums, measured{Name: name, Value: value, Unit: unit, Source: source, At: at})
	}

	rep, ok, err := e.st.LoadReport(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	if ok {
		if rep.Exposure != nil {
			add("dragnet.exposure", *rep.Exposure, "", "dragnet scan (stored)", rep.ScannedAt)
		} else {
			missing = append(missing, "dragnet: not measured")
		}
		add("dragnet.structural", rep.Structural, "", "dragnet scan (stored)", rep.ScannedAt)
		add("dragnet.findings", len(rep.Findings), "", "dragnet scan (stored)", rep.ScannedAt)
	} else {
		missing = append(missing, "dragnet: never scanned")
	}

	runs, err := e.st.ListVantageRuns(ctx, app.ID, 1)
	if err != nil {
		return nil, err
	}
	if len(runs) > 0 {
		r := runs[0]
		src := fmt.Sprintf("red team run %d (stored)", r.ID)
		add("redteam.score", r.Score, "", src, r.Created)
		add("redteam.findings", r.Findings, "", src, r.Created)
	} else {
		missing = append(missing, "redteam: no run stored")
	}

	cans, err := tripwire.List(ctx, e.st, app.ID)
	if err != nil {
		return nil, err
	}
	add("tripwire.canaries", len(cans), "", "tripwire canary set (stored)", now)

	rows, err := e.st.LedgerForApp(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	byItem := map[string][]store.LedgerRow{}
	for _, r := range rows {
		byItem[r.ItemID] = append(byItem[r.ItemID], r)
	}
	counts := map[string]int{}
	for _, item := range byItem {
		counts[itemState(item)]++
	}
	const ledgerSrc = "mcp fix ledger (stored)"
	add("fixes.applied", counts[stateApplied], "", ledgerSrc, now)
	add("fixes.verified", counts[stateVerified], "", ledgerSrc, now)
	add("fixes.needs_human", counts[stateNeedsHuman], "", ledgerSrc, now)

	// Perimeter's counts belong to the gateway in front of this app, not to
	// whichever one happens to answer on loopback: read the app's own target
	// through the overview route, which probes its /status.
	var overview struct {
		Connected bool `json:"connected"`
		Status    *struct {
			Last15m struct {
				Clients  int `json:"clients"`
				Requests int `json:"requests"`
				Records  int `json:"records"`
				Stopped  int `json:"stopped"`
				Marks    int `json:"marks"`
				Attacks  int `json:"attacks"`
			} `json:"last15m"`
		} `json:"status"`
	}
	if err := e.call(ctx, http.MethodGet, fmt.Sprintf("/api/perimeter/overview?app=%d", app.ID), nil, &overview); err != nil {
		missing = append(missing, "perimeter: "+err.Error())
	} else if !overview.Connected || overview.Status == nil {
		missing = append(missing, "perimeter: not running")
	} else {
		const perimSrc = "perimeter /status (live, last 15m)"
		add("perimeter.clients", overview.Status.Last15m.Clients, "", perimSrc, now)
		add("perimeter.requests", overview.Status.Last15m.Requests, "", perimSrc, now)
		add("perimeter.records", overview.Status.Last15m.Records, "", perimSrc, now)
		add("perimeter.stopped", overview.Status.Last15m.Stopped, "", perimSrc, now)
		add("perimeter.marks", overview.Status.Last15m.Marks, "", perimSrc, now)
		add("perimeter.attacks", overview.Status.Last15m.Attacks, "", perimSrc, now)
	}
	return map[string]any{"numbers": nums, "missing": missing}, nil
}

// schema builds an object schema with no extra properties allowed.
func schema(props string, required []string) json.RawMessage {
	req := "[]"
	if len(required) > 0 {
		b, _ := json.Marshal(required)
		req = string(b)
	}
	return json.RawMessage(`{"type":"object","additionalProperties":false,"properties":` + props + `,"required":` + req + `}`)
}

func (e *mcpEnv) toolStatus(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		AppID int64 `json:"appId"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	var posture json.RawMessage
	if a.AppID != 0 {
		app, err := e.app(ctx, a.AppID)
		if err != nil {
			return nil, err
		}
		if err := e.call(ctx, http.MethodGet, fmt.Sprintf("/api/posture/%d", app.ID), nil, &posture); err != nil {
			return nil, err
		}
		return map[string]any{"app": app, "posture": posture}, nil
	}
	apps, err := e.st.ListApps(ctx)
	if err != nil {
		return nil, err
	}
	if apps == nil {
		apps = []store.App{}
	}
	if err := e.call(ctx, http.MethodGet, "/api/posture", nil, &posture); err != nil {
		return nil, err
	}
	return map[string]any{"apps": apps, "posture": posture}, nil
}

// runStatus is the part of a Red Team run status that scan reads.
type runStatus struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	Report *struct {
		Score    int               `json:"score"`
		Findings []json.RawMessage `json:"findings"`
	} `json:"report,omitempty"`
}

func (e *mcpEnv) toolScan(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		AppID int64 `json:"appId"`
		Live  bool  `json:"live"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}

	// AI is off and consent is off: nothing from the app goes to a model.
	var rep struct {
		Exposure   *int              `json:"exposure"`
		Structural int               `json:"structural"`
		Findings   []json.RawMessage `json:"findings"`
	}
	if err := e.call(ctx, http.MethodPost, "/api/dragnet/scan", map[string]any{
		"appId": app.ID, "ai": false, "consent": false,
	}, &rep); err != nil {
		return nil, err
	}
	out := map[string]any{
		"dragnet": map[string]any{"exposure": rep.Exposure, "structural": rep.Structural, "findings": len(rep.Findings)},
	}
	if a.Live && strings.TrimSpace(app.URL) != "" {
		out["redteam"] = e.redTeamRun(ctx, app.ID)
	}
	return out, nil
}

// redTeamRun starts a Vantage run and waits for it. A run that cannot start, or
// fails, is reported inside the answer: the Dragnet report is already stored
// and the caller should still get it.
func (e *mcpEnv) redTeamRun(ctx context.Context, appID int64) map[string]any {
	var st runStatus
	if err := e.call(ctx, http.MethodPost, "/api/vantage/run", map[string]any{"appId": appID}, &st); err != nil {
		return map[string]any{"status": "error", "error": err.Error()}
	}
	deadline := time.Now().Add(redTeamWait)
	for st.Status == "running" {
		if time.Now().After(deadline) {
			return map[string]any{"runId": st.ID, "status": "running"}
		}
		select {
		case <-ctx.Done():
			return map[string]any{"runId": st.ID, "status": "running"}
		case <-time.After(redTeamPoll):
		}
		if err := e.call(ctx, http.MethodGet, "/api/vantage/run?id="+url.QueryEscape(st.ID), nil, &st); err != nil {
			return map[string]any{"runId": st.ID, "status": "error", "error": err.Error()}
		}
	}
	if st.Status == "error" {
		return map[string]any{"runId": st.ID, "status": "error", "error": st.Error}
	}
	out := map[string]any{"runId": st.ID, "status": st.Status, "score": 0, "findings": 0}
	if st.Report != nil {
		out["score"] = st.Report.Score
		out["findings"] = len(st.Report.Findings)
	}
	return out
}

// findingRow is one line of list_findings. Key is the item id get_fix_plan uses.
type findingRow struct {
	Key      string `json:"key"`
	Source   string `json:"source"`
	Severity string `json:"severity"`
	Category string `json:"category"`
	Title    string `json:"title"`
	Location string `json:"location"`
	Autofix  bool   `json:"autofix"`
}

func (e *mcpEnv) toolListFindings(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		AppID       int64  `json:"appId"`
		Source      string `json:"source"`
		MinSeverity string `json:"minSeverity"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	if a.Source == "" {
		a.Source = "all"
	}
	switch a.Source {
	case "all", "dragnet", "redteam":
	default:
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "source must be all, dragnet or redteam"}
	}
	minRank := -1 // no filter unless the caller names a severity
	if a.MinSeverity != "" {
		switch a.MinSeverity {
		case "critical", "high", "medium", "low":
			minRank = fixplan.SeverityRank(a.MinSeverity)
		default:
			return nil, &mcp.ToolError{Code: "invalid_input", Message: "minSeverity must be critical, high, medium or low"}
		}
	}

	rows := []findingRow{}
	if a.Source == "all" || a.Source == "dragnet" {
		dr, err := e.dragnetRows(ctx, app)
		if err != nil {
			return nil, err
		}
		rows = append(rows, dr...)
	}
	if a.Source == "all" || a.Source == "redteam" {
		rr, err := e.redTeamRows(ctx, app.ID)
		if err != nil {
			return nil, err
		}
		rows = append(rows, rr...)
	}
	kept := rows[:0]
	for _, r := range rows {
		if minRank < 0 || fixplan.SeverityRank(r.Severity) <= minRank {
			kept = append(kept, r)
		}
	}
	return map[string]any{"appId": app.ID, "findings": kept}, nil
}

// dragnetRows lists the last Dragnet scan. An app that was never scanned has no
// rows, which is an answer, not an error.
func (e *mcpEnv) dragnetRows(ctx context.Context, app store.App) ([]findingRow, error) {
	rep, ok, err := e.st.LoadReport(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	autofix := fixedFindings(e.suggest(app, rep))
	rows := make([]findingRow, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		rows = append(rows, findingRow{
			Key:      fixplan.DragnetItemID(f),
			Source:   "dragnet",
			Severity: string(f.Severity),
			Category: string(f.Category),
			Title:    fixplan.DragnetTitle(f),
			Location: f.Location.String(),
			Autofix:  autofix[f.ID],
		})
	}
	return rows, nil
}

func (e *mcpEnv) redTeamRows(ctx context.Context, appID int64) ([]findingRow, error) {
	open, err := e.st.ListVantageFindings(ctx, appID, store.StatusOpen)
	if err != nil {
		return nil, err
	}
	rows := make([]findingRow, 0, len(open))
	for _, f := range open {
		rows = append(rows, findingRow{
			Key:      fixplan.RedTeamItemID(f.Fingerprint),
			Source:   "redteam",
			Severity: f.Severity,
			Category: f.Category,
			Title:    f.Title,
			Location: f.Location,
			Autofix:  f.Autofix,
		})
	}
	return rows, nil
}

// suggest is the fixes Dragnet can apply itself. Only a folder scan of an app
// with a folder has any; anything else is none, and a folder that cannot be
// read is logged and treated as none, so a listing does not fail over it.
func (e *mcpEnv) suggest(app store.App, rep dragnet.Report) []dragnet.Fix {
	if strings.TrimSpace(app.Root) == "" || rep.Kind != "folder" {
		return nil
	}
	fixes, err := dragnet.Suggest(app.Root, rep)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp: suggesting fixes for app %d: %v\n", app.ID, err)
		return nil
	}
	return fixes
}

// fixedFindings is the set of finding ids that have an automatic fix.
func fixedFindings(fixes []dragnet.Fix) map[string]bool {
	out := map[string]bool{}
	for _, fx := range fixes {
		out[fx.FindingID] = true
	}
	return out
}

func (e *mcpEnv) toolFixPlan(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		AppID    int64 `json:"appId"`
		MaxItems int   `json:"maxItems"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}

	var items []fixplan.Item
	rep, ok, err := e.st.LoadReport(ctx, app.ID)
	if err != nil {
		return nil, err
	}
	if ok {
		items = append(items, fixplan.FromDragnet(rep, e.suggest(app, rep))...)
	}

	open, err := e.st.ListVantageFindings(ctx, app.ID, store.StatusOpen)
	if err != nil {
		return nil, err
	}
	rt := make([]fixplan.RedTeamFinding, 0, len(open))
	for _, f := range open {
		rt = append(rt, fixplan.RedTeamFinding{
			Fingerprint: f.Fingerprint,
			Severity:    f.Severity,
			Category:    f.Category,
			Title:       f.Title,
			Location:    f.Location,
		})
	}
	items = append(items, fixplan.FromRedTeam(rt)...)

	target := app.URL
	if target == "" {
		target = app.Root
	}
	plan := fixplan.Build(app.ID, target, items, a.MaxItems, time.Now().UTC())
	for i := range plan.Items {
		status, err := e.state(ctx, app.ID, plan.Items[i].ItemID)
		if err != nil {
			return nil, err
		}
		plan.Items[i].Status = status
	}
	// Protections ride along outside the ordered list: they are not findings, so
	// they take no priority, are not cut by maxItems, and are never scored. An
	// agent working them needs the whole set.
	if prot, err := e.protections(ctx, app); err != nil {
		fmt.Fprintf(os.Stderr, "mcp: planning protections for app %d: %v\n", app.ID, err)
	} else {
		plan.Protections = prot
	}
	// Carbon's plan is additive in the same way: its items are hardening work, not
	// findings, so they are never scored or cut. A store error is logged and
	// leaves the list empty instead of failing the fix plan over it.
	hardening := []carbon.Item{}
	if hp, ok, err := carbon.LoadPlan(ctx, e.st, app.ID); err != nil {
		fmt.Fprintf(os.Stderr, "mcp: loading Carbon's plan for app %d: %v\n", app.ID, err)
	} else if ok && hp.Items != nil {
		hardening = hp.Items
	}
	return fixPlanAnswer{Plan: plan, Hardening: hardening}, nil
}

// fixPlanAnswer is the fix plan plus Carbon's hardening items. The embedded plan
// keeps the sentinel.fixplan/v1 shape byte for byte; `hardening` is additive,
// like `protections`, and never enters the ordered findings or their counts.
type fixPlanAnswer struct {
	fixplan.Plan
	Hardening []carbon.Item `json:"hardening"`
}

// protections is Fortify's plan for the app, reduced to what an agent works from.
// A folder that cannot be read is logged and left out: a fix plan must not fail
// over the protections that hang off it.
func (e *mcpEnv) protections(ctx context.Context, app store.App) ([]protect.Item, error) {
	papp, settings, err := e.protectionInputs(ctx, app)
	if err != nil {
		return nil, err
	}
	cans, err := tripwire.List(ctx, e.st, app.ID)
	if err != nil {
		return nil, err
	}
	plan, err := protect.BuildPlan(ctx, papp, settings, cans, e.protectPublic(), fortifyHTTPClient)
	if err != nil {
		return nil, err
	}
	items := plan.Items
	if items == nil {
		items = []protect.Item{}
	}
	// The prefix the middleware embeds is generated once; the plan resolved the
	// one the app would use, so it is saved here rather than on every read.
	if strings.TrimSpace(settings.TrapPrefix) == "" && plan.Trap.Prefix != "" && strings.TrimSpace(app.Root) != "" {
		row, _, rerr := e.st.FortifySettings(ctx, app.ID)
		if rerr == nil {
			row.TrapPrefix = plan.Trap.Prefix
			_ = e.st.SaveFortifySettings(ctx, app.ID, row)
		}
	}
	return items, nil
}

// resources are the two documents an agent can read without a tool call.
func (e *mcpEnv) resources() []mcp.Resource {
	return []mcp.Resource{
		{
			URI:      "sentinel://apps",
			Name:     "apps",
			MimeType: "application/json",
			Read: func(ctx context.Context) (string, error) {
				apps, err := e.st.ListApps(ctx)
				if err != nil {
					return "", err
				}
				if apps == nil {
					apps = []store.App{}
				}
				b, err := json.Marshal(apps)
				return string(b), err
			},
		},
		{
			URI:      "sentinel://audit",
			Name:     "audit",
			MimeType: "text/plain",
			Read:     readAuditTail,
		},
	}
}

// auditTailLines is how many trailing audit lines the audit resource returns.
const auditTailLines = 50

// auditPath is $SENTINEL_MCP_AUDIT, else the default under the user's data dir.
func auditPath() string {
	if p := os.Getenv("SENTINEL_MCP_AUDIT"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "sentinel", "mcp-audit.jsonl")
}

// readAuditTail returns the last lines of the audit file, or "" when there is none yet.
func readAuditTail(context.Context) (string, error) {
	p := auditPath()
	if p == "" {
		return "", nil
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > auditTailLines {
			lines = lines[1:]
		}
	}
	return strings.Join(lines, "\n"), sc.Err()
}

// emptyFS is the UI filesystem for the MCP session: there is no UI to serve.
type emptyFS struct{}

func (emptyFS) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }
