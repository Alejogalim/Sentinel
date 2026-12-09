package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

// TestAgentLaunchAnalyzeDryRunPrompt is the Analyze with my agent contract: the
// brief names every catalog id, the MCP tool that receives the plan, and the
// rule that nothing may be modified, and it never opens a terminal.
func TestAgentLaunchAnalyzeDryRunPrompt(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	core, st := newCore(t)
	app := carbonTestApp(t, st)

	// Two scopes are still one scope: 400, and no prompt.
	res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "agent": "claude", "analyze": true, "findingId": "F-001", "dryRun": true,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("analyze plus a finding = %d (%s), want 400", res.StatusCode, payload)
	}

	res, payload = call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "agent": "claude", "model": "sonnet", "analyze": true, "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("analyze dryRun = %d (%s)", res.StatusCode, payload)
	}
	var out struct {
		Launched bool   `json:"launched"`
		Agent    string `json:"agent"`
		Model    string `json:"model"`
		Prompt   string `json:"prompt"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatal(err)
	}
	if out.Launched || out.Agent != "claude" || out.Model != "sonnet" {
		t.Fatalf("dryRun answered %+v", out)
	}
	for _, tech := range carbon.Catalog() {
		if !strings.Contains(out.Prompt, tech.ID) {
			t.Errorf("the analysis prompt is missing catalog id %s", tech.ID)
		}
	}
	for _, tech := range carbon.Theater() {
		if !strings.Contains(out.Prompt, tech.ID) {
			t.Errorf("the analysis prompt is missing theater id %s", tech.ID)
		}
	}
	wants := []string{
		"submit_hardening_plan",
		"Analysis only. Do not modify, create or delete any file",
		"No git operations",
		"No installs",
		"Your plan is in Sentinel → Fortify → Carbon",
		"at most three submissions",
		app.Root,
	}
	for _, want := range wants {
		if !strings.Contains(out.Prompt, want) {
			t.Errorf("the analysis prompt is missing %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("XDG_CACHE_HOME"), "sentinel")); !os.IsNotExist(err) {
		t.Errorf("dryRun wrote handoff files: %v", err)
	}
}

// TestAgentLaunchAnalyzeNeedsFolder: an app with no source folder cannot be
// analyzed by an agent, and the refusal is a conflict, not a prompt about "".
func TestAgentLaunchAnalyzeNeedsFolder(t *testing.T) {
	core, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "bare", Kind: "web", URL: "http://127.0.0.1:9"})
	if err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "agent": "claude", "analyze": true, "dryRun": true,
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("analyze with no folder = %d (%s), want 409", res.StatusCode, payload)
	}
	if strings.Contains(string(payload), "prompt") {
		t.Errorf("the refusal carried a prompt: %s", payload)
	}
}

// carbonAgentFixture registers an app whose folder is a tiny Vite project, and
// an MCP server with every tool over the same store, so the tool and the screen
// routes read one install.
func carbonAgentFixture(t *testing.T) (*mcpEnv, *mcp.Server, store.App) {
	t.Helper()
	_, st := newCore(t)
	root := t.TempDir()
	// No package.json: the profile still reads as a web app from index.html, and
	// there is no build command, so the measurement is instant instead of asking
	// npm for a bundler over the network.
	files := map[string]string{
		"index.html":     "<!doctype html><html><body><div id=\"root\"></div><script type=\"module\" src=\"/src/main.ts\"></script></body></html>\n",
		"vite.config.ts": "import { defineConfig } from 'vite'\nexport default defineConfig({ build: { sourcemap: true } })\n",
		"src/main.ts":    "const total = 1;\nconsole.log(total);\n",
	}
	for rel, body := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	app, err := st.CreateApp(context.Background(), store.App{Name: "agent-app", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SENTINEL_MCP_AUDIT", filepath.Join(t.TempDir(), "mcp-audit.jsonl"))
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{})}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools(), Resources: env.resources()}
	return env, srv, app
}

// submittedPlan is one plan an agent would read from the fixture app: a web
// bundle that still ships its pricing logic, cited at a real file and line.
func submittedPlan() carbon.SubmittedPlan {
	return carbon.SubmittedPlan{
		Summary: "The production bundle ships the pricing rule. Move it behind one endpoint first.",
		Items: []carbon.SubmittedItem{{
			ID:    carbon.TechServerLogic,
			Why:   "The total is computed in code the browser downloads, so a copier reads the rule.",
			Steps: []string{"Add one endpoint that returns the total.", "Delete the client copy."},
			Files: []string{"src/main.ts"},
			Evidence: []carbon.SubmittedEvidence{{
				File: "src/main.ts", Line: 1, Note: "the total computed in the shipped bundle",
			}},
		}},
	}
}

// TestMCPSubmitHardeningPlanStoresAndMeasures: the tool validates the plan with
// the same gates as the cloud scan, stores it with origin agent, and starts the
// measure job the screen polls.
func TestMCPSubmitHardeningPlanStoresAndMeasures(t *testing.T) {
	env, srv, app := carbonAgentFixture(t)

	args, err := json.Marshal(map[string]any{
		"appId": app.ID, "agent": "claude", "model": "sonnet", "plan": submittedPlan(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rep := mcpCall(t, srv, 1, "submit_hardening_plan", string(args))
	if rep.isError {
		t.Fatalf("submit_hardening_plan = %s", rep.raw)
	}
	if rep.structured["accepted"] != true {
		t.Fatalf("submit answered %s, want accepted:true", rep.raw)
	}
	if items, ok := rep.structured["items"].([]any); !ok || len(items) != 1 {
		t.Fatalf("items = %v, want the one accepted item", rep.structured["items"])
	}
	if _, ok := rep.structured["problems"].([]any); !ok {
		t.Fatalf("problems = %v, want a list", rep.structured["problems"])
	}
	if rep.structured["measuring"] != true {
		t.Fatalf("measuring = %v, want true", rep.structured["measuring"])
	}

	// The stored plan is the agent's, not a template.
	plan, ok, err := carbon.LoadPlan(context.Background(), env.st, app.ID)
	if err != nil || !ok {
		t.Fatalf("LoadPlan = %v, ok=%v", err, ok)
	}
	if plan.Origin != carbon.OriginAgent || plan.Agent != "claude" || plan.Model != "sonnet" {
		t.Fatalf("stored plan origin/agent/model = %q/%q/%q", plan.Origin, plan.Agent, plan.Model)
	}
	if len(plan.Items) != 1 || plan.Items[0].ID != carbon.TechServerLogic {
		t.Fatalf("stored items = %+v", plan.Items)
	}

	// The measurement is the app's own job, visible to GET /api/carbon/job the
	// screen polls.
	core := httptest.NewServer(env.h)
	t.Cleanup(core.Close)
	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/job?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/carbon/job = %d (%s)", res.StatusCode, payload)
	}
	var job carbon.Job
	if err := json.Unmarshal(payload, &job); err != nil {
		t.Fatal(err)
	}
	if job.Kind != carbon.JobKindMeasure {
		t.Fatalf("job after submit = %+v, want a measure job", job)
	}
	// Let the fixture finish before its temp folder is cleaned up.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, _ = carbon.Wait(ctx, app.ID)
	if ctx.Err() != nil {
		t.Fatalf("the measure job did not finish: %v", ctx.Err())
	}
}

// TestMCPSubmitHardeningPlanRejectsProblems: an invented id or a line past the
// end of the file is listed back to the agent, and nothing is stored.
func TestMCPSubmitHardeningPlanRejectsProblems(t *testing.T) {
	env, srv, app := carbonAgentFixture(t)

	// No item survives, so the whole plan is refused and the problems come back.
	bad := submittedPlan()
	bad.Items = []carbon.SubmittedItem{
		{
			ID:       "C-invented",
			Why:      "not a catalog technique",
			Steps:    []string{"do the impossible"},
			Evidence: []carbon.SubmittedEvidence{{File: "src/main.ts", Line: 1, Note: "x"}},
		},
		{
			ID:       carbon.TechSourcemaps,
			Why:      "the map ships",
			Steps:    []string{"turn it off"},
			Evidence: []carbon.SubmittedEvidence{{File: "src/main.ts", Line: 999, Note: "past the end"}},
		},
	}
	args, err := json.Marshal(map[string]any{
		"appId": app.ID, "agent": "claude", "plan": bad,
	})
	if err != nil {
		t.Fatal(err)
	}
	rep := mcpCall(t, srv, 1, "submit_hardening_plan", string(args))
	if !rep.isError {
		t.Fatalf("a plan with an invented id = %s, want an error result", rep.raw)
	}
	if rep.errorCode != "invalid_input" {
		t.Fatalf("error code = %q, want invalid_input (%s)", rep.errorCode, rep.raw)
	}
	for _, want := range []string{"C-invented", "src/main.ts:999"} {
		if !strings.Contains(rep.raw, want) {
			t.Errorf("the rejection is missing %q: %s", want, rep.raw)
		}
	}
	if _, ok, err := carbon.LoadPlan(context.Background(), env.st, app.ID); err != nil || ok {
		t.Fatalf("a rejected plan was stored: ok=%v err=%v", ok, err)
	}
}

// TestMCPSubmitHardeningPlanCapsSubmissions: the session budget is the hard edge
// behind the prompt's three-try rule.
func TestMCPSubmitHardeningPlanCapsSubmissions(t *testing.T) {
	env, srv, app := carbonAgentFixture(t)
	env.submitted = mcpSubmitPlanCap

	args, err := json.Marshal(map[string]any{"appId": app.ID, "agent": "claude", "plan": submittedPlan()})
	if err != nil {
		t.Fatal(err)
	}
	rep := mcpCall(t, srv, 1, "submit_hardening_plan", string(args))
	if !rep.isError || rep.errorCode != "budget_spent" {
		t.Fatalf("submit past the cap = %s, want budget_spent", rep.raw)
	}
	if _, ok, err := carbon.LoadPlan(context.Background(), env.st, app.ID); err != nil || ok {
		t.Fatalf("a plan was stored past the cap: ok=%v err=%v", ok, err)
	}
}

// TestAnalysisPromptIsStable keeps the brief's example valid JSON: an agent
// copies it, so a broken shape would fail on the first call, not in review.
func TestAnalysisPromptExampleIsValidJSON(t *testing.T) {
	core, st := newCore(t)
	app := carbonTestApp(t, st)
	res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "agent": "codex", "analyze": true, "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("analyze dryRun = %d (%s)", res.StatusCode, payload)
	}
	var out struct {
		Prompt string `json:"prompt"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatal(err)
	}
	const open = "```json\n"
	start := strings.Index(out.Prompt, open)
	if start < 0 {
		t.Fatal("the prompt carries no JSON example")
	}
	rest := out.Prompt[start+len(open):]
	end := strings.Index(rest, "```")
	if end < 0 {
		t.Fatal("the JSON example is not closed")
	}
	var example struct {
		AppID int64 `json:"appId"`
		Plan  struct {
			Items []struct {
				ID       string `json:"id"`
				Evidence []struct {
					File string `json:"file"`
					Line int    `json:"line"`
				} `json:"evidence"`
			} `json:"items"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(rest[:end]), &example); err != nil {
		t.Fatalf("the prompt's example is not valid JSON: %v\n%s", err, rest[:end])
	}
	if example.AppID != app.ID {
		t.Errorf("example appId = %d, want %d", example.AppID, app.ID)
	}
	if len(example.Plan.Items) == 0 {
		t.Fatal("the example plan has no items")
	}
	known := false
	for _, tech := range carbon.Catalog() {
		if tech.ID == example.Plan.Items[0].ID {
			known = true
		}
	}
	if !known {
		t.Errorf("the example names id %q, which is not in the catalog", example.Plan.Items[0].ID)
	}
	if ev := example.Plan.Items[0].Evidence; len(ev) == 0 || ev[0].File == "" || ev[0].Line < 1 {
		t.Errorf("the example evidence = %+v, want a real file and line", ev)
	}
	if !strings.Contains(out.Prompt, fmt.Sprintf("appId %d", app.ID)) {
		t.Errorf("the prompt does not name the app's id")
	}
}

// TestAgentLaunchAnalyzeStartsAReadOnlySession: the launch route writes the
// hand-off files before it opens the terminal, so the test reads the MCP config
// the agent will actually use: the server starts with no --write root.
func TestAgentLaunchAnalyzeStartsAReadOnlySession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the hand-off script is POSIX shell")
	}
	core, st := newCore(t)
	app := carbonTestApp(t, st)

	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SENTINEL_DB", "")
	// A terminal and an agent that exist but do nothing: Launch writes the files
	// before it starts the terminal, so the test never waits on either.
	bin := t.TempDir()
	for _, name := range []string{"faketerm", "claude"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SENTINEL_TERMINAL", "faketerm")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "agent": "claude", "model": "sonnet", "analyze": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("analyze launch = %d (%s)", res.StatusCode, payload)
	}
	var out struct {
		Launched bool `json:"launched"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Launched {
		t.Fatalf("launch answered %s, want launched:true", payload)
	}

	entries, err := os.ReadDir(filepath.Join(cache, "sentinel", "handoff"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("handoff dirs = %v, err = %v; want exactly one", entries, err)
	}
	raw, err := os.ReadFile(filepath.Join(cache, "sentinel", "handoff", entries[0].Name(), "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("mcp.json: %v\n%s", err, raw)
	}
	if got := cfg.MCPServers["sentinel"].Args; !slices.Equal(got, []string{"mcp"}) {
		t.Fatalf("analysis MCP args = %q, want [mcp]: the session must be read-only", got)
	}
}

// TestMCPReadOnlySessionOffersSubmitAndNotApplyFix: a read-only session lists
// submit_hardening_plan, the one change it can make (Sentinel's database), and
// leaves out the tools that change a folder.
func TestMCPReadOnlySessionOffersSubmitAndNotApplyFix(t *testing.T) {
	env, _, app := carbonAgentFixture(t)
	env.readOnly = true
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools(), Resources: env.resources()}

	var out strings.Builder
	line := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if err := srv.Serve(context.Background(), strings.NewReader(line+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out.String()), &resp); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range resp.Result.Tools {
		names[tool.Name] = true
	}
	if !names["submit_hardening_plan"] {
		t.Error("a read-only session does not offer submit_hardening_plan")
	}
	for _, gone := range []string{"apply_fix", "verify_fix", "plant_canaries", "dismiss_finding"} {
		if names[gone] {
			t.Errorf("%s is offered in a read-only session", gone)
		}
	}
	for _, keep := range []string{
		"status", "scan", "list_findings", "get_fix_plan", "add_app", "protect", "measure",
		"preview_fix", "harden_build",
	} {
		if !names[keep] {
			t.Errorf("%s is missing from a read-only session", keep)
		}
	}

	// The plan lands in Sentinel's database even with no --write root: the tool
	// stores and measures without touching a file.
	args, err := json.Marshal(map[string]any{"appId": app.ID, "agent": "claude", "plan": submittedPlan()})
	if err != nil {
		t.Fatal(err)
	}
	rep := mcpCall(t, srv, 2, "submit_hardening_plan", string(args))
	if rep.isError || rep.structured["accepted"] != true || rep.structured["measuring"] != true {
		t.Fatalf("submit in a read-only session = %s, want accepted and measuring", rep.raw)
	}
	if _, ok, err := carbon.LoadPlan(context.Background(), env.st, app.ID); err != nil || !ok {
		t.Fatalf("the read-only submission stored no plan: ok=%v err=%v", ok, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, _ = carbon.Wait(ctx, app.ID)

	// The same session with a --write root offers the app-writing tools again.
	env.readOnly = false
	env.writeRoots = []string{t.TempDir()}
	if tools := env.allTools(); !toolNamed(tools, "apply_fix") || !toolNamed(tools, "verify_fix") {
		t.Error("a session with a --write root does not offer apply_fix and verify_fix")
	}
}

// toolNamed reports whether the tool list carries name.
func toolNamed(tools []mcp.Tool, name string) bool {
	for _, tool := range tools {
		if tool.Name == name {
			return true
		}
	}
	return false
}

// TestMCPSubmitHardeningPlanBusyIsRetryableConflict: the submission reserves the
// app's job slot before it stores anything, so a running job refuses it with a
// retryable conflict, nothing is stored, no try is spent, and the same plan goes
// through once that job ends.
func TestMCPSubmitHardeningPlanBusyIsRetryableConflict(t *testing.T) {
	env, srv, app := carbonAgentFixture(t)
	release := make(chan struct{})
	if _, err := carbon.Start(app.ID, carbon.JobKindScan, func(ctx context.Context, progress carbon.Progress) error {
		<-release
		return nil
	}); err != nil {
		t.Fatalf("hold the app's job slot: %v", err)
	}
	var released bool
	t.Cleanup(func() {
		if !released {
			close(release)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, _ = carbon.Wait(ctx, app.ID)
	})

	args, err := json.Marshal(map[string]any{"appId": app.ID, "agent": "claude", "plan": submittedPlan()})
	if err != nil {
		t.Fatal(err)
	}
	rep := mcpCall(t, srv, 1, "submit_hardening_plan", string(args))
	if !rep.isError || rep.errorCode != "conflict" {
		t.Fatalf("submit while a scan runs = %s, want a conflict", rep.raw)
	}
	for _, want := range []string{"busy with a scan", "submit again in a minute"} {
		if !strings.Contains(rep.raw, want) {
			t.Errorf("the conflict is missing %q: %s", want, rep.raw)
		}
	}
	if _, ok, err := carbon.LoadPlan(context.Background(), env.st, app.ID); err != nil || ok {
		t.Fatalf("a busy submission was stored: ok=%v err=%v", ok, err)
	}
	if env.submitted != 0 {
		t.Errorf("submitted = %d, want a busy call to spend no try", env.submitted)
	}

	// The slot frees: the same plan is accepted and measured.
	close(release)
	released = true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := carbon.Wait(ctx, app.ID); err != nil {
		t.Fatalf("scan job: %v", err)
	}
	rep = mcpCall(t, srv, 1, "submit_hardening_plan", string(args))
	if rep.isError || rep.structured["accepted"] != true || rep.structured["measuring"] != true {
		t.Fatalf("submit after the job = %s, want accepted and measuring", rep.raw)
	}
	if env.submitted != 1 {
		t.Errorf("submitted = %d, want the accepted plan to spend one try", env.submitted)
	}
	plan, ok, err := carbon.LoadPlan(context.Background(), env.st, app.ID)
	if err != nil || !ok {
		t.Fatalf("the accepted plan was not stored: ok=%v err=%v", ok, err)
	}
	if plan.Origin != carbon.OriginAgent {
		t.Errorf("stored plan origin = %q, want agent", plan.Origin)
	}
	// Let the measure job finish before the fixture's folder is removed.
	_, _ = carbon.Wait(ctx, app.ID)
}
