package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

// carbonTestApp writes a tiny Vite project and registers it as a folder app. It
// has no build script on purpose: Scan and its template plan are what the route
// tests need, and a measurement that finds nothing to build must stay instant
// and deterministic instead of running npm.
func carbonTestApp(t *testing.T, st *store.Store) store.App {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"package.json":   `{"name":"tiny-app","private":true,"devDependencies":{"vite":"7"}}` + "\n",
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
	app, err := st.CreateApp(context.Background(), store.App{Name: "tiny", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

// carbonTestBareApp registers a folder with no manifest. A scan on it is the
// smallest real run: a profile the templates can filter, and a measurement that
// finds no build command, so the job finishes in a moment.
func carbonTestBareApp(t *testing.T, st *store.Store) store.App {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("a tiny app with no manifest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	app, err := st.CreateApp(context.Background(), store.App{Name: "tiny", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	return app
}

// carbonTestWaitJob polls GET /api/carbon/job the way the screen does.
func carbonTestWaitJob(t *testing.T, core *httptest.Server, appID int64, timeout time.Duration) carbon.Job {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last carbon.Job
	for time.Now().Before(deadline) {
		res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/job?appId=%d", appID), nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/carbon/job = %d (%s)", res.StatusCode, payload)
		}
		if err := json.Unmarshal(payload, &last); err != nil {
			t.Fatalf("job body: %v (%s)", err, payload)
		}
		if last.State != carbon.JobStateRunning {
			return last
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("job for app %d still running after %s: %+v", appID, timeout, last)
	return carbon.Job{}
}

func TestCarbonV2ScanJobWritesTemplatePlan(t *testing.T) {
	t.Setenv("SENTINEL_AI_KEY", "")
	t.Setenv("SENTINEL_AI_PROVIDER", "")
	t.Setenv("SENTINEL_AI_BASE_URL", "")
	t.Setenv("SENTINEL_AI_MODEL", "")
	core, st := newCore(t)
	app := carbonTestBareApp(t, st)

	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/plan?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("plan before the first scan = %d (%s), want 404", res.StatusCode, payload)
	}

	res, payload = call(t, core, http.MethodPost, "/api/carbon/scan", map[string]any{"appId": app.ID + 999})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("scan of an unknown app = %d (%s), want 404", res.StatusCode, payload)
	}

	folderless, err := st.CreateApp(context.Background(), store.App{Name: "bare", Kind: "desktop"})
	if err != nil {
		t.Fatal(err)
	}
	res, payload = call(t, core, http.MethodPost, "/api/carbon/scan", map[string]any{"appId": folderless.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("scan of an app with no folder = %d (%s), want 409", res.StatusCode, payload)
	}

	res, payload = call(t, core, http.MethodPost, "/api/carbon/scan", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/carbon/scan = %d (%s), want 202", res.StatusCode, payload)
	}
	var started carbon.Job
	if err := json.Unmarshal(payload, &started); err != nil {
		t.Fatal(err)
	}
	if started.AppID != app.ID || started.Kind != carbon.JobKindScan || started.State != carbon.JobStateRunning {
		t.Fatalf("scan answered %+v", started)
	}

	done := carbonTestWaitJob(t, core, app.ID, 90*time.Second)
	if done.State != carbon.JobStateDone {
		t.Fatalf("scan job = %+v", done)
	}
	if len(done.Steps) == 0 {
		t.Fatal("a scan that ran reports no steps")
	}

	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/plan?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/carbon/plan = %d (%s)", res.StatusCode, payload)
	}
	var plan carbon.Plan
	if err := json.Unmarshal(payload, &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Origin != carbon.OriginTemplate {
		t.Fatalf("plan origin = %q, want %q with no provider", plan.Origin, carbon.OriginTemplate)
	}
	if plan.AppID != app.ID {
		t.Fatalf("plan appId = %d, want %d", plan.AppID, app.ID)
	}

	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/measurements?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/carbon/measurements = %d (%s)", res.StatusCode, payload)
	}
	var measurements []carbon.Measurement
	if err := json.Unmarshal(payload, &measurements); err != nil {
		t.Fatalf("measurements is not a list: %v (%s)", err, payload)
	}

	res, _ = call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/verify?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("verify before any run = %d, want 404", res.StatusCode)
	}

	// The finished job no longer blocks the app: a second scan starts.
	res, payload = call(t, core, http.MethodPost, "/api/carbon/scan", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("second scan = %d (%s), want 202", res.StatusCode, payload)
	}
	if done := carbonTestWaitJob(t, core, app.ID, 90*time.Second); done.State != carbon.JobStateDone {
		t.Fatalf("second scan job = %+v", done)
	}
}

func TestCarbonV2ScanConflictWhileAJobRuns(t *testing.T) {
	t.Setenv("SENTINEL_AI_KEY", "")
	core, st := newCore(t)
	app := carbonTestApp(t, st)

	started := make(chan struct{})
	release := make(chan struct{})
	if _, err := carbon.Start(app.ID, carbon.JobKindScan, func(ctx context.Context, progress carbon.Progress) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-started

	res, payload := call(t, core, http.MethodPost, "/api/carbon/scan", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("scan while a job runs = %d (%s), want 409", res.StatusCode, payload)
	}
	var conflict struct {
		Error string     `json:"error"`
		Job   carbon.Job `json:"job"`
	}
	if err := json.Unmarshal(payload, &conflict); err != nil {
		t.Fatal(err)
	}
	if conflict.Error == "" || conflict.Job.State != carbon.JobStateRunning || conflict.Job.Kind != carbon.JobKindScan {
		t.Fatalf("409 body = %+v", conflict)
	}

	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if job, ok := carbon.Get(app.ID); ok && job.State != carbon.JobStateRunning {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the started job never finished")
}

func TestCarbonV2VerifyResolvesPlanItems(t *testing.T) {
	core, st := newCore(t)
	app := carbonTestApp(t, st)

	res, payload := call(t, core, http.MethodPost, "/api/carbon/verify", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("verify with no plan = %d (%s), want 404", res.StatusCode, payload)
	}

	plan := carbon.Plan{
		AppID:  app.ID,
		Origin: carbon.OriginTemplate,
		Items: []carbon.Item{{
			ID: carbon.TechSourcemaps, Title: "Turn source maps off", Status: carbon.ItemPlanned,
		}},
	}
	if err := carbon.SavePlan(context.Background(), st, plan); err != nil {
		t.Fatalf("SavePlan: %v", err)
	}
	res, payload = call(t, core, http.MethodPost, "/api/carbon/verify", map[string]any{"appId": app.ID, "ids": []string{"C-not-an-item"}})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("verify of an unknown item = %d (%s), want 404", res.StatusCode, payload)
	}

	clear, err := st.CreateApp(context.Background(), store.App{Name: "clear", Kind: "desktop"})
	if err != nil {
		t.Fatal(err)
	}
	res, _ = call(t, core, http.MethodPost, "/api/carbon/verify", map[string]any{"appId": clear.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("verify of an app with no folder = %d, want 409", res.StatusCode)
	}
}

func TestMCPCarbonVerifyBusyWhileAJobRuns(t *testing.T) {
	core, st := newCore(t)
	app := carbonTestApp(t, st)
	if err := carbon.SavePlan(context.Background(), st, carbonTestPlan(app.ID)); err != nil {
		t.Fatalf("SavePlan: %v", err)
	}
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), nil)}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools()}

	started := make(chan struct{})
	release := make(chan struct{})
	if _, err := carbon.Start(app.ID, carbon.JobKindScan, func(ctx context.Context, progress carbon.Progress) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-started
	released := false
	releaseJob := func() {
		if !released {
			released = true
			close(release)
		}
	}
	defer releaseJob()

	rep := mcpCall(t, srv, 1, "verify_fix", fmt.Sprintf(`{"appId":%d,"itemId":%q}`, app.ID, carbon.TechSourcemaps))
	if !rep.isError || rep.errorCode != "conflict" {
		t.Fatalf("verify while a job runs = %s, want a conflict error", rep.raw)
	}
	want := "Carbon is already working on this app (scan); call verify_fix again when it finishes"
	if !strings.Contains(rep.raw, want) {
		t.Fatalf("verify while a job runs = %s, want %q", rep.raw, want)
	}

	// The refused call started no second job: the scan is still the one running.
	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/job?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/carbon/job = %d (%s)", res.StatusCode, payload)
	}
	var job carbon.Job
	if err := json.Unmarshal(payload, &job); err != nil {
		t.Fatal(err)
	}
	if job.Kind != carbon.JobKindScan || job.State != carbon.JobStateRunning {
		t.Fatalf("job after the refused verify = %+v, want the running scan", job)
	}

	releaseJob()
	if _, err := carbon.Wait(context.Background(), app.ID); err != nil {
		t.Fatalf("Wait for the scan: %v", err)
	}
}

func TestMCPCarbonVerifyRunsAsTheVerifyJob(t *testing.T) {
	core, st := newCore(t)
	app := carbonTestBareApp(t, st)
	if err := carbon.SavePlan(context.Background(), st, carbonTestPlan(app.ID)); err != nil {
		t.Fatalf("SavePlan: %v", err)
	}
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), nil)}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools()}

	rep := mcpCall(t, srv, 1, "verify_fix", fmt.Sprintf(`{"appId":%d,"itemId":%q}`, app.ID, carbon.TechSourcemaps))
	if rep.isError {
		t.Fatalf("verify_fix = %s", rep.raw)
	}

	// The MCP verification is the app's job, visible to the screen that polls it.
	res, payload := call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/job?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/carbon/job = %d (%s)", res.StatusCode, payload)
	}
	var job carbon.Job
	if err := json.Unmarshal(payload, &job); err != nil {
		t.Fatal(err)
	}
	if job.Kind != carbon.JobKindVerify || job.State != carbon.JobStateDone {
		t.Fatalf("job after MCP verify = %+v, want a done verify job", job)
	}

	// The job stored the verification, so the screen's read sees it.
	res, payload = call(t, core, http.MethodGet, fmt.Sprintf("/api/carbon/verify?appId=%d", app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/carbon/verify = %d (%s), want the stored result", res.StatusCode, payload)
	}
}

// carbonTestPlan is the stored plan the handoff and MCP tests resolve ids in.
func carbonTestPlan(appID int64) carbon.Plan {
	return carbon.Plan{
		AppID:  appID,
		Origin: carbon.OriginTemplate,
		Items: []carbon.Item{
			{
				ID: carbon.TechServerLogic, Title: "Move pricing to your server",
				Why: "The pricing table ships in the bundle.", Protects: "AI agents reading your bundle",
				Strength: carbon.LevelHigh, Risk: carbon.LevelHigh,
				Evidence: []carbon.Evidence{{File: "src/main.ts", Line: 1, Note: "the price table"}},
				Files:    []string{"src/main.ts"}, Steps: []string{"Move it behind an API"},
				Status: carbon.ItemPlanned,
			},
			{
				ID: carbon.TechSourcemaps, Title: "Turn source maps off",
				Why: "A public .map hands over the original source.", Protects: "a copier recovering your source",
				Strength: carbon.LevelMedium, Risk: carbon.LevelLow,
				Evidence: []carbon.Evidence{{File: "vite.config.ts", Line: 2, Note: "sourcemap: true"}},
				Files:    []string{"vite.config.ts"}, Steps: []string{"Set build.sourcemap to false"},
				Status: carbon.ItemPlanned,
			},
		},
	}
}

func TestAgentLaunchHardeningIdsDryRun(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	core, st := newCore(t)
	app := carbonTestApp(t, st)

	// No stored plan is a conflict: the prompt would describe nothing.
	res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "hardeningIds": []string{carbon.TechSourcemaps}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("launch with no plan = %d (%s), want 409", res.StatusCode, payload)
	}

	if err := carbon.SavePlan(context.Background(), st, carbonTestPlan(app.ID)); err != nil {
		t.Fatalf("SavePlan: %v", err)
	}

	res, payload = call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "hardeningIds": []string{"C-not-an-item"}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("launch with an unknown item = %d (%s), want 404", res.StatusCode, payload)
	}

	res, payload = call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "hardeningIds": []string{carbon.TechSourcemaps}, "protectionIds": []string{"M-honest"},
		"agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("two scopes = %d (%s), want 400", res.StatusCode, payload)
	}

	res, payload = call(t, core, http.MethodPost, "/api/dragnet/agent/launch", map[string]any{
		"appId": app.ID, "hardeningIds": []string{carbon.TechSourcemaps}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("hardening dryRun = %d (%s)", res.StatusCode, payload)
	}
	var out struct {
		Launched bool   `json:"launched"`
		Prompt   string `json:"prompt"`
		Count    int    `json:"count"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatal(err)
	}
	if out.Launched || out.Count != 1 {
		t.Fatalf("dryRun answered %+v", out)
	}
	for _, want := range []string{carbon.TechSourcemaps, "sentinel/carbon-", "git revert", "BROKE THE APP", "vite.config.ts:2"} {
		if !strings.Contains(out.Prompt, want) {
			t.Errorf("hardening prompt is missing %q", want)
		}
	}
	if strings.Contains(out.Prompt, carbon.TechServerLogic) {
		t.Error("the prompt carries only the item the caller named")
	}
}

func TestHardeningMCPVerdictMapping(t *testing.T) {
	cases := []struct {
		verdict    string
		detail     string
		want       string
		wantDetail string
	}{
		{carbon.VerdictClosed, "pricing moved", carbon.VerdictClosed, "pricing moved"},
		{carbon.VerdictStillOpen, "still in the bundle", carbon.VerdictStillOpen, "still in the bundle"},
		{carbon.VerdictCannotVerify, "no build command", carbon.VerdictCannotVerify, "no build command"},
		{carbon.VerdictBrokeApp, "tests failed", carbon.VerdictStillOpen, "BROKE THE APP: tests failed"},
	}
	for _, tc := range cases {
		t.Run(tc.verdict, func(t *testing.T) {
			gotVerdict, gotDetail := carbonMCPVerdict(carbon.ItemVerdict{
				ID: carbon.TechServerLogic, Verdict: tc.verdict, Detail: tc.detail,
			})
			if gotVerdict != tc.want {
				t.Fatalf("verdict = %q, want %q", gotVerdict, tc.want)
			}
			if gotDetail != tc.wantDetail {
				t.Fatalf("detail = %q, want %q", gotDetail, tc.wantDetail)
			}
		})
	}
}

func TestMCPFixPlanCarriesHardening(t *testing.T) {
	env, srv, app := newMCPFixture(t)
	args := `{"appId":` + itoaTest(int(app.ID)) + `}`

	first := mcpCall(t, srv, 1, "get_fix_plan", args)
	if first.isError {
		t.Fatalf("get_fix_plan failed: %s", first.raw)
	}
	list, ok := first.structured["hardening"].([]any)
	if !ok {
		t.Fatalf("get_fix_plan has no hardening list: %s", first.raw)
	}
	if len(list) != 0 {
		t.Fatalf("hardening before the first scan = %v, want []", list)
	}

	if err := carbon.SavePlan(context.Background(), env.st, carbonTestPlan(app.ID)); err != nil {
		t.Fatalf("SavePlan: %v", err)
	}
	second := mcpCall(t, srv, 2, "get_fix_plan", args)
	if second.isError {
		t.Fatalf("get_fix_plan failed: %s", second.raw)
	}
	if second.structured["schema"] != "sentinel.fixplan/v1" {
		t.Fatalf("the fix plan shape changed: %s", second.raw)
	}
	list, ok = second.structured["hardening"].([]any)
	if !ok || len(list) != 2 {
		t.Fatalf("hardening = %v, want the two stored items", second.structured["hardening"])
	}
	item, _ := list[0].(map[string]any)
	if item["id"] != carbon.TechServerLogic {
		t.Fatalf("first hardening item = %v", item["id"])
	}
}
