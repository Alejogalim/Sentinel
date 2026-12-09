package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

// mcpFixtureKey is a fake key in the shape the secret rules catch. It lives in a
// temp dir, never in demo/ or in the repo.
const mcpFixtureKey = "sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3"

// newMCPFixture is a store with one folder app whose tree leaks a key, ships a
// source map and a debug statement.
func newMCPFixture(t *testing.T) (*mcpEnv, *mcp.Server, store.App) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	config := `export const OPENAI_API_KEY = "` + mcpFixtureKey + `"` + "\n"
	if err := os.WriteFile(filepath.Join(root, "src", "config.ts"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	vite := "import { defineConfig } from 'vite'\nexport default defineConfig({\n  build: {\n    sourcemap: true,\n  },\n})\n"
	if err := os.WriteFile(filepath.Join(root, "vite.config.ts"), []byte(vite), 0o644); err != nil {
		t.Fatal(err)
	}
	// A built bundle: it ships a source map and a debug statement.
	if err := os.MkdirAll(filepath.Join(root, "dist", "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	bundle := "console.log(\"boot\");\nconst app = 1;\n//# sourceMappingURL=app.js.map\n"
	if err := os.WriteFile(filepath.Join(root, "dist", "assets", "app.js"), []byte(bundle), 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	app, err := st.CreateApp(context.Background(), store.App{Name: "fixture", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{})}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.tools(), Resources: env.resources()}
	return env, srv, app
}

// mcpReply is one tools/call answer, decoded.
type mcpReply struct {
	raw        string
	isError    bool
	structured map[string]any
	errorCode  string
}

// mcpCall runs one tools/call through Serve, as an agent's client would.
func mcpCall(t *testing.T, srv *mcp.Server, id int, name string, args string) mcpReply {
	t.Helper()
	line := `{"jsonrpc":"2.0","id":` + itoaTest(id) + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
	var out strings.Builder
	if err := srv.Serve(context.Background(), strings.NewReader(line+"\n"), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	raw := out.String()
	var resp struct {
		Result map[string]any `json:"result"`
		Error  map[string]any `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, raw)
	}
	if resp.Error != nil {
		t.Fatalf("%s: protocol error %v", name, resp.Error)
	}
	rep := mcpReply{raw: raw, isError: resp.Result["isError"] == true}
	if sc, ok := resp.Result["structuredContent"].(map[string]any); ok {
		rep.structured = sc
		if code, ok := sc["error"].(string); ok && rep.isError {
			rep.errorCode = code
		}
	}
	return rep
}

func itoaTest(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestMCPToolsAreTheReadTools(t *testing.T) {
	_, srv, _ := newMCPFixture(t)
	var out strings.Builder
	line := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if err := srv.Serve(context.Background(), strings.NewReader(line+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnly bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out.String()), &resp); err != nil {
		t.Fatal(err)
	}
	want := []string{"status", "scan", "list_findings", "get_fix_plan", "maze_status"}
	if len(resp.Result.Tools) != len(want) {
		t.Fatalf("got %d tools, want %d", len(resp.Result.Tools), len(want))
	}
	for i, name := range want {
		if resp.Result.Tools[i].Name != name {
			t.Errorf("tool %d = %s, want %s", i, resp.Result.Tools[i].Name, name)
		}
	}
}

func TestMCPScanThenFixPlanOnFixture(t *testing.T) {
	_, srv, app := newMCPFixture(t)
	args := `{"appId":` + itoaTest(int(app.ID)) + `}`

	scan := mcpCall(t, srv, 1, "scan", args)
	if scan.isError {
		t.Fatalf("scan failed: %s", scan.raw)
	}
	dragnetPart := scan.structured["dragnet"].(map[string]any)
	if n := dragnetPart["findings"].(float64); n < 2 {
		t.Fatalf("scan found %v findings on the fixture, want at least 2", n)
	}

	plan := mcpCall(t, srv, 2, "get_fix_plan", args)
	if plan.isError {
		t.Fatalf("get_fix_plan failed: %s", plan.raw)
	}
	if plan.structured["schema"] != "sentinel.fixplan/v1" {
		t.Fatalf("schema = %v", plan.structured["schema"])
	}
	items := plan.structured["items"].([]any)
	autofix := 0
	for i, raw := range items {
		it := raw.(map[string]any)
		if int(it["priority"].(float64)) != i+1 {
			t.Errorf("item %d priority = %v, want %d", i, it["priority"], i+1)
		}
		if it["status"] != "open" {
			t.Errorf("item %d status = %v", i, it["status"])
		}
		if it["patch"].(map[string]any)["autofix"] == true {
			autofix++
		}
	}
	if autofix < 1 {
		t.Fatalf("plan has no autofix item; the fixture should yield at least one")
	}
	t.Logf("MEASURE: mcp fix plan on fixture: %d items, %d autofix", len(items), autofix)

	for _, reply := range []mcpReply{scan, plan} {
		if strings.Contains(reply.raw, strings.TrimPrefix(mcpFixtureKey, "sk-proj-")) {
			t.Fatalf("raw key reached the client: %s", reply.raw)
		}
	}
}

func TestMCPListFindingsMatchesFixPlanKeys(t *testing.T) {
	_, srv, app := newMCPFixture(t)
	args := `{"appId":` + itoaTest(int(app.ID)) + `}`
	if scan := mcpCall(t, srv, 1, "scan", args); scan.isError {
		t.Fatalf("scan failed: %s", scan.raw)
	}

	list := mcpCall(t, srv, 2, "list_findings", args)
	rows := list.structured["findings"].([]any)
	keys := map[string]bool{}
	for _, r := range rows {
		row := r.(map[string]any)
		if row["source"] != "dragnet" || !strings.HasPrefix(row["key"].(string), "D-") {
			t.Errorf("row = %v, want a dragnet D- key", row)
		}
		keys[row["key"].(string)] = true
	}
	if len(keys) == 0 {
		t.Fatal("list_findings returned no rows after a scan")
	}

	plan := mcpCall(t, srv, 3, "get_fix_plan", args)
	for _, raw := range plan.structured["items"].([]any) {
		if id := raw.(map[string]any)["itemId"].(string); !keys[id] {
			t.Errorf("plan item %s is not a key list_findings showed", id)
		}
	}
}

func TestMCPFixPlanIsStableAcrossScans(t *testing.T) {
	_, srv, app := newMCPFixture(t)
	args := `{"appId":` + itoaTest(int(app.ID)) + `}`
	ids := func() []string {
		if scan := mcpCall(t, srv, 1, "scan", args); scan.isError {
			t.Fatalf("scan failed: %s", scan.raw)
		}
		plan := mcpCall(t, srv, 2, "get_fix_plan", args)
		var out []string
		for _, raw := range plan.structured["items"].([]any) {
			out = append(out, raw.(map[string]any)["itemId"].(string))
		}
		return out
	}
	first, second := ids(), ids()
	if strings.Join(first, ",") != strings.Join(second, ",") {
		t.Fatalf("item ids changed across two scans of the same tree: %v then %v", first, second)
	}
}

func TestMCPUnknownAppIsNotFound(t *testing.T) {
	_, srv, _ := newMCPFixture(t)
	for _, name := range []string{"scan", "list_findings", "get_fix_plan"} {
		got := mcpCall(t, srv, 1, name, `{"appId":999}`)
		if !got.isError || got.errorCode != "not_found" {
			t.Errorf("%s on app 999: isError=%v code=%q, want not_found", name, got.isError, got.errorCode)
		}
	}
}

func TestMCPBadArgumentsAreInvalidInput(t *testing.T) {
	_, srv, app := newMCPFixture(t)
	id := itoaTest(int(app.ID))
	cases := map[string]string{
		"list_findings bad source":    `{"appId":` + id + `,"source":"everything"}`,
		"list_findings bad severity":  `{"appId":` + id + `,"minSeverity":"meh"}`,
		"list_findings unknown field": `{"appId":` + id + `,"extra":1}`,
		"get_fix_plan missing app":    `{}`,
		"get_fix_plan bad maxItems":   `{"appId":` + id + `,"maxItems":"ten"}`,
	}
	for label, args := range cases {
		name := strings.Fields(label)[0]
		got := mcpCall(t, srv, 1, name, args)
		if !got.isError || got.errorCode != "invalid_input" {
			t.Errorf("%s: isError=%v code=%q, want invalid_input", label, got.isError, got.errorCode)
		}
	}
}

func TestMCPStatusReadsAppsAndPosture(t *testing.T) {
	_, srv, app := newMCPFixture(t)
	all := mcpCall(t, srv, 1, "status", `{}`)
	if all.isError {
		t.Fatalf("status failed: %s", all.raw)
	}
	if apps := all.structured["apps"].([]any); len(apps) != 1 {
		t.Errorf("status listed %d apps, want 1", len(apps))
	}
	if _, ok := all.structured["posture"].([]any); !ok {
		t.Errorf("posture should be a list: %v", all.structured["posture"])
	}

	one := mcpCall(t, srv, 2, "status", `{"appId":`+itoaTest(int(app.ID))+`}`)
	if one.isError {
		t.Fatalf("status for one app failed: %s", one.raw)
	}
	if one.structured["app"].(map[string]any)["name"] != "fixture" {
		t.Errorf("status for one app = %v", one.structured["app"])
	}
}

func TestMCPResourcesReadAppsAndAudit(t *testing.T) {
	_, srv, _ := newMCPFixture(t)
	t.Setenv("SENTINEL_MCP_AUDIT", filepath.Join(t.TempDir(), "missing.jsonl"))
	var out strings.Builder
	lines := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"sentinel://apps"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"sentinel://audit"}}`,
	}, "\n") + "\n"
	if err := srv.Serve(context.Background(), strings.NewReader(lines), &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(out.String()))
	var apps, audit struct {
		Result struct {
			Contents []struct {
				Text string `json:"text"`
			} `json:"contents"`
		} `json:"result"`
	}
	if err := dec.Decode(&apps); err != nil {
		t.Fatal(err)
	}
	if err := dec.Decode(&audit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(apps.Result.Contents[0].Text, `"fixture"`) {
		t.Errorf("sentinel://apps does not list the fixture: %s", apps.Result.Contents[0].Text)
	}
	if audit.Result.Contents[0].Text != "" {
		t.Errorf("sentinel://audit with no file = %q, want empty", audit.Result.Contents[0].Text)
	}
}

func TestMCPRedTeamRowsJoinTheListAndThePlan(t *testing.T) {
	env, srv, app := newMCPFixture(t)
	ctx := context.Background()
	runID, err := env.st.SaveVantageRun(ctx, store.VantageRecord{AppID: app.ID, Target: app.Root, Kind: "folder", Body: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	fs := []adversary.Finding{{
		Severity:   adversary.High,
		Category:   adversary.CatDebug,
		Title:      "Debug logging left in shipped code",
		Evidence:   "console.log(token)",
		Impact:     "impact",
		Fix:        "fix",
		Location:   adversary.Location{File: "src/config.ts", Line: 1},
		Confidence: "confirmed",
	}}
	adversary.AssignFingerprints(fs)
	if _, err := env.st.ReconcileFindings(ctx, app.ID, runID, fs, false, true, 0); err != nil {
		t.Fatal(err)
	}
	appArg := `{"appId":` + itoaTest(int(app.ID)) + `}`
	if scan := mcpCall(t, srv, 1, "scan", appArg); scan.isError {
		t.Fatalf("scan failed: %s", scan.raw)
	}

	redOnly := mcpCall(t, srv, 2, "list_findings", `{"appId":`+itoaTest(int(app.ID))+`,"source":"redteam"}`)
	rows := redOnly.structured["findings"].([]any)
	if len(rows) != 1 {
		t.Fatalf("redteam rows = %d, want 1", len(rows))
	}
	row := rows[0].(map[string]any)
	if row["source"] != "redteam" || !strings.HasPrefix(row["key"].(string), "R-") || row["title"] != "Debug logging left in shipped code" {
		t.Errorf("redteam row = %v", row)
	}

	critical := mcpCall(t, srv, 3, "list_findings", `{"appId":`+itoaTest(int(app.ID))+`,"minSeverity":"critical"}`)
	for _, r := range critical.structured["findings"].([]any) {
		if sev := r.(map[string]any)["severity"]; sev != "critical" {
			t.Errorf("minSeverity critical kept a %v row", sev)
		}
	}

	plan := mcpCall(t, srv, 4, "get_fix_plan", appArg)
	found := false
	for _, raw := range plan.structured["items"].([]any) {
		it := raw.(map[string]any)
		if it["itemId"] == row["key"] {
			found = true
			if it["source"] != "redteam" || it["patch"].(map[string]any)["shape"] != "refactor" {
				t.Errorf("red team item = %v", it)
			}
		}
	}
	if !found {
		t.Errorf("plan has no item for key %v", row["key"])
	}
}
