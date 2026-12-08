package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

const dismissReason = "fixture used by the test suite, never shipped"

// dismissFixture is an MCP session with no --write root over one app whose
// folder holds the given files. dismiss_finding must work here.
func dismissFixture(t *testing.T, files map[string]string) writeFixture {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("SENTINEL_MCP_AUDIT", audit)

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	app, err := st.CreateApp(context.Background(), store.App{Name: "fx", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{})}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools(), Resources: env.resources()}
	return writeFixture{env: env, srv: srv, app: app, repo: root, audit: audit}
}

// dismissItems scans the app and returns the item ids of its open Dragnet findings.
func dismissItems(t *testing.T, f writeFixture) []string {
	t.Helper()
	appArg := map[string]any{"appId": f.app.ID}
	if s := f.callTool(t, "scan", appArg); s.isError {
		t.Fatalf("scan failed: %s", s.raw)
	}
	list := f.callTool(t, "list_findings", appArg)
	var out []string
	for _, r := range list.structured["findings"].([]any) {
		key := r.(map[string]any)["key"].(string)
		if strings.HasPrefix(key, "D-") {
			out = append(out, key)
		}
	}
	return out
}

func dismissArgs(f writeFixture, item, reason string) map[string]any {
	return map[string]any{"appId": f.app.ID, "itemId": item, "reason": reason}
}

func TestMCPDismissFindingRecordsTheAgentAndLeavesTheReport(t *testing.T) {
	f := dismissFixture(t, map[string]string{"src/app.js": "export function run() {\n  debugger;\n  return 1;\n}\n"})
	items := dismissItems(t, f)
	if len(items) != 1 {
		t.Fatalf("want 1 open Dragnet item, got %v", items)
	}

	r := f.callTool(t, "dismiss_finding", dismissArgs(f, items[0], dismissReason))
	if r.isError || r.structured["dismissed"] != true {
		t.Fatalf("dismiss_finding: %s", r.raw)
	}
	if after := dismissItems(t, f); len(after) != 0 {
		t.Errorf("open items after dismissal = %v; a later scan must not bring it back", after)
	}

	ds, err := f.env.st.ListDismissals(context.Background(), f.app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 1 || ds[0].Source != store.DismissedByAgent || ds[0].Reason != dismissReason {
		t.Fatalf("dismissals = %+v; want one agent dismissal with the reason", ds)
	}

	audit, err := os.ReadFile(f.audit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), `"tool":"dismiss_finding"`) || !strings.Contains(string(audit), `"ok":true`) {
		t.Errorf("audit lacks a successful dismiss_finding line:\n%s", audit)
	}
	if strings.Contains(string(audit), dismissReason) {
		t.Errorf("audit holds the reason text:\n%s", audit)
	}
}

func TestMCPDismissFindingRefusesBadInput(t *testing.T) {
	f := dismissFixture(t, map[string]string{"src/app.js": "export function run() {\n  debugger;\n  return 1;\n}\n"})
	items := dismissItems(t, f)
	if len(items) != 1 {
		t.Fatalf("want 1 open Dragnet item, got %v", items)
	}

	cases := []struct {
		name   string
		item   string
		reason string
		code   string
	}{
		{"item with no open finding", "D-000000000000", dismissReason, "not_found"},
		{"reason under 20 characters", items[0], "too short", "invalid_input"},
		{"reason that is only spaces", items[0], strings.Repeat(" ", 25), "invalid_input"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := f.callTool(t, "dismiss_finding", dismissArgs(f, c.item, c.reason))
			if !r.isError || r.errorCode != c.code {
				t.Fatalf("got %s; want error %q", r.raw, c.code)
			}
		})
	}
	ds, err := f.env.st.ListDismissals(context.Background(), f.app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 0 {
		t.Errorf("refused calls stored %d dismissals", len(ds))
	}
}

// A leaked credential stays real until rotated, so an agent cannot dismiss it;
// only a person can.
func TestMCPDismissFindingRefusesSecrets(t *testing.T) {
	f := dismissFixture(t, map[string]string{"src/config.js": "export const key = \"" + dismissAWSKey + "\";\n"})
	items := dismissItems(t, f)
	if len(items) != 1 {
		t.Fatalf("want 1 open Dragnet item, got %v", items)
	}
	r := f.callTool(t, "dismiss_finding", dismissArgs(f, items[0], dismissReason))
	if !r.isError || r.errorCode != "invalid_input" {
		t.Fatalf("got %s; want invalid_input", r.raw)
	}
	if ds, err := f.env.st.ListDismissals(context.Background(), f.app.ID); err != nil || len(ds) != 0 {
		t.Fatalf("refused call stored dismissals %v (err %v)", ds, err)
	}
}

func TestMCPDismissFindingStopsAtTheSessionBudget(t *testing.T) {
	files := map[string]string{}
	for i := 0; i <= dismissSessionBudget; i++ {
		files[fmt.Sprintf("src/f%02d.js", i)] = fmt.Sprintf("export function run%d() {\n  debugger;\n}\n", i)
	}
	f := dismissFixture(t, files)
	items := dismissItems(t, f)
	if len(items) < dismissSessionBudget+1 {
		t.Fatalf("want at least %d open Dragnet items, got %d", dismissSessionBudget+1, len(items))
	}

	for _, item := range items[:dismissSessionBudget] {
		if r := f.callTool(t, "dismiss_finding", dismissArgs(f, item, dismissReason)); r.isError {
			t.Fatalf("dismissal inside the budget refused: %s", r.raw)
		}
	}
	r := f.callTool(t, "dismiss_finding", dismissArgs(f, items[dismissSessionBudget], dismissReason))
	if !r.isError || r.errorCode != "budget_spent" {
		t.Fatalf("dismissal past the budget: %s; want budget_spent", r.raw)
	}
}
