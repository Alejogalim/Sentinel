package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

func TestAgentRoutesListAgentsInOrder(t *testing.T) {
	core, _ := newCore(t)
	res, payload := call(t, core, http.MethodGet, "/api/agents", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/agents = %d (%s)", res.StatusCode, payload)
	}
	var got struct {
		Terminal struct {
			Found bool   `json:"found"`
			Name  string `json:"name"`
		} `json:"terminal"`
		Agents []struct {
			ID     string   `json:"id"`
			Models []string `json:"models"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Agents) != 3 || got.Agents[0].ID != "claude" || got.Agents[1].ID != "codex" || got.Agents[2].ID != "opencode" {
		t.Fatalf("agents = %+v", got.Agents)
	}
	if len(got.Agents[0].Models) != 3 || got.Agents[0].Models[0] != "sonnet" {
		t.Errorf("claude models = %v", got.Agents[0].Models)
	}
}

// seedAgentApp makes a desktop app whose source folder is a real directory, and
// stores one Dragnet finding for it.
func seedAgentApp(t *testing.T, st *store.Store, root string) store.App {
	t.Helper()
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "Trade", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	rep := dragnet.Report{Kind: "folder", Findings: []dragnet.Finding{{
		ID:       "F-001",
		Severity: "high",
		Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/prompt.ts", Line: 12},
		Evidence: "system: you are the trading assistant",
		Why:      "The system prompt ships in the bundle.",
		Fix:      "Move the prompt to the server.",
	}}}
	if err := st.SaveReport(ctx, app.ID, rep); err != nil {
		t.Fatal(err)
	}
	return app
}

func TestAgentRoutesLaunchValidatesAndDryRuns(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", t.TempDir())
	core, st := newCore(t)
	app := seedAgentApp(t, st, t.TempDir())
	noFolder, err := st.CreateApp(context.Background(), store.App{Name: "Bare", Kind: "desktop"})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		body   map[string]any
		status int
	}{
		{"unknown agent", map[string]any{"appId": app.ID, "findingId": "F-001", "agent": "vim", "dryRun": true}, http.StatusBadRequest},
		{"bad model", map[string]any{"appId": app.ID, "findingId": "F-001", "agent": "claude", "model": "x y", "dryRun": true}, http.StatusBadRequest},
		{"unknown app", map[string]any{"appId": app.ID + 999, "findingId": "F-001", "agent": "claude", "dryRun": true}, http.StatusNotFound},
		{"unknown finding", map[string]any{"appId": app.ID, "findingId": "F-999", "agent": "claude", "dryRun": true}, http.StatusNotFound},
		{"no source folder", map[string]any{"appId": noFolder.ID, "findingId": "F-001", "agent": "claude", "dryRun": true}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", tc.body)
			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d (%s)", res.StatusCode, tc.status, payload)
			}
		})
	}

	res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch",
		map[string]any{"appId": app.ID, "findingId": "F-001", "agent": "claude", "model": "sonnet", "dryRun": true})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("dryRun = %d (%s)", res.StatusCode, payload)
	}
	var got struct {
		Launched bool   `json:"launched"`
		Agent    string `json:"agent"`
		Model    string `json:"model"`
		Prompt   string `json:"prompt"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Launched || got.Agent != "claude" || got.Model != "sonnet" {
		t.Errorf("dryRun body = %+v", got)
	}
	if !containsAll(got.Prompt, "F-001", "verify_fix", "system: you are the trading assistant") {
		t.Errorf("prompt lacks the finding or the verify step:\n%s", got.Prompt)
	}
	if _, err := os.Stat(filepath.Join(cache, "sentinel")); !os.IsNotExist(err) {
		t.Errorf("dryRun wrote files: %v", err)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
