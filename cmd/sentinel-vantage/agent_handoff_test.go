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
// stores one Dragnet finding for it. The finding is returned so a caller can name
// its stable item id, which is what the launcher routes by.
func seedAgentApp(t *testing.T, st *store.Store, root string) (store.App, dragnet.Finding) {
	t.Helper()
	ctx := context.Background()
	app, err := st.CreateApp(ctx, store.App{Name: "Trade", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	finding := dragnet.Finding{
		ID:       "F-001",
		Severity: "high",
		Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/prompt.ts", Line: 12},
		Evidence: "system: you are the trading assistant",
		Why:      "The system prompt ships in the bundle.",
		Fix:      "Move the prompt to the server.",
	}
	rep := dragnet.Report{Kind: "folder", Findings: []dragnet.Finding{finding}}
	if err := st.SaveReport(ctx, app.ID, rep); err != nil {
		t.Fatal(err)
	}
	return app, finding
}

func TestAgentRoutesLaunchValidatesAndDryRuns(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", t.TempDir())
	core, st := newCore(t)
	app, finding := seedAgentApp(t, st, t.TempDir())
	itemID := "D-" + dragnet.Fingerprint(finding)
	noFolder, err := st.CreateApp(context.Background(), store.App{Name: "Bare", Kind: "desktop"})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		body   map[string]any
		status int
	}{
		{"no items and no analyze", map[string]any{"appId": app.ID, "agent": "claude", "dryRun": true}, http.StatusBadRequest},
		{"items and analyze", map[string]any{"appId": app.ID, "items": []string{itemID}, "analyze": true, "agent": "claude", "dryRun": true}, http.StatusBadRequest},
		{"unknown agent", map[string]any{"appId": app.ID, "items": []string{itemID}, "agent": "vim", "dryRun": true}, http.StatusBadRequest},
		{"bad model", map[string]any{"appId": app.ID, "items": []string{itemID}, "agent": "claude", "model": "x y", "dryRun": true}, http.StatusBadRequest},
		{"unknown app", map[string]any{"appId": app.ID + 999, "items": []string{itemID}, "agent": "claude", "dryRun": true}, http.StatusNotFound},
		{"unknown id", map[string]any{"appId": app.ID, "items": []string{"X-nope"}, "agent": "claude", "dryRun": true}, http.StatusBadRequest},
		{"known id not in the report", map[string]any{"appId": app.ID, "items": []string{"D-000000000000"}, "agent": "claude", "dryRun": true}, http.StatusNotFound},
		{"no source folder", map[string]any{"appId": noFolder.ID, "items": []string{itemID}, "agent": "claude", "dryRun": true}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, payload := call(t, core, http.MethodPost, "/api/agent/launch", tc.body)
			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d (%s)", res.StatusCode, tc.status, payload)
			}
		})
	}

	res, payload := call(t, core, http.MethodPost, "/api/agent/launch",
		map[string]any{"appId": app.ID, "items": []string{itemID}, "agent": "claude", "model": "sonnet", "dryRun": true})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("dryRun = %d (%s)", res.StatusCode, payload)
	}
	var got struct {
		Launched bool     `json:"launched"`
		Agent    string   `json:"agent"`
		Model    string   `json:"model"`
		Prompt   string   `json:"prompt"`
		Count    int      `json:"count"`
		Sections []string `json:"sections"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Launched || got.Agent != "claude" || got.Model != "sonnet" {
		t.Errorf("dryRun body = %+v", got)
	}
	if got.Count != 1 || len(got.Sections) != 1 || got.Sections[0] != "dragnet" {
		t.Errorf("dryRun count/sections = %d %v, want 1 [dragnet]", got.Count, got.Sections)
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
