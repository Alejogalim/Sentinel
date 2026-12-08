package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

func TestAgentRoutesLaunchManyScopes(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	core, st := newCore(t)
	app := seedAgentApp(t, st, t.TempDir())
	second := dragnet.Finding{ID: "F-002", Severity: "low", Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/other.ts", Line: 4}, Evidence: "plain", Why: "minor"}
	rep := dragnet.Report{Kind: "folder", Findings: []dragnet.Finding{
		{ID: "F-001", Severity: "high", Category: dragnet.CatPrompt, Location: dragnet.Location{File: "src/prompt.ts", Line: 12}, Evidence: "system: you are the trading assistant", Why: "ships"},
		second,
	}}
	if err := st.SaveReport(context.Background(), app.ID, rep); err != nil {
		t.Fatal(err)
	}
	empty, err := st.CreateApp(context.Background(), store.App{Name: "Empty", Kind: "desktop", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveReport(context.Background(), empty.ID, dragnet.Report{Kind: "folder"}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		body   map[string]any
		status int
	}{
		{"no scope", map[string]any{"appId": app.ID, "agent": "claude", "dryRun": true}, http.StatusBadRequest},
		{"two scopes", map[string]any{"appId": app.ID, "findingId": "F-001", "all": true, "agent": "claude", "dryRun": true}, http.StatusBadRequest},
		{"unknown id in list", map[string]any{"appId": app.ID, "findingIds": []string{"F-001", "F-999"}, "agent": "claude", "dryRun": true}, http.StatusNotFound},
		{"all with no open findings", map[string]any{"appId": empty.ID, "all": true, "agent": "claude", "dryRun": true}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", tc.body)
			if res.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d (%s)", res.StatusCode, tc.status, payload)
			}
		})
	}

	for _, body := range []map[string]any{
		{"appId": app.ID, "findingIds": []string{"F-001", "F-002"}, "agent": "claude", "dryRun": true},
		{"appId": app.ID, "all": true, "agent": "claude", "dryRun": true},
	} {
		res, payload := call(t, core, http.MethodPost, "/api/dragnet/agent/launch", body)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("launch %v = %d (%s)", body, res.StatusCode, payload)
		}
		var got struct {
			Count  int    `json:"count"`
			Prompt string `json:"prompt"`
		}
		if err := json.Unmarshal(payload, &got); err != nil {
			t.Fatal(err)
		}
		if got.Count != 2 || !strings.Contains(got.Prompt, "F-001") || !strings.Contains(got.Prompt, "F-002") {
			t.Errorf("launch %v: count %d, prompt lacks a finding:\n%s", body, got.Count, got.Prompt)
		}
	}
}
