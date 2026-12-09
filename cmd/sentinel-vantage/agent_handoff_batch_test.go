package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

func TestAgentRoutesLaunchManyFindings(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	core, st := newCore(t)
	app, first := seedAgentApp(t, st, t.TempDir())
	second := dragnet.Finding{ID: "F-002", Severity: "low", Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/other.ts", Line: 4}, Evidence: "plain", Why: "minor"}
	rep := dragnet.Report{Kind: "folder", Findings: []dragnet.Finding{first, second}}
	if err := st.SaveReport(context.Background(), app.ID, rep); err != nil {
		t.Fatal(err)
	}
	firstID := "D-" + dragnet.Fingerprint(first)
	secondID := "D-" + dragnet.Fingerprint(second)

	cases := []struct {
		name   string
		body   map[string]any
		status int
	}{
		{"no items", map[string]any{"appId": app.ID, "agent": "claude", "dryRun": true}, http.StatusBadRequest},
		{"unknown item in list", map[string]any{"appId": app.ID, "items": []string{firstID, "D-000000000000"}, "agent": "claude", "dryRun": true}, http.StatusNotFound},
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
		map[string]any{"appId": app.ID, "items": []string{firstID, secondID}, "agent": "claude", "dryRun": true})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("launch = %d (%s)", res.StatusCode, payload)
	}
	var got struct {
		Count    int      `json:"count"`
		Prompt   string   `json:"prompt"`
		Sections []string `json:"sections"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Count != 2 || !strings.Contains(got.Prompt, "F-001") || !strings.Contains(got.Prompt, "F-002") {
		t.Errorf("launch: count %d, prompt lacks a finding:\n%s", got.Count, got.Prompt)
	}
	if len(got.Sections) != 1 || got.Sections[0] != "dragnet" {
		t.Errorf("sections = %v, want [dragnet]", got.Sections)
	}
}
