package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

func TestFixPlanRouteListsFixesWithoutWriting(t *testing.T) {
	srv, st := newCore(t)
	root := applyAllFolder(t, applyAllDebugSrc)
	app := dismissApp(t, st, "plan app", root)

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/plan", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("fix plan: %d %s", res.StatusCode, body)
	}
	var got struct {
		Fixes []struct {
			FindingID string   `json:"findingId"`
			Path      string   `json:"path"`
			Files     []string `json:"files"`
		} `json:"fixes"`
		Git struct {
			Repo bool `json:"repo"`
		} `json:"git"`
		Mode       string               `json:"mode"`
		ModeReason string               `json:"modeReason"`
		Blocked    []dragnet.SkippedFix `json:"blocked"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Fixes) != 1 || got.Fixes[0].FindingID == "" || len(got.Fixes[0].Files) != 1 {
		t.Fatalf("fixes %+v, want the console.log fix", got.Fixes)
	}
	if got.Git.Repo || got.Mode != dragnet.ModeInPlace || got.ModeReason != "this folder is not a git repository" {
		t.Errorf("git %+v mode %q reason %q, want in place outside git", got.Git, got.Mode, got.ModeReason)
	}
	if !strings.Contains(string(body), `"blocked":[]`) {
		t.Errorf("blocked must serialize as an empty array, got %s", body)
	}
	data, err := os.ReadFile(filepath.Join(root, "src", "app.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "console.log") {
		t.Errorf("plan wrote to the folder:\n%s", data)
	}
}

func TestFixPlanRouteNeedsSourceFolder(t *testing.T) {
	srv, st := newCore(t)
	app := dismissApp(t, st, "no folder plan", "")

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/plan", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("fix plan without a folder: %d %s, want 409", res.StatusCode, body)
	}
}

func TestFixPlanRouteUnknownApp(t *testing.T) {
	srv, _ := newCore(t)

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/plan", map[string]any{"appId": 999})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("fix plan for unknown app: %d %s, want 404", res.StatusCode, body)
	}
}
