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

const applyAllDebugSrc = "export function greet(): string {\n  console.log(\"hello\")\n  return \"hi\"\n}\n"

// applyAllFolder writes one TypeScript file under src with the given body.
func applyAllFolder(t *testing.T, src string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "app.ts"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestApplyAllRouteFixesThenRescans(t *testing.T) {
	srv, st := newCore(t)
	root := applyAllFolder(t, applyAllDebugSrc)
	app := dismissApp(t, st, "debug app", root)

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/apply-all", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply-all: %d %s", res.StatusCode, body)
	}
	var got struct {
		Applied   []dragnet.AppliedFix `json:"applied"`
		Remaining int                  `json:"remaining"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Applied) != 1 || got.Applied[0].FindingID == "" {
		t.Fatalf("applied %+v, want the console.log fix", got.Applied)
	}
	if got.Remaining != 0 {
		t.Errorf("remaining %d after the rescan, want 0", got.Remaining)
	}
	data, err := os.ReadFile(filepath.Join(root, "src", "app.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "console.log") {
		t.Errorf("console.log still in the file:\n%s", data)
	}
}

func TestApplyAllRouteEmptyAppliedIsArray(t *testing.T) {
	srv, st := newCore(t)
	root := applyAllFolder(t, "export const n = 1\n")
	app := dismissApp(t, st, "clean app", root)

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/apply-all", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply-all: %d %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), `"applied":[]`) {
		t.Errorf("applied must serialize as an empty array, got %s", body)
	}
}

func TestApplyAllRouteNeedsSourceFolder(t *testing.T) {
	srv, st := newCore(t)
	app := dismissApp(t, st, "no folder", "")

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/apply-all", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("apply-all without a folder: %d %s, want 409", res.StatusCode, body)
	}
}

func TestApplyAllRouteUnknownApp(t *testing.T) {
	srv, _ := newCore(t)

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/apply-all", map[string]any{"appId": 999})
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("apply-all for unknown app: %d %s, want 404", res.StatusCode, body)
	}
}

func TestApplyAllRouteAsksForBranchByDefault(t *testing.T) {
	srv, st := newCore(t)
	root := applyAllFolder(t, applyAllDebugSrc)
	app := dismissApp(t, st, "default branch app", root)

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/apply-all", map[string]any{"appId": app.ID})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply-all: %d %s", res.StatusCode, body)
	}
	var got struct {
		Mode       string `json:"mode"`
		ModeReason string `json:"modeReason"`
		Skipped    []any  `json:"skipped"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Mode != dragnet.ModeInPlace || got.ModeReason != "this folder is not a git repository" {
		t.Errorf("mode %q reason %q, want in place with the reason branch was not possible", got.Mode, got.ModeReason)
	}
	if got.Skipped == nil {
		t.Errorf("skipped must serialize as an array, got %s", body)
	}
}

func TestApplyAllRouteBranchFalseHasNoReason(t *testing.T) {
	srv, st := newCore(t)
	root := applyAllFolder(t, applyAllDebugSrc)
	app := dismissApp(t, st, "in place app", root)

	res, body := call(t, srv, http.MethodPost, "/api/dragnet/fix/apply-all", map[string]any{"appId": app.ID, "branch": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("apply-all: %d %s", res.StatusCode, body)
	}
	if strings.Contains(string(body), "modeReason") || !strings.Contains(string(body), `"mode":"in_place"`) {
		t.Errorf("branch false must answer in place with no reason, got %s", body)
	}
}
