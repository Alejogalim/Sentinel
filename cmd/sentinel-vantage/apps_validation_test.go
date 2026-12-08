package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// errorText reads the {"error": "..."} body a rejected request carries.
func errorText(t *testing.T, payload []byte) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatalf("decode error body %s: %v", payload, err)
	}
	return body.Error
}

func TestCreateAppRejectsInvalidApps(t *testing.T) {
	srv, _ := newCore(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"blank name", map[string]any{"name": "   ", "kind": "web", "url": "http://localhost:3000"}, "give the app a name"},
		{"name over 80 characters", map[string]any{"name": strings.Repeat("n", 81), "kind": "web", "url": "http://localhost:3000"}, "the name is longer than 80 characters"},
		{"missing kind", map[string]any{"name": "a", "root": dir}, "kind must be web or desktop"},
		{"unknown kind", map[string]any{"name": "a", "kind": "mobile", "root": dir}, "kind must be web or desktop"},
		{"web without url", map[string]any{"name": "a", "kind": "web"}, "a web app needs a web address"},
		{"web address without scheme", map[string]any{"name": "a", "kind": "web", "url": "localhost:3000"}, "that is not a web address"},
		{"web address with ftp scheme", map[string]any{"name": "a", "kind": "web", "url": "ftp://example.com"}, "that is not a web address"},
		{"web address without host", map[string]any{"name": "a", "kind": "web", "url": "http://:8080"}, "that is not a web address"},
		{"desktop without folder", map[string]any{"name": "a", "kind": "desktop"}, "a desktop app needs a folder"},
		{"relative folder", map[string]any{"name": "a", "kind": "desktop", "root": "relative/dir"}, "the folder must be an absolute path"},
		{"folder missing", map[string]any{"name": "a", "kind": "desktop", "root": filepath.Join(dir, "gone")}, "that folder does not exist"},
		{"folder is a file", map[string]any{"name": "a", "kind": "desktop", "root": file}, "that is a file, not a folder"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, payload := call(t, srv, http.MethodPost, "/api/apps", tc.body)
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%s)", res.StatusCode, payload)
			}
			if got := errorText(t, payload); !strings.Contains(got, tc.want) {
				t.Errorf("error = %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

func TestCreateAppAcceptsValidApps(t *testing.T) {
	srv, _ := newCore(t)
	dir := t.TempDir()
	cases := []struct {
		name string
		body map[string]any
	}{
		{"web with url", map[string]any{"name": "Web", "kind": "web", "url": "https://example.com"}},
		{"desktop with folder", map[string]any{"name": "Desk", "kind": "desktop", "root": dir}},
		{"desktop keeps a url", map[string]any{"name": "Both", "kind": "desktop", "root": dir, "url": "http://127.0.0.1:5174"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, payload := call(t, srv, http.MethodPost, "/api/apps", tc.body)
			if res.StatusCode != http.StatusCreated {
				t.Fatalf("status = %d, want 201 (%s)", res.StatusCode, payload)
			}
		})
	}
}

func createValidApp(t *testing.T, srv *httptest.Server, body map[string]any) store.App {
	t.Helper()
	res, payload := call(t, srv, http.MethodPost, "/api/apps", body)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, want 201 (%s)", res.StatusCode, payload)
	}
	var app store.App
	if err := json.Unmarshal(payload, &app); err != nil {
		t.Fatal(err)
	}
	return app
}

func TestPatchAppValidatesMergedResult(t *testing.T) {
	srv, _ := newCore(t)
	dir := t.TempDir()

	web := createValidApp(t, srv, map[string]any{"name": "Web", "kind": "web", "url": "https://example.com"})
	desk := createValidApp(t, srv, map[string]any{"name": "Desk", "kind": "desktop", "root": dir})
	webPath := "/api/apps/" + strconv.FormatInt(web.ID, 10)
	deskPath := "/api/apps/" + strconv.FormatInt(desk.ID, 10)

	rejected := []struct {
		name  string
		path  string
		patch map[string]any
		want  string
	}{
		{"blank name", webPath, map[string]any{"name": "  "}, "give the app a name"},
		{"web app switched to desktop without folder", webPath, map[string]any{"kind": "desktop"}, "a desktop app needs a folder"},
		{"desktop app switched to web without url", deskPath, map[string]any{"kind": "web"}, "a web app needs a web address"},
		{"web address cleared to bad scheme", webPath, map[string]any{"url": "ftp://example.com"}, "that is not a web address"},
		{"folder made relative", deskPath, map[string]any{"root": "relative/dir"}, "the folder must be an absolute path"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			res, payload := call(t, srv, http.MethodPatch, tc.path, tc.patch)
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%s)", res.StatusCode, payload)
			}
			if got := errorText(t, payload); !strings.Contains(got, tc.want) {
				t.Errorf("error = %q, want it to contain %q", got, tc.want)
			}
		})
	}

	// A rename keeps the folder and kind the app already has.
	res, payload := call(t, srv, http.MethodPatch, deskPath, map[string]any{"name": "Renamed"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("rename status = %d, want 200 (%s)", res.StatusCode, payload)
	}
	var renamed store.App
	if err := json.Unmarshal(payload, &renamed); err != nil {
		t.Fatal(err)
	}
	if renamed.Name != "Renamed" || renamed.Kind != "desktop" || renamed.Root != dir {
		t.Errorf("renamed = %+v, want name changed and kind/root kept", renamed)
	}
}

func TestPatchAppRejectsRenameWhenFolderMoved(t *testing.T) {
	srv, _ := newCore(t)
	root := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	app := createValidApp(t, srv, map[string]any{"name": "Moves", "kind": "desktop", "root": root})
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, srv, http.MethodPatch, "/api/apps/"+strconv.FormatInt(app.ID, 10), map[string]any{"name": "Renamed"})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (%s)", res.StatusCode, payload)
	}
	if got := errorText(t, payload); !strings.Contains(got, "that folder does not exist") {
		t.Errorf("error = %q, want the missing-folder message", got)
	}
}
