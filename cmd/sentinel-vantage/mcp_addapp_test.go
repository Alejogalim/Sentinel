package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAddAppRegistersAFolderAndReturnsTheSameOne: a new folder is created as a
// desktop app by default (a folder scan); the same folder, spelled three ways, comes back as the app
// that already holds it, and no duplicate is stored.
func TestMCPAddAppRegistersAFolderAndReturnsTheSameOne(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	before, err := f.env.st.ListApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	folder := t.TempDir()
	first := f.callTool(t, "add_app", map[string]any{"name": "shop", "root": folder})
	if first.isError {
		t.Fatalf("add_app failed: %s", first.raw)
	}
	app := first.structured["app"].(map[string]any)
	if first.structured["created"] != true || app["kind"] != "desktop" || app["root"] != folder {
		t.Fatalf("add_app = %s, want a created desktop app on %s", first.raw, folder)
	}
	id := app["id"]

	// The same folder with a trailing separator, and through a symlink: the app
	// that holds it comes back, and nothing is created.
	link := filepath.Join(t.TempDir(), "shop-link")
	if err := os.Symlink(folder, link); err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{folder + string(filepath.Separator), link} {
		again := f.callTool(t, "add_app", map[string]any{"name": "shop again", "root": spelling})
		if again.isError {
			t.Fatalf("add_app for %s failed: %s", spelling, again.raw)
		}
		got := again.structured["app"].(map[string]any)
		if again.structured["created"] != false || got["id"] != id {
			t.Fatalf("add_app for %s = %s, want the app already on %s (id %v)", spelling, again.raw, folder, id)
		}
	}

	// The writable fixture folder already belongs to the fixture app: that is returned too.
	existing := f.callTool(t, "add_app", map[string]any{"name": "fx copy", "root": f.repo})
	if existing.structured["created"] != false || existing.structured["app"].(map[string]any)["id"] != float64(f.app.ID) {
		t.Fatalf("add_app for the fixture folder = %s, want fixture app %d", existing.raw, f.app.ID)
	}

	after, err := f.env.st.ListApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before)+1 {
		t.Fatalf("apps went from %d to %d, want exactly one new app", len(before), len(after))
	}
}

// TestAddAppWithAURLNeedsNoFolder: a URL app with no kind is a web app (a URL scan)
// and stores no folder.
func TestMCPAddAppWithAURLNeedsNoFolder(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	got := f.callTool(t, "add_app", map[string]any{"name": "live shop", "url": "http://127.0.0.1:5173"})
	if got.isError {
		t.Fatalf("add_app failed: %s", got.raw)
	}
	app := got.structured["app"].(map[string]any)
	if root, has := app["root"]; app["kind"] != "web" || app["url"] != "http://127.0.0.1:5173" || (has && root != "") {
		t.Fatalf("add_app = %s, want a web app with the url and no folder", got.raw)
	}
}

// TestAddAppRefusesBadInput: a relative, missing, or non-folder root, an unknown
// kind, and an empty name are all bad_request; nothing is stored.
func TestMCPAddAppRefusesBadInput(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	notADir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(notADir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args map[string]any
	}{
		{"relative root", map[string]any{"name": "a", "root": "relative/dir"}},
		{"missing root", map[string]any{"name": "a", "root": filepath.Join(t.TempDir(), "gone")}},
		{"root is a file", map[string]any{"name": "a", "root": notADir}},
		{"unknown kind", map[string]any{"name": "a", "root": t.TempDir(), "kind": "mobile"}},
		{"empty name", map[string]any{"name": "   ", "root": t.TempDir()}},
	}
	for _, c := range cases {
		got := f.callTool(t, "add_app", c.args)
		if got.errorCode != "bad_request" {
			t.Errorf("%s: code %q, want bad_request (%s)", c.name, got.errorCode, got.raw)
		}
	}
	apps, err := f.env.st.ListApps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 {
		t.Fatalf("refused add_app calls left %d apps, want only the fixture app", len(apps))
	}
}

// TestAddAppIsListedAsAReadTool: an agent sees add_app, protect and measure in tools/list.
func TestMCPAddAppIsListedAsAReadTool(t *testing.T) {
	f := newWriteFixture(t)
	byName := map[string]bool{}
	for _, tool := range f.srv.Tools {
		byName[tool.Name] = tool.Write
	}
	for _, want := range []string{"add_app", "protect", "measure"} {
		write, ok := byName[want]
		if !ok {
			t.Errorf("tool %s is not listed", want)
		} else if write {
			t.Errorf("tool %s is marked as a write", want)
		}
	}
}
