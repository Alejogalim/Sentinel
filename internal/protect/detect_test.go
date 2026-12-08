package protect

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// tree is a testdata folder, copied by the caller into a temp dir when the test
// needs to write into it.
func tree(name string) string { return filepath.Join("testdata", name) }

// copyTree copies testdata/<name> into a temp dir and returns the copy. The
// patches write files, so a test that applies one never touches the fixture.
func copyTree(t *testing.T, name string) string {
	t.Helper()
	src := tree(name)
	dst := filepath.Join(t.TempDir(), name)
	if err := copyDir(src, dst); err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
	return dst
}

// TestDetectViteRoot covers the ordinary Vite app: the frontend is at the root,
// the web root is public/, and the deploy hint comes from vercel.json.
func TestDetectViteRoot(t *testing.T) {
	p := Detect(tree("vite-root"))
	if p.Framework != "vite" {
		t.Fatalf("Framework = %q, want vite", p.Framework)
	}
	if p.WebRoot != "public" {
		t.Fatalf("WebRoot = %q, want public", p.WebRoot)
	}
	if p.Deploy != "vercel" {
		t.Fatalf("Deploy = %q, want vercel", p.Deploy)
	}
	if p.Desktop != "" || p.Server != "" {
		t.Fatalf("Desktop/Server = %q/%q, want empty", p.Desktop, p.Server)
	}
}

// TestDetectNestedViteWithGoMux is the tradequote shape: a Go server at the root,
// the client in web/, and a FileServer literal naming web/dist.
func TestDetectNestedViteWithGoMux(t *testing.T) {
	p := Detect(tree("tradequote"))
	if p.Framework != "vite" {
		t.Fatalf("Framework = %q, want vite", p.Framework)
	}
	if p.WebRoot != "web/public" {
		t.Fatalf("WebRoot = %q, want web/public", p.WebRoot)
	}
	if p.Server != "go-mux" {
		t.Fatalf("Server = %q, want go-mux", p.Server)
	}
	if p.ServerFile != "api/main.go" {
		t.Fatalf("ServerFile = %q, want api/main.go", p.ServerFile)
	}
	if p.Deploy != "docker" {
		t.Fatalf("Deploy = %q, want docker", p.Deploy)
	}
}

// TestDetectNext covers a Next app: public/, netlify, no server file.
func TestDetectNext(t *testing.T) {
	p := Detect(tree("next"))
	if p.Framework != "next" {
		t.Fatalf("Framework = %q, want next", p.Framework)
	}
	if p.WebRoot != "public" {
		t.Fatalf("WebRoot = %q, want public", p.WebRoot)
	}
	if p.Deploy != "netlify" {
		t.Fatalf("Deploy = %q, want netlify", p.Deploy)
	}
}

// TestDetectStaticRoot is the repo-root web root: "." and no AGENTS.md.
func TestDetectStaticRoot(t *testing.T) {
	p := Detect(tree("static-root"))
	if p.Framework != "static" {
		t.Fatalf("Framework = %q, want static", p.Framework)
	}
	if p.WebRoot != "." {
		t.Fatalf("WebRoot = %q, want .", p.WebRoot)
	}
	// The contract's hard rule 2, at the level the plan acts on: a repo root web
	// root skips AGENTS.md.
	app := App{ID: 1, Name: "static-root", Root: tree("static-root"), Kind: "folder"}
	fx, err := PatchFor(app, Settings{TrapPrefix: "/legacy-export"}, ItemHonest, nil, nil)
	if err != nil {
		t.Fatalf("PatchFor(M-honest): %v", err)
	}
	for _, f := range fx.Files {
		if f == "AGENTS.md" {
			t.Fatalf("the repo-root patch wrote AGENTS.md: %v", fx.Files)
		}
	}
	if !reflect.DeepEqual(fx.Files, []string{"llms.txt", "robots.txt"}) {
		t.Fatalf("files = %v, want llms.txt and robots.txt", fx.Files)
	}
}

// TestDetectElectron covers a desktop app: the shell is detected, and the client
// package in web/ still gives the profile its framework.
func TestDetectElectron(t *testing.T) {
	p := Detect(tree("electron"))
	if p.Desktop != "electron" {
		t.Fatalf("Desktop = %q, want electron", p.Desktop)
	}
	if p.Framework != "vite" {
		t.Fatalf("Framework = %q, want vite", p.Framework)
	}
	if p.WebRoot != "web/public" {
		t.Fatalf("WebRoot = %q, want web/public", p.WebRoot)
	}
	app := App{ID: 2, Name: "desktop-app", Root: tree("electron"), Kind: "folder"}
	for _, id := range []string{ItemHonest, ItemTrap} {
		if _, err := PatchFor(app, Settings{TrapPrefix: "/legacy-export"}, id, nil, nil); !errIs(err, ErrNotApplicable) {
			t.Fatalf("PatchFor(%s) on a desktop app = %v, want ErrNotApplicable", id, err)
		}
	}
}

// TestDetectExpress covers a Node server: express() assigned to a const.
func TestDetectExpress(t *testing.T) {
	p := Detect(tree("express"))
	if p.Server != "express" {
		t.Fatalf("Server = %q, want express", p.Server)
	}
	if p.ServerFile != "server.js" {
		t.Fatalf("ServerFile = %q, want server.js", p.ServerFile)
	}
}

// TestDetectGoFileServer covers a Go server with no frontend: the FileServer
// literal names the web root.
func TestDetectGoFileServer(t *testing.T) {
	p := Detect(tree("goserver"))
	if p.Framework != "go" {
		t.Fatalf("Framework = %q, want go", p.Framework)
	}
	if p.WebRoot != "public" {
		t.Fatalf("WebRoot = %q, want public", p.WebRoot)
	}
	if p.Server != "go-mux" {
		t.Fatalf("Server = %q, want go-mux", p.Server)
	}
}

// TestDetectSvelteKit covers the framework whose static folder is not public/.
func TestDetectSvelteKit(t *testing.T) {
	p := Detect(tree("sveltekit"))
	if p.Framework != "sveltekit" {
		t.Fatalf("Framework = %q, want sveltekit", p.Framework)
	}
	if p.WebRoot != "static" {
		t.Fatalf("WebRoot = %q, want static", p.WebRoot)
	}
}

// TestDetectMissingFolder is the honest failure: no folder, a Profile that says
// so, no panic.
func TestDetectMissingFolder(t *testing.T) {
	for _, root := range []string{"", filepath.Join("testdata", "does-not-exist")} {
		p := Detect(root)
		if p.Framework != "unknown" {
			t.Fatalf("Detect(%q).Framework = %q, want unknown", root, p.Framework)
		}
		if len(p.Notes) == 0 {
			t.Fatalf("Detect(%q) reported no note", root)
		}
	}
}

// TestDetectServerRoutes reads the app's own route table, which is what the trap
// prefix must avoid.
func TestDetectServerRoutes(t *testing.T) {
	root := tree("tradequote")
	routes := serverRoutes(root, Detect(root))
	want := []string{"/api/materials", "/api/quotes", "/api/quotes/preview"}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("routes = %v, want %v", routes, want)
	}
}

// TestDetectExpressStatic covers a Node server that serves files: the web root
// comes from the express.static literal, so M-honest has a real folder.
func TestDetectExpressStatic(t *testing.T) {
	root := copyTree(t, "express")
	if err := os.MkdirAll(filepath.Join(root, "public"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	body := "import express from 'express'\n\nconst app = express()\n\napp.use(express.static('public'))\n\napp.listen(3000)\n"
	if err := os.WriteFile(filepath.Join(root, "server.js"), []byte(body), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	p := Detect(root)
	if p.WebRoot != "public" {
		t.Fatalf("WebRoot = %q, want public", p.WebRoot)
	}
	if p.Server != "express" || p.ServerFile != "server.js" {
		t.Fatalf("server = %q/%q", p.Server, p.ServerFile)
	}

	// With a web root, M-honest applies; without one it does not.
	if _, err := PatchFor(App{ID: 71, Name: "Express App", Root: root, Kind: "folder"}, testSettings(), ItemHonest, nil, nil); err != nil {
		t.Fatalf("PatchFor(M-honest) on an Express app with public/: %v", err)
	}
}

// TestDetectDesktopShells covers the three shells: Wails and Tauri leave a marker
// file, Electron only a dependency, and each still finds the client's web root.
func TestDetectDesktopShells(t *testing.T) {
	cases := []struct {
		tree    string
		desktop string
		webRoot string
	}{
		{"wails", "wails", "frontend/public"},
		{"tauri", "tauri", "public"},
		{"electron", "electron", "web/public"},
	}
	for _, tc := range cases {
		p := Detect(tree(tc.tree))
		if p.Desktop != tc.desktop {
			t.Fatalf("%s: Desktop = %q, want %q", tc.tree, p.Desktop, tc.desktop)
		}
		if p.WebRoot != tc.webRoot {
			t.Fatalf("%s: WebRoot = %q, want %q", tc.tree, p.WebRoot, tc.webRoot)
		}
	}
}

// TestDetectCRAAndAstro covers the two frameworks whose build tool is not Vite.
func TestDetectCRAAndAstro(t *testing.T) {
	if p := Detect(tree("cra")); p.Framework != "cra" || p.WebRoot != "public" {
		t.Fatalf("CRA: %+v, want cra/public", p)
	}
	if p := Detect(tree("astro")); p.Framework != "astro" || p.WebRoot != "public" {
		t.Fatalf("Astro: %+v, want astro/public", p)
	}
}

// TestDetectFileServerFromAppRoot is the working-directory rule: a FileServer
// literal in cmd/server/main.go serves <root>/public, because that is where the
// server runs, not <root>/cmd/server/public.
func TestDetectFileServerFromAppRoot(t *testing.T) {
	p := Detect(tree("goserver-subdir"))
	if p.WebRoot != "public" {
		t.Fatalf("WebRoot = %q, want public (resolved from the app root)", p.WebRoot)
	}
	if p.Server != "go-mux" || p.ServerFile != "cmd/server/main.go" {
		t.Fatalf("server = %q/%q", p.Server, p.ServerFile)
	}
}

// TestDetectExpressStaticFromAppRoot is the same rule for express.static: the
// literal is a runtime path, so it resolves against the root whatever file holds
// it.
func TestDetectExpressStaticFromAppRoot(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	write("package.json", `{"name":"static-server","private":true,"dependencies":{"express":"^4.21.0"}}`)
	write("src/app.js", "import express from 'express'\n\nconst app = express()\n\napp.use(express.static('public'))\n\nexport default app\n")

	p := Detect(root)
	if p.WebRoot != "public" {
		t.Fatalf("WebRoot = %q, want public (resolved from the app root)", p.WebRoot)
	}

	// A literal that climbs out of the root or names a machine path is refused:
	// it describes a deployment, not this tree.
	for _, bad := range []string{"../elsewhere", "/srv/www", ""} {
		if got := resolveServedDir(bad); got != "" {
			t.Fatalf("resolveServedDir(%q) = %q, want refused", bad, got)
		}
	}
	if got := resolveServedDir("./public/"); got != "public" {
		t.Fatalf("resolveServedDir(\"./public/\") = %q, want public", got)
	}
}

// TestServerRoutesMethodPatterns is the other half of the Go 1.22 rule: a
// "GET /api/x" registration is a real route, so the trap prefix has to avoid it.
func TestServerRoutesMethodPatterns(t *testing.T) {
	root := tree("gomethods")
	routes := serverRoutes(root, Detect(root))
	want := []string{"/", "/api/items"}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("routes = %v, want %v", routes, want)
	}
	// The prefix must not sit under any of them.
	got := TrapPrefixFor(App{ID: 92, Name: "Go Methods"}, routes)
	for _, r := range want {
		if got == r || strings.HasPrefix(got, r+"/") {
			t.Fatalf("prefix %q collides with %q", got, r)
		}
	}
}
