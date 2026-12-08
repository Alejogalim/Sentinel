package tripwire

import (
	"context"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

func sampleApp() store.App {
	return store.App{ID: 1, Name: "Tradequote", Kind: "desktop"}
}

func TestGenerateShape(t *testing.T) {
	cans := Generate(sampleApp(), 6)
	if len(cans) != 6 {
		t.Fatalf("Generate(6) returned %d canaries", len(cans))
	}
	kinds := map[string]int{}
	seen := map[string]bool{}
	asciiOnly := regexp.MustCompile(`^[\x20-\x7e]+$`)
	for _, c := range cans {
		kinds[c.Kind]++
		if c.Value == "" || c.Where == "" {
			t.Errorf("canary %+v has an empty field", c)
		}
		if !asciiOnly.MatchString(c.Value) {
			t.Errorf("canary %q is not printable ASCII", c.Value)
		}
		if seen[c.Value] {
			t.Errorf("canary %q appears twice in one set", c.Value)
		}
		seen[c.Value] = true
		if c.Created.IsZero() {
			t.Errorf("canary %q has no creation time", c.Value)
		}
	}
	for _, kind := range canaryKinds {
		if kinds[kind] == 0 {
			t.Errorf("a six-canary set has no %s mark: %v", kind, kinds)
		}
	}

	// Two generations must not collide: the values are what an evidence pack
	// rests on, so a repeated one would tie two deployments together.
	again := Generate(sampleApp(), 6)
	for _, c := range again {
		if seen[c.Value] {
			t.Errorf("second Generate repeated %q", c.Value)
		}
	}

	// Each kind has the shape the contract promises.
	for _, c := range cans {
		switch c.Kind {
		case "function":
			if !regexp.MustCompile(`^[a-z][A-Za-z0-9]*V\d+$`).MatchString(c.Value) {
				t.Errorf("function canary %q is not lowerCamel+V<n>", c.Value)
			}
		case "field":
			if !regexp.MustCompile(`^[A-Z][A-Za-z0-9]*V\d+$`).MatchString(c.Value) {
				t.Errorf("field canary %q is not PascalCase+V<n>", c.Value)
			}
		case "endpoint":
			if !strings.HasPrefix(c.Value, "/") {
				t.Errorf("endpoint canary %q is not a path", c.Value)
			}
		case "sku":
			if !regexp.MustCompile(`^[A-Z]{2}-\d{4}-[A-Z]$`).MatchString(c.Value) {
				t.Errorf("sku canary %q is not a SKU code", c.Value)
			}
		}
	}
}

func TestGenerateUsesAppNaming(t *testing.T) {
	app := sampleApp()
	app.Name = "Tradequote"
	app.Root = "../../demo/tradequote/web"
	cans := Generate(app, 4)
	joined := strings.Join(Values(cans), " ")
	if !strings.Contains(joined, "TQ-") && !strings.Contains(joined, "AD-") {
		t.Errorf("SKU canary does not use the app's own prefix: %s", joined)
	}
	for _, c := range cans {
		if c.Kind == "function" && c.Where != "src/lib/tradequote-telemetry.ts" {
			t.Errorf("function canary points at %q, want the app's lib dir", c.Where)
		}
	}
}

func TestGenerateNoRoot(t *testing.T) {
	cans := Generate(sampleApp(), 4)
	for _, c := range cans {
		if !strings.Contains(c.Where, "Perimeter") && !strings.Contains(c.Where, "Maze") {
			t.Errorf("URL-only app points a mark at %q, which is not a wire location", c.Where)
		}
	}
	if got := Generate(sampleApp(), 0); len(got) != 0 || got == nil {
		t.Errorf("Generate(0) = %#v, want an empty non-nil slice", got)
	}
}

func TestForMazeSlots(t *testing.T) {
	cans := []Canary{
		{Value: "syncLedgerV2", Kind: "function"},
		{Value: "TQ-1234-Q", Kind: "sku"},
		{Value: "/api/_v3/alias-x", Kind: "endpoint"},
		{Value: "AliasBindingV6", Kind: "field"},
	}
	got := ForMaze(cans)
	if len(got) != 4 {
		t.Fatalf("ForMaze dropped a canary: %v", got)
	}
	// maze.DraftFromTemplates takes marks[0] for the endpoint decoy, [1] for the
	// page and [2] for the row, so the row slot has to be the SKU.
	if got[0] != "/api/_v3/alias-x" || got[2] != "TQ-1234-Q" {
		t.Errorf("ForMaze order = %v, want endpoint, function, sku first", got)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	app, err := st.CreateApp(ctx, store.App{Name: "roundtrip", Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := List(ctx, st, app.ID); err != nil || len(got) != 0 {
		t.Fatalf("empty app: %v, %v", got, err)
	}

	want := Generate(sampleApp(), 4)
	if err := SaveCanaries(ctx, st, app.ID, want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := List(ctx, st, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("List returned %d canaries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Value != want[i].Value || got[i].Kind != want[i].Kind || got[i].Where != want[i].Where {
			t.Errorf("round trip changed %+v to %+v", want[i], got[i])
		}
		if !got[i].Created.Equal(want[i].Created) {
			t.Errorf("round trip changed created %v to %v", want[i].Created, got[i].Created)
		}
	}

	// Ensure reuses a set that is already big enough, and replaces one that is
	// not, so a Witness bundle and a Maze draft name the same values.
	same, err := Ensure(ctx, st, app, 3)
	if err != nil {
		t.Fatal(err)
	}
	if same[0].Value != want[0].Value {
		t.Errorf("Ensure regenerated a set that was already large enough")
	}
	bigger, err := Ensure(ctx, st, app, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(bigger) < 8 {
		t.Errorf("Ensure(8) returned %d canaries", len(bigger))
	}
}

func TestPreviewAndApplyTS(t *testing.T) {
	root := copyTree(t, "../../demo/studyforge")
	// The demo's build output and dependencies are not what a patch touches;
	// copying them only slows the test down.
	for _, junk := range []string{"node_modules", "dist"} {
		_ = os.RemoveAll(filepath.Join(root, junk))
	}
	app := store.App{Name: "StudyForge", Kind: "web", Root: root}
	cans := Generate(app, 6)

	patch, err := Preview(app, cans)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(patch.Diff, "+++ b/src/lib/studyforge-telemetry.ts") {
		t.Errorf("diff does not create the decoy module:\n%s", patch.Diff)
	}
	if !strings.Contains(patch.Diff, "+++ b/src/main.tsx") {
		t.Errorf("diff does not touch the app entry:\n%s", patch.Diff)
	}
	// Preview writes nothing, which is the whole reason it exists.
	if _, err := os.Stat(filepath.Join(root, "src/lib/studyforge-telemetry.ts")); err == nil {
		t.Fatal("Preview wrote the module")
	}

	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	module, err := os.ReadFile(filepath.Join(root, "src/lib/studyforge-telemetry.ts"))
	if err != nil {
		t.Fatalf("module not written: %v", err)
	}
	for _, c := range cans {
		if !strings.Contains(string(module), c.Value) {
			t.Errorf("module does not carry %q:\n%s", c.Value, module)
		}
	}
	entry, err := os.ReadFile(filepath.Join(root, "src/main.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(entry), `import './lib/studyforge-telemetry'`) {
		t.Errorf("entry does not import the module:\n%s", entry)
	}
	// The import is the module's side effect, so every mark has to be reachable
	// from the module body itself: a copy that drops the import drops the marks.
	if !strings.Contains(string(module), "registry.__studyforgeTelemetry") {
		t.Errorf("module has no side effect to keep it in the bundle:\n%s", module)
	}

	// A second apply must refuse rather than duplicate the import.
	if _, err := Apply(app, cans); err == nil {
		t.Error("a second Apply should fail, not plant the marks twice")
	}
}

func TestPreviewAndApplyGo(t *testing.T) {
	root := copyTree(t, "../../demo/tradequote/api")
	app := store.App{Name: "Tradequote API", Kind: "desktop", Root: root}
	cans := Generate(app, 6)

	patch, err := Preview(app, cans)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(patch.Diff, "+++ b/tradequote_api_telemetry.go") {
		t.Errorf("diff does not create the decoy handler:\n%s", patch.Diff)
	}
	if !strings.Contains(patch.Diff, "+++ b/main.go") {
		t.Errorf("diff does not register the route in the app's own mux:\n%s", patch.Diff)
	}

	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	decoys, err := os.ReadFile(filepath.Join(root, "tradequote_api_telemetry.go"))
	if err != nil {
		t.Fatalf("handler not written: %v", err)
	}
	for _, c := range cans {
		if !strings.Contains(string(decoys), c.Value) {
			t.Errorf("handler does not carry %q:\n%s", c.Value, decoys)
		}
	}
	if !strings.Contains(string(decoys), "package main") {
		t.Errorf("handler is not in the mux file's package:\n%s", decoys)
	}
	main, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), "mux.HandleFunc(") {
		t.Errorf("route not registered:\n%s", main)
	}

	// The patched copy has to parse as Go: a canary that breaks the build is
	// worse than no canary at all. A full compile is the demo's `make build`;
	// this catches the mistakes a template makes (a bad package clause, an
	// unterminated block, a stray quote).
	for _, name := range []string{"tradequote_api_telemetry.go", "main.go"} {
		full := filepath.Join(root, name)
		if _, err := parser.ParseFile(token.NewFileSet(), full, nil, parser.AllErrors); err != nil {
			t.Errorf("%s does not parse after the patch: %v", name, err)
		}
	}
}

func TestPreviewRefusesURLApp(t *testing.T) {
	app := store.App{Name: "remote", Kind: "web", URL: "http://localhost:8080"}
	if _, err := Preview(app, Generate(app, 4)); err != ErrNoSource {
		t.Fatalf("Preview on a URL app = %v, want ErrNoSource", err)
	}
	if _, err := Preview(app, nil); err != errNoCanaries {
		t.Fatalf("Preview with no canaries = %v, want errNoCanaries", err)
	}
}

func TestInsertBeforeMuxReturnUsesTheMuxFunction(t *testing.T) {
	body := `package main

import "net/http"

func wrap(mux *http.ServeMux) *http.ServeMux { return mux }

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(http.ResponseWriter, *http.Request) {})
	return mux
}
`
	got, err := insertBeforeMuxReturn(body, "mux", "\tmux.HandleFunc(\"/decoy\", decoy)\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(got, "return mux") != 2 {
		t.Fatalf("insert changed a return:\n%s", got)
	}
	// The registration belongs after the mux is built and before it is returned,
	// not inside wrap(), which also returns a mux.
	want := "\tmux.HandleFunc(\"/decoy\", decoy)\n\treturn mux"
	if !strings.Contains(got, want) {
		t.Fatalf("registration is not inside the mux-building function:\n%s", got)
	}
}

func TestMuxFileIgnoresTestFiles(t *testing.T) {
	root := t.TempDir()
	main := `package main

import "net/http"

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/healthz", func(http.ResponseWriter, *http.Request) {})
	return mux
}
`
	test := `package main

import "net/http"

func testMux() *http.ServeMux {
	mux := http.NewServeMux()
	return mux
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "mux_test.go"), []byte(test), 0o644); err != nil {
		t.Fatal(err)
	}
	v := inspectApp(store.App{Name: "test app", Kind: "desktop", Root: root})
	if v.muxFile != "main.go" {
		t.Errorf("mux file = %q, want main.go (a _test.go file is not patchable)", v.muxFile)
	}
}

func TestDiffHash(t *testing.T) {
	a := DiffHash("--- a\n+++ b\n")
	b := DiffHash("--- a\n+++ c\n")
	if a == b || len(a) != 64 {
		t.Fatalf("DiffHash = %q / %q, want distinct SHA-256 hex", a, b)
	}
}

// copyTree copies a demo app into a temporary directory so a test can patch and
// build it without touching the repository.
func copyTree(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > 1<<20 {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
	return dst
}

// An app that names its mux something else must still compile. The old patch
// hardcoded "mux", so "m := http.NewServeMux()" produced code that referenced an
// undefined variable.
func TestGoPatchUsesTheAppsMuxVariable(t *testing.T) {
	body := `package main

import "net/http"

func newMux() (*http.ServeMux, error) {
	m := http.NewServeMux()
	m.HandleFunc("/api/healthz", func(http.ResponseWriter, *http.Request) {})
	return m, nil
}
`
	name, err := muxVarName(body)
	if err != nil {
		t.Fatal(err)
	}
	if name != "m" {
		t.Fatalf("mux variable = %q, want m", name)
	}
	got, err := insertBeforeMuxReturn(body, name, "\tm.HandleFunc(\"/decoy\", decoy)\n")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "m.HandleFunc(\"/decoy\", decoy)\n\treturn m, nil") {
		t.Fatalf("registration not inserted before the return:\n%s", got)
	}
}

// A "use client" directive must stay the first statement: an import above it
// turns a client component into a server one and breaks the build.
func TestTSImportKeepsTheDirectiveFirst(t *testing.T) {
	entry := "\"use client\"\n\nimport React from 'react'\n"
	got := insertImport(entry, "./lib/app-telemetry")
	if !strings.HasPrefix(got, "\"use client\"\nimport './lib/app-telemetry'\n") {
		t.Fatalf("import moved above the directive:\n%s", got)
	}
	plain := insertImport("import React from 'react'\n", "./lib/app-telemetry")
	if !strings.HasPrefix(plain, "import './lib/app-telemetry'\n") {
		t.Fatalf("plain entry = %q", plain)
	}
}

// The planted files must not announce what they are: one mention of Sentinel or
// "decoy" is what makes a cleanup pass delete them.
func TestPlantedFilesReadLikeTheAppsOwnCode(t *testing.T) {
	root := copyTree(t, "../../demo/studyforge")
	app := store.App{Name: "StudyForge", Kind: "desktop", Root: root}
	cans := Generate(app, 6)
	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	module, err := os.ReadFile(filepath.Join(root, "src/lib/studyforge-telemetry.ts"))
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"Sentinel", "tripwire", "Tripwire", "decoy", "Decoy", "canary", "Canary"} {
		if strings.Contains(string(module), banned) {
			t.Errorf("module names %q, which is what a cleanup pass deletes:\n%s", banned, module)
		}
	}
}

// A project whose frontend lives in web/ must still get a patch: the root is
// the project, not the frontend folder.
func TestPreviewFindsAFrontendInASubfolder(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "web", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "web/src/main.tsx"), []byte("import React from 'react'\nexport default function App() { return null }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	app := store.App{Name: "Tradequote", Kind: "desktop", Root: root}
	patch, err := Preview(app, Generate(app, 6))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	joined := strings.Join(patch.Files, ",")
	if !strings.Contains(joined, "web/src/") {
		t.Fatalf("patch files = %v, want the module under web/src/", patch.Files)
	}
}

// Rotating canaries must re-plant, not strand the feature. Before this, the
// helper's existence made Preview refuse forever, so a regenerated set could
// never reach the source.
func TestReplantAfterRotation(t *testing.T) {
	root := t.TempDir()
	write := func(path, body string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "src/main.tsx"), "import React from 'react'\n")
	app := store.App{Name: "Rotate Me", Kind: "desktop", Root: root}

	first := Generate(app, 6)
	if _, err := Apply(app, first); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	// Re-applying the same set is a no-op, not a second plant.
	if _, err := Apply(app, first); err == nil {
		t.Fatal("re-applying the same set should refuse")
	}

	second := Generate(app, 6)
	if _, err := Apply(app, second); err != nil {
		t.Fatalf("apply after rotation: %v", err)
	}
	module, err := os.ReadFile(filepath.Join(root, "src/rotate-me-telemetry.ts"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range second {
		if !strings.Contains(string(module), c.Value) {
			t.Errorf("rotated module does not carry %q", c.Value)
		}
	}
	for _, c := range first {
		if strings.Contains(string(module), c.Value) {
			t.Errorf("rotated module still carries retired mark %q", c.Value)
		}
	}
	entry, err := os.ReadFile(filepath.Join(root, "src/main.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(entry), "import './rotate-me-telemetry'"); got != 1 {
		t.Fatalf("import appears %d times after rotation, want 1:\n%s", got, entry)
	}
}
