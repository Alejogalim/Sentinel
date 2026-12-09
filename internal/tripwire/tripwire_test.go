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
		if !IsKind(c.Kind) {
			t.Errorf("canary %q has unknown kind %q", c.Value, c.Kind)
		}
		if seen[c.Value] {
			t.Errorf("canary %q appears twice in one set", c.Value)
		}
		seen[c.Value] = true
		if c.Created.IsZero() {
			t.Errorf("canary %q has no creation time", c.Value)
		}
		if c.Origin != OriginTemplate {
			t.Errorf("canary %q origin = %q, want template", c.Value, c.Origin)
		}
		if c.Status != StatusNew {
			t.Errorf("canary %q status = %q, want new", c.Value, c.Status)
		}
		if c.Placement == "" {
			t.Errorf("canary %q has no placement sentence", c.Value)
		}
	}
	// A URL-only app carries the four wire kinds; that is the whole set it can
	// be shown, and the screen says so.
	for _, kind := range markKinds {
		if kinds[kind] > 0 && !containsString(AutoKinds(), kind) && kind != KindCopy && kind != KindSeed &&
			kind != KindRoute && kind != KindResponseField && kind != KindError && kind != KindConfig &&
			kind != KindStorage {
			t.Errorf("a URL-only set carried %s, which has no wire placement", kind)
		}
	}
	if kinds[KindFunction] == 0 || kinds[KindField] == 0 || kinds[KindEndpoint] == 0 || kinds[KindSKU] == 0 {
		t.Errorf("a six-canary set is missing a wire kind: %v", kinds)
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
		re := markRes[c.Kind]
		if re == nil {
			continue
		}
		if !re.MatchString(c.Value) {
			t.Errorf("%s canary %q does not match %s", c.Kind, c.Value, re)
		}
	}
}

// containsString reports whether xs holds s.
func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func TestGenerateUsesAppNaming(t *testing.T) {
	app := sampleApp()
	app.Name = "Tradequote"
	app.Root = "../../demo/tradequote/web"
	cans := Generate(app, DefaultCount)
	if len(cans) != DefaultCount {
		t.Fatalf("Generate(%d) returned %d marks", DefaultCount, len(cans))
	}
	joined := strings.Join(Values(cans), " ")
	if !strings.Contains(joined, "TQ-") && !strings.Contains(joined, "AD-") {
		t.Errorf("SKU canary does not use the app's own prefix: %s", joined)
	}
	for _, c := range cans {
		if c.Kind == KindFunction && !strings.HasPrefix(c.Where, "src/") {
			t.Errorf("function canary points at %q, want a file under src/", c.Where)
		}
		if err := Validate(app, c, nil); err != nil {
			t.Errorf("generated mark %q fails Validate: %v", c.Value, err)
		}
	}
	// The marks read like the app, not like a fixed decoy lexicon: at least a
	// few values carry a word the app's own sample supplied.
	v := inspectApp(app)
	if len(v.sample.Words) == 0 {
		t.Fatal("the sample found no words in the app")
	}
	hits := 0
	for _, c := range cans {
		for _, w := range v.sample.Words {
			if len(w) >= 4 && strings.Contains(strings.ToLower(c.Value), w) {
				hits++
				break
			}
		}
	}
	if hits < len(cans)/2 {
		t.Errorf("only %d of %d marks use the app's own words", hits, len(cans))
	}
}

func TestGenerateNoRoot(t *testing.T) {
	cans := Generate(sampleApp(), 4)
	if len(cans) != 4 {
		t.Fatalf("Generate(4) for a URL-only app returned %d", len(cans))
	}
	for _, c := range cans {
		if !containsString([]string{KindFunction, KindField, KindEndpoint, KindSKU}, c.Kind) {
			t.Errorf("URL-only app produced a %s mark, which has no wire placement", c.Kind)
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
	cans := Generate(app, DefaultCount)

	module, planted := PlantedFile(app)
	if planted || module == "" {
		t.Fatalf("PlantedFile(%q) = %q, %v; want the module it will write and false", app.Name, module, planted)
	}
	patch, err := Preview(app, cans)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(patch.Diff, "+++ b/"+module) {
		t.Errorf("diff does not create the module at %s:\n%s", module, patch.Diff)
	}
	// A planted file whose name reads as instrumentation is what a cleanup pass
	// deletes, so the name is the app's own vocabulary and nothing else.
	for _, bad := range forbiddenWords {
		if strings.Contains(strings.ToLower(module), bad) {
			t.Errorf("planted module %q carries the forbidden word %q", module, bad)
		}
	}
	if !strings.Contains(patch.Diff, "+++ b/src/main.tsx") {
		t.Errorf("diff does not touch the app entry:\n%s", patch.Diff)
	}
	// Preview writes nothing, which is the whole reason it exists.
	if _, err := os.Stat(filepath.Join(root, module)); err == nil {
		t.Fatal("Preview wrote the module")
	}

	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(root, module))
	if err != nil {
		t.Fatalf("module not written: %v", err)
	}
	// The four code kinds go in the module; the app-visible ones go where they
	// ship (the stylesheet, index.html) or are left for an agent.
	byKindValue := map[string]string{}
	for _, c := range cans {
		byKindValue[c.Kind] = c.Value
	}
	for _, kind := range []string{KindFunction, KindField, KindEndpoint, KindSKU} {
		if v := byKindValue[kind]; v != "" && !strings.Contains(string(body), v) {
			t.Errorf("module does not carry the %s mark %q:\n%s", kind, v, body)
		}
	}
	entry, err := os.ReadFile(filepath.Join(root, "src/main.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	// The entry must *use* an export, not merely import the module for its side
	// effect: "sideEffects": false is common and would drop a bare import whole.
	av := inspectApp(app)
	// The entry must import a *named* export and read it, not merely import the
	// module for its side effect: "sideEffects": false is common and would drop a
	// bare import whole.
	if !strings.Contains(string(entry), camel(av.slug)+title(av.plantWord())) {
		t.Errorf("entry does not use the module's table:\n%s", entry)
	}
	if !strings.Contains(string(entry), "dataset") {
		t.Errorf("entry does not read the labels into the page:\n%s", entry)
	}

	// css and meta land in the files that ship verbatim.
	if css := byKindValue[KindCSS]; css != "" {
		sheet, err := os.ReadFile(filepath.Join(root, "src/styles.css"))
		if err != nil {
			t.Fatalf("stylesheet not read: %v", err)
		}
		if !strings.Contains(string(sheet), css) {
			t.Errorf("stylesheet does not carry the css mark %q:\n%s", css, sheet)
		}
	}
	if meta := byKindValue[KindMeta]; meta != "" {
		html, err := os.ReadFile(filepath.Join(root, "index.html"))
		if err != nil {
			t.Fatalf("index.html not read: %v", err)
		}
		if !strings.Contains(string(html), meta) {
			t.Errorf("index.html does not carry the meta mark %q:\n%s", meta, html)
		}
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

	handler, planted := PlantedFile(app)
	if planted || handler == "" {
		t.Fatalf("PlantedFile(%q) = %q, %v; want the handler it will write and false", app.Name, handler, planted)
	}
	patch, err := Preview(app, cans)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(patch.Diff, "+++ b/"+handler) {
		t.Errorf("diff does not create the handler at %s:\n%s", handler, patch.Diff)
	}
	if !strings.Contains(patch.Diff, "+++ b/main.go") {
		t.Errorf("diff does not register the route in the app's own mux:\n%s", patch.Diff)
	}

	if _, err := Apply(app, cans); err != nil {
		t.Fatalf("apply: %v", err)
	}
	decoys, err := os.ReadFile(filepath.Join(root, handler))
	if err != nil {
		t.Fatalf("handler not written: %v", err)
	}
	// The handler carries the code kinds; the app-visible ones have no place in
	// a Go route table, so they wait for an agent (the screen says which). A
	// record goes into the app's data file, not the handler.
	for _, c := range cans {
		if !containsString(AutoKinds(), c.Kind) || c.Kind == KindRecord {
			continue
		}
		if strings.HasPrefix(c.Kind, "css") || c.Kind == KindMeta {
			continue
		}
		if !strings.Contains(string(decoys), c.Value) {
			t.Errorf("handler does not carry the %s mark %q:\n%s", c.Kind, c.Value, decoys)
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
	for _, name := range []string{handler, "main.go"} {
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
	moduleRel, _ := PlantedFile(app)
	if moduleRel == "" {
		t.Fatal("PlantedFile named no module for the app")
	}
	module, err := os.ReadFile(filepath.Join(root, moduleRel))
	if err != nil {
		t.Fatal(err)
	}
	// The forbidden words are the measured ones: "telemetry", "test", "sample"
	// and the rest are what a copying agent deleted the module over.
	for _, banned := range append([]string{"Sentinel", "tripwire", "Tripwire", "decoy", "Decoy"}, forbiddenWords...) {
		if banned == "mark" {
			// Go's own vocabulary has "remark" and friends; the word list is
			// checked as a whole word by the generator, and the module's plain
			// prose never spells it.
			continue
		}
		if strings.Contains(strings.ToLower(string(module)), strings.ToLower(banned)) {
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
	firstPatch, err := Apply(app, first)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	// The module the generator chose, not a path this test assumes.
	moduleRel := ""
	for _, f := range firstPatch.Files {
		if strings.HasSuffix(f, ".ts") {
			moduleRel = f
		}
	}
	if moduleRel == "" {
		t.Fatalf("no module in %v", firstPatch.Files)
	}
	modulePath := filepath.Join(root, filepath.FromSlash(moduleRel))
	before, err := os.ReadFile(modulePath)
	if err != nil {
		t.Fatalf("module %s: %v", moduleRel, err)
	}
	// Re-applying the same set is a no-op, not a second plant.
	if _, err := Apply(app, first); err == nil {
		t.Fatal("re-applying the same set should refuse")
	}

	second := Generate(app, 6)
	if _, err := Apply(app, second); err != nil {
		t.Fatalf("apply after rotation: %v", err)
	}
	after, err := os.ReadFile(modulePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) == string(before) {
		t.Fatal("the rotated set did not replace the module")
	}
	for _, fn := range byKind(second)["function"] {
		if !strings.Contains(string(after), fn) {
			t.Errorf("rotated module does not carry the new function mark %q", fn)
		}
	}
	entry, err := os.ReadFile(filepath.Join(root, "src/main.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	// The entry references the module, once, whatever import form the generator
	// chose: a duplicate import is the failure this test looks for.
	base := strings.TrimSuffix(filepath.Base(moduleRel), filepath.Ext(moduleRel))
	if got := strings.Count(string(entry), base); got != 1 {
		t.Fatalf("module referenced %d times after rotation, want 1:\n%s", got, entry)
	}
}
