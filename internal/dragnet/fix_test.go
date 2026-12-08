package dragnet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every test here works on a copy of a demo app. The real demos are fixtures
// for the whole team; a test that patches them would break a running demo.

// copyDemo copies demo/<name> into a temp dir, leaving dependencies behind: the
// scanner skips node_modules, so copying it would only slow the suite down.
func copyDemo(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "demo", name)
	dst := filepath.Join(t.TempDir(), name)
	if err := copyTree(src, dst); err != nil {
		t.Fatalf("copy %s: %v", name, err)
	}
	return dst
}

// copyStudyForge copies StudyForge and, when the demo has no build output,
// plants the one artifact the sourcemap tests read: the committed map and the
// bundle comment that points at it. `make -C demo/studyforge serve` produces a
// real dist, but a bare checkout has none, and a test that quietly skips half
// of the autofix suite is worse than a fixture that names what it stands in for.
func copyStudyForge(t *testing.T) string {
	t.Helper()
	root := copyDemo(t, "studyforge")
	assets := filepath.Join(root, "dist", "assets")
	if _, err := os.Stat(assets); err == nil {
		return root
	}
	base := filepath.Join(assets, "index-test.js")
	body := `/* StudyForge bundle */
console.log("booting")
//# sourceMappingURL=index-test.js.map
`
	write(t, base, body)
	write(t, base+".map", `{"version":3,"sources":["../src/main.tsx"],"mappings":""}`)
	return root
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), body, 0o644)
	})
}

func scan(t *testing.T, root string) Report {
	t.Helper()
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatalf("scan %s: %v", root, err)
	}
	return rep
}

func suggest(t *testing.T, root string, rep Report) []Fix {
	t.Helper()
	fixes, err := Suggest(root, rep)
	if err != nil {
		t.Fatalf("suggest: %v", err)
	}
	return fixes
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(body)
}

// fixOfKind returns the first fix of a kind, failing when the report has none.
func fixOfKind(t *testing.T, fixes []Fix, kind string) Fix {
	t.Helper()
	for _, fx := range fixes {
		if fx.Kind == kind {
			return fx
		}
	}
	t.Fatalf("no %s fix in %+v", kind, fixes)
	return Fix{}
}

// fixForFinding returns the fix offered for one finding ID.
func fixForFinding(fixes []Fix, id string) (Fix, bool) {
	for _, fx := range fixes {
		if fx.FindingID == id {
			return fx, true
		}
	}
	return Fix{}, false
}

// assertWellFormedDiff checks the shape a UI will render and Apply will parse:
// file headers, at least one hunk, and every file it claims to touch.
func assertWellFormedDiff(t *testing.T, fx Fix) {
	t.Helper()
	if strings.TrimSpace(fx.Diff) == "" {
		t.Fatalf("%s: empty diff", fx.Kind)
	}
	if !strings.HasPrefix(fx.Diff, "--- ") {
		t.Errorf("%s: diff does not start with a --- header:\n%s", fx.Kind, fx.Diff)
	}
	if len(fx.Files) == 0 {
		t.Fatalf("%s: diff touches no files", fx.Kind)
	}
	if !contains(fx.Files, fx.Path) {
		t.Errorf("%s: Path %q missing from Files %v", fx.Kind, fx.Path, fx.Files)
	}
	for _, f := range fx.Files {
		if filepath.IsAbs(f) || strings.Contains(f, "\\") {
			t.Errorf("%s: file %q is not a root-relative slash path", fx.Kind, f)
		}
		if !strings.Contains(fx.Diff, "+++ b/"+f+"\n") {
			t.Errorf("%s: no +++ header for %s in diff:\n%s", fx.Kind, f, fx.Diff)
		}
	}
	if !strings.Contains(fx.Diff, "\n@@ -") {
		t.Errorf("%s: diff has no hunk header:\n%s", fx.Kind, fx.Diff)
	}
	files, err := parsePatch(fx.Diff)
	if err != nil {
		t.Fatalf("%s: diff does not parse: %v\n%s", fx.Kind, err, fx.Diff)
	}
	if len(files) != len(fx.Files) {
		t.Errorf("%s: diff has %d files, Files lists %d", fx.Kind, len(files), len(fx.Files))
	}
	for _, pf := range files {
		if len(pf.hunks) == 0 {
			t.Errorf("%s: file %s has no hunks", fx.Kind, pf.newPath)
		}
	}
}

// firstRemovedLine returns the text a diff deletes first, so a test can mutate
// exactly what the patch depends on.
func firstRemovedLine(t *testing.T, diff string) (string, bool) {
	t.Helper()
	files, err := parsePatch(diff)
	if err != nil {
		t.Fatalf("parse diff: %v", err)
	}
	for _, pf := range files {
		for _, h := range pf.hunks {
			for _, line := range h.body {
				if len(line) > 0 && line[0] == '-' {
					return line[1:], true
				}
			}
		}
	}
	return "", false
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// --- sourcemap ------------------------------------------------------------

// StudyForge ships its maps with the flag on. One fix flips the flag; the stale
// build output in dist/ is what a rebuild replaces, so the test models that.
func TestFixSourcemapStudyForge(t *testing.T) {
	root := copyStudyForge(t)
	before := scan(t, root)
	if byCategory(before.Findings)[CatSourcemap] == 0 {
		t.Fatalf("fixture has no sourcemap finding: %v", byCategory(before.Findings))
	}

	fixes := suggest(t, root, before)
	fx := fixOfKind(t, fixes, KindSourcemap)
	assertWellFormedDiff(t, fx)

	if fx.Path != "vite.config.ts" {
		t.Errorf("fix points at %q, want vite.config.ts", fx.Path)
	}
	if !strings.Contains(fx.Diff, "-    sourcemap: true,") {
		t.Errorf("diff does not remove the flag:\n%s", fx.Diff)
	}
	if !strings.Contains(fx.Diff, "+    sourcemap: false, //") {
		t.Errorf("diff does not turn the flag off with a comment:\n%s", fx.Diff)
	}
	if !strings.Contains(fx.Diff, "public") {
		t.Errorf("comment does not say why maps are public:\n%s", fx.Diff)
	}
	if !strings.Contains(fx.Title, "source map") {
		t.Errorf("title %q does not say what it fixes", fx.Title)
	}

	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	cfg := readFile(t, filepath.Join(root, "vite.config.ts"))
	if strings.Contains(cfg, "sourcemap: true") {
		t.Errorf("config still enables maps:\n%s", cfg)
	}
	if !strings.Contains(cfg, "sourcemap: false") {
		t.Errorf("config does not disable maps:\n%s", cfg)
	}
	for _, line := range strings.Split(cfg, "\n") {
		if strings.Contains(line, "sourcemap: false") && !strings.Contains(line, "public") {
			t.Errorf("flag has no explanatory comment: %q", line)
		}
	}

	// vite build would now rewrite dist/ without a map. The committed map in the
	// copy is a build artifact, so the scan is run again on the rebuilt tree.
	if err := os.RemoveAll(filepath.Join(root, "dist")); err != nil {
		t.Fatal(err)
	}
	after := scan(t, root)
	if n := byCategory(after.Findings)[CatSourcemap]; n != 0 {
		t.Fatalf("still %d sourcemap findings after the fix: %+v", n, after.Findings)
	}

	// Applying the same fix twice must not quietly succeed again.
	if err := Apply(root, fx); err == nil {
		t.Error("applying an already-applied fix should fail, not silently rewrite")
	}
}

// --- secret_env -----------------------------------------------------------

// Client JS keys now move behind a server proxy (slice 06); secret_env remains
// for server/Go files (TestFixSecretEnvGo, and TestProxyFixGoFileKeepsSecretEnv
// in fix_proxy_test.go).
func TestFixSecretEnvStudyForge(t *testing.T) {
	root := copyDemo(t, "studyforge")
	before := scan(t, root)

	var finding Finding
	for _, f := range before.Findings {
		if f.Category == CatSecret && f.Location.File == "src/config.ts" {
			finding = f
		}
	}
	if finding.ID == "" {
		t.Fatalf("fixture has no secret in src/config.ts: %+v", before.Findings)
	}

	fixes := suggest(t, root, before)
	fx, ok := fixForFinding(fixes, finding.ID)
	if !ok {
		t.Fatalf("no fix for %s: %+v", finding.ID, fixes)
	}
	if fx.Kind != KindSecretProxy {
		t.Fatalf("fix kind %q, want %q", fx.Kind, KindSecretProxy)
	}
	assertWellFormedDiff(t, fx)

	if fx.Path != "src/config.ts" {
		t.Errorf("fix points at %q", fx.Path)
	}
	if !contains(fx.Files, ".env.example") {
		t.Errorf(".env.example is not in the fix: %v", fx.Files)
	}
	if !contains(fx.Files, "server/sentinel-proxy-openai.mjs") {
		t.Errorf("the server-side proxy is not in the fix: %v", fx.Files)
	}
	if !strings.Contains(fx.Diff, "+OPENAI_API_KEY=\n") {
		t.Errorf("diff does not add an empty variable to .env.example:\n%s", fx.Diff)
	}
	if !strings.Contains(fx.Title, "OPENAI_API_KEY") {
		t.Errorf("title %q does not name the variable", fx.Title)
	}

	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}

	cfg := readFile(t, filepath.Join(root, "src", "config.ts"))
	if strings.Contains(cfg, "sk-proj-studyforge-demo-key-4f8a2c9e") {
		t.Errorf("the key is still in the source:\n%s", cfg)
	}
	if !strings.Contains(cfg, "/api/sentinel-proxy/openai/v1") {
		t.Errorf("the source does not point at the proxy:\n%s", cfg)
	}
	if !strings.Contains(cfg, "export const OPENAI_API_KEY") {
		t.Errorf("the export disappeared, breaking its importers:\n%s", cfg)
	}

	example := readFile(t, filepath.Join(root, ".env.example"))
	if !strings.Contains(example, "OPENAI_API_KEY=\n") {
		t.Errorf(".env.example has no empty variable:\n%s", example)
	}
	if strings.Contains(example, "sk-") {
		t.Errorf(".env.example must never hold a real value:\n%s", example)
	}
	if _, err := os.Stat(filepath.Join(root, ".env")); !os.IsNotExist(err) {
		t.Errorf(".env was written (err=%v): only .env.example is ours", err)
	}

	// The source no longer leaks; the vendored copy in dist/ is build output and
	// is left alone on purpose (patching a bundle would be overwritten anyway).
	for _, f := range scan(t, root).Findings {
		if f.Category == CatSecret && f.Location.File == "src/config.ts" {
			t.Errorf("secret still reported in src/config.ts: %+v", f)
		}
	}
	for _, fx := range fixes {
		if strings.HasPrefix(fx.Path, "dist/") {
			t.Errorf("fix offered for build output: %+v", fx)
		}
	}
}

// The same move for Go, which needs os.Getenv and an existing import.
func TestFixSecretEnvGo(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "main.go")
	write(t, src, `package main

import "os"

func main() {
	apiKey := "sk-proj-go-demo-not-a-real-key"
	_ = apiKey
	_ = os.Getenv
}
`)
	rep := scan(t, root)
	fixes := suggest(t, root, rep)
	fx := fixOfKind(t, fixes, KindSecretEnv)
	assertWellFormedDiff(t, fx)

	if !strings.Contains(fx.Diff, `os.Getenv("API_KEY")`) {
		t.Errorf("Go fix does not read the environment:\n%s", fx.Diff)
	}
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	body := readFile(t, src)
	if strings.Contains(body, "sk-proj-go-demo") {
		t.Errorf("key still in the Go file:\n%s", body)
	}
	if !strings.Contains(body, `os.Getenv("API_KEY")`) {
		t.Errorf("Go file does not read the variable:\n%s", body)
	}

	// Without the import we would ship a file that does not compile: skip it.
	noImport := t.TempDir()
	write(t, filepath.Join(noImport, "main.go"), `package main

func main() {
	apiKey := "sk-proj-go-demo-not-a-real-key"
	_ = apiKey
}
`)
	fixes = suggest(t, noImport, scan(t, noImport))
	if _, ok := fixForFinding(fixes, "F-001"); ok {
		t.Errorf("offered a fix that would not compile: %+v", fixes)
	}
}

// --- debug_strip ----------------------------------------------------------

func TestFixDebugStripStudyForge(t *testing.T) {
	root := copyDemo(t, "studyforge")
	before := scan(t, root)

	var srcFindings []Finding
	for _, f := range before.Findings {
		if f.Category == CatDebug && !strings.HasPrefix(f.Location.File, "dist/") {
			srcFindings = append(srcFindings, f)
		}
	}
	if len(srcFindings) < 3 {
		t.Fatalf("fixture should have three console.log calls in src, got %+v", srcFindings)
	}

	fixes := suggest(t, root, before)
	for _, f := range srcFindings {
		fx, ok := fixForFinding(fixes, f.ID)
		if !ok {
			t.Fatalf("no fix for %s (%s:%d)", f.ID, f.Location.File, f.Location.Line)
		}
		if fx.Kind != KindDebugStrip {
			t.Fatalf("%s: kind %q", f.ID, fx.Kind)
		}
		assertWellFormedDiff(t, fx)
		if !strings.Contains(fx.Diff, "-    console.log(") && !strings.Contains(fx.Diff, "-  console.log(") {
			t.Errorf("%s: diff does not remove a console.log line:\n%s", f.ID, fx.Diff)
		}
	}

	// Apply in patch order, which is what the UI does when a user clicks each fix.
	for _, f := range srcFindings {
		fx, _ := fixForFinding(fixes, f.ID)
		if err := Apply(root, fx); err != nil {
			t.Fatalf("apply %s: %v", f.ID, err)
		}
	}

	for _, f := range srcFindings {
		body := readFile(t, filepath.Join(root, filepath.FromSlash(f.Location.File)))
		if strings.Contains(body, "console.log(") {
			t.Errorf("%s still logs:\n%s", f.Location.File, body)
		}
	}
	// Removing a statement must not damage the code around it.
	db := readFile(t, filepath.Join(root, "src", "lib", "db.ts"))
	if !strings.Contains(db, "saveNotes(seededNotes)") || !strings.Contains(db, "export function resetEverything(): void {") {
		t.Errorf("the edit damaged db.ts:\n%s", db)
	}

	for _, f := range scan(t, root).Findings {
		if f.Category == CatDebug && !strings.HasPrefix(f.Location.File, "dist/") {
			t.Errorf("debug finding survived the fix: %+v", f)
		}
	}
}

// Two fixes in one file stay applicable in any order: removing an earlier line
// shifts the later one, and the hunk still has to find its text.
func TestFixApplyOrderIndependent(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "app.ts"), `export function first(): void {
  console.log("first")
}

export function second(): void {
  console.log("second")
}

export function keep(): string {
  return "kept"
}
`)
	rep := scan(t, root)
	fixes := suggest(t, root, rep)

	var first, second Fix
	for _, fx := range fixes {
		switch fx.FindingID {
		case "F-001":
			first = fx
		case "F-002":
			second = fx
		}
	}
	if first.Kind != KindDebugStrip || second.Kind != KindDebugStrip {
		t.Fatalf("expected two debug fixes, got %+v", fixes)
	}

	// The lower line first, so the second patch has to move up.
	if err := Apply(root, first); err != nil {
		t.Fatalf("apply first: %v", err)
	}
	if err := Apply(root, second); err != nil {
		t.Fatalf("apply second after the first shifted its line: %v", err)
	}

	body := readFile(t, filepath.Join(root, "app.ts"))
	if strings.Contains(body, "console.log") {
		t.Errorf("a log survived:\n%s", body)
	}
	if !strings.Contains(body, `return "kept"`) {
		t.Errorf("unrelated code was lost:\n%s", body)
	}
}

// A call spread over several lines cannot be removed a line at a time, so it is
// skipped rather than half-rewritten.
func TestFixDebugStripSkipsComplexCalls(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "app.ts"), `export function noisy(x: number): number {
  console.log(
    "value",
    x,
  )
  return x
}

export function oneLine(x: number): number {
  console.log("x is", x)
  return x
}
`)
	rep := scan(t, root)
	fixes := suggest(t, root, rep)

	var complex, simple Finding
	for _, f := range rep.Findings {
		if f.Category != CatDebug {
			continue
		}
		if f.Location.Line == 2 {
			complex = f
		}
		if f.Location.Line == 10 {
			simple = f
		}
	}
	if complex.ID == "" || simple.ID == "" {
		t.Fatalf("fixture did not produce both calls: %+v", rep.Findings)
	}
	if _, ok := fixForFinding(fixes, complex.ID); ok {
		t.Error("offered to rewrite a multi-line console.log")
	}
	fx, ok := fixForFinding(fixes, simple.ID)
	if !ok {
		t.Fatalf("no fix for the whole-line call: %+v", fixes)
	}
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	body := readFile(t, filepath.Join(root, "app.ts"))
	if !strings.Contains(body, `"value",`) {
		t.Errorf("the skipped call was touched:\n%s", body)
	}
	if strings.Contains(body, "x is") {
		t.Errorf("the simple call survived:\n%s", body)
	}
}

// --- refusal cases --------------------------------------------------------

// A fix is a snapshot of text. If the file moved on, Apply must refuse instead
// of writing a patch that no longer means anything.
func TestFixApplyRefusesAfterFileEdit(t *testing.T) {
	cases := []struct {
		name    string
		fixKind string
		// edit mutates the very line the patch removes, the way a user would
		// before clicking Apply.
		edit func(t *testing.T, path string, fx Fix)
	}{
		{
			name:    "sourcemap flag reworded",
			fixKind: KindSourcemap,
			edit: func(t *testing.T, p string, _ Fix) {
				replaceInFile(t, p, "sourcemap: true,", "sourcemap: !!process.env.MAPS,")
			},
		},
		{
			name:    "secret rotated",
			fixKind: KindSecretProxy,
			edit: func(t *testing.T, p string, _ Fix) {
				replaceInFile(t, p, "sk-proj-studyforge-demo-key-4f8a2c9e", "sk-proj-rotated-key-for-test")
			},
		},
		{
			name:    "log line reworded",
			fixKind: KindDebugStrip,
			edit: func(t *testing.T, p string, fx Fix) {
				removed, ok := firstRemovedLine(t, fx.Diff)
				if !ok {
					t.Fatal("debug fix removes no line")
				}
				replaceInFile(t, p, removed, removed+" // edited")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := copyStudyForge(t)
			rep := scan(t, root)
			fx := fixOfKind(t, suggest(t, root, rep), tc.fixKind)
			path := filepath.Join(root, filepath.FromSlash(fx.Path))

			// Snapshot every file the patch would touch, so a refusal can be
			// checked for side effects in the second file too.
			untouched := map[string]string{}
			for _, rel := range fx.Files {
				body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
				if err != nil {
					untouched[rel] = "<absent>"
					continue
				}
				untouched[rel] = string(body)
			}

			tc.edit(t, path, fx)
			edited := readFile(t, path)

			err := Apply(root, fx)
			if err == nil {
				t.Fatalf("%s: applied a fix over a file edited after Suggest", tc.fixKind)
			}
			if !strings.Contains(err.Error(), "changed since the fix was suggested") {
				t.Errorf("error does not explain the refusal: %v", err)
			}
			if got := readFile(t, path); got != edited {
				t.Errorf("%s: refusal still rewrote the file", tc.fixKind)
			}
			for _, rel := range fx.Files {
				if rel == fx.Path {
					continue
				}
				got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
				switch {
				case err != nil:
					if untouched[rel] != "<absent>" {
						t.Errorf("%s: refusal removed %s", tc.fixKind, rel)
					}
				case string(got) != untouched[rel]:
					t.Errorf("%s: refusal wrote %s anyway", tc.fixKind, rel)
				}
			}
		})
	}
}

// Nothing outside the scanned root is ever written, whatever a diff claims.
func TestFixApplyRefusesOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(filepath.Dir(root), "sentinel-fix-escape.txt")
	if err := os.WriteFile(outside, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(outside)

	for _, diff := range []string{
		"--- a/../sentinel-fix-escape.txt\n+++ b/../sentinel-fix-escape.txt\n@@ -1,1 +1,1 @@\n-original\n+owned\n",
		"--- a/" + outside + "\n+++ b/" + outside + "\n@@ -1,1 +1,1 @@\n-original\n+owned\n",
		"--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-OLD=1\n+NEW=1\n",
	} {
		fx := Fix{FindingID: "F-001", Kind: KindSecretEnv, Path: "x", Diff: diff, Files: []string{"x"}}
		if err := Apply(root, fx); err == nil {
			t.Errorf("applied a diff outside the root or into .env:\n%s", diff)
		}
	}
	if body := readFile(t, outside); body != "original\n" {
		t.Fatalf("file outside the root was written: %q", body)
	}
}

// Suggestions are deterministic: the same report yields the same fixes.
func TestFixSuggestDeterministic(t *testing.T) {
	root := copyDemo(t, "studyforge")
	rep := scan(t, root)

	first, err := Suggest(root, rep)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		again, err := Suggest(root, rep)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%+v", first) != fmt.Sprintf("%+v", again) {
			t.Fatalf("Suggest is not deterministic:\n%+v\n%+v", first, again)
		}
	}
}

// Findings that need a design decision, and URL reports, produce no fix.
func TestFixNoFixForHumanFindings(t *testing.T) {
	root := copyDemo(t, "tradequote")
	rep := scan(t, root)

	// Slice 07: a decision-table module now has a move_to_server scaffold; everything else stays human.
	fixes := suggest(t, root, rep)
	var moves []Fix
	for _, f := range rep.Findings {
		fx, ok := fixForFinding(fixes, f.ID)
		if !ok {
			continue
		}
		if f.Category != CatLogic || fx.Kind != KindMoveLogic || fx.Path != "web/src/lib/pricing.ts" {
			t.Errorf("offered a patch for %s %s: %+v", f.Category, f.Location, fx)
		}
		moves = append(moves, fx)
	}
	if len(moves) != 1 || len(fixes) != 1 {
		t.Errorf("expected exactly one move_to_server fix for web/src/lib/pricing.ts, got %+v", fixes)
	}

	urlReport := Report{
		Target: "http://localhost:5174/",
		Kind:   "url",
		Findings: []Finding{{
			ID:       "F-001",
			Category: CatSourcemap,
			Location: Location{URL: "http://localhost:5174/assets/app.js.map"},
		}},
	}
	if got, err := Suggest(root, urlReport); err != nil || len(got) != 0 {
		t.Errorf("URL report produced fixes (%+v, %v): there is no file to patch", got, err)
	}
}

// --- diff engine ----------------------------------------------------------

// The diff engine is the part everything else trusts; check the shapes a patch
// can take, and that applying a hunk reproduces the target text exactly.
func TestFixDiffRoundTrip(t *testing.T) {
	cases := []struct {
		name   string
		before string
		after  string
	}{
		{"replace middle", "a\nb\nc\nd\n", "a\nb\nC\nd\n"},
		{"insert at top", "b\nc\n", "a\nb\nc\n"},
		{"insert at end", "a\nb\n", "a\nb\nc\n"},
		{"delete last line", "a\nb\nc\n", "a\nb\n"},
		{"delete first line", "a\nb\nc\n", "b\nc\n"},
		{"two far hunks", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", "1\nX\n3\n4\n5\n6\n7\n8\n9\n10\nY\n12\n"},
		{"no trailing newline", "a\nb\nc", "a\nB\nc"},
		{"whole file new", "", "one\ntwo\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diff, files := buildPatch([]fileEdit{{
				path:   "f.txt",
				before: tc.before,
				after:  tc.after,
				create: tc.before == "",
			}})
			if diff == "" {
				t.Fatal("no diff for a real change")
			}
			if tc.before == tc.after {
				t.Fatal("test case changes nothing")
			}
			parsed, err := parsePatch(diff)
			if err != nil {
				t.Fatalf("parse: %v\n%s", err, diff)
			}
			if len(parsed) != 1 {
				t.Fatalf("expected one file section, got %d", len(parsed))
			}
			if tc.before == "" {
				body, err := newFileBody(parsed[0])
				if err != nil {
					t.Fatalf("new file: %v", err)
				}
				if body != tc.after {
					t.Fatalf("new file body = %q, want %q", body, tc.after)
				}
			} else {
				lines, nl := splitLines(tc.before)
				out, err := applyHunks(lines, parsed[0])
				if err != nil {
					t.Fatalf("apply: %v\n%s", err, diff)
				}
				if got := joinLines(out, nl); got != tc.after {
					t.Fatalf("applied = %q, want %q\n%s", got, tc.after, diff)
				}
			}
			if len(files) != 1 || files[0] != "f.txt" {
				t.Fatalf("files = %v", files)
			}
		})
	}
}

// Appending to a shared file (the .env.example case) keeps every entry.
func TestFixDiffSharedFile(t *testing.T) {
	root := t.TempDir()
	env := loadEnvExample(root)

	before1, after1, ok := env.withName("OPENAI_API_KEY")
	if !ok || before1 != "" || !strings.Contains(after1, "OPENAI_API_KEY=") {
		t.Fatalf("first name: ok=%v before=%q after=%q", ok, before1, after1)
	}
	if _, _, ok := env.withName("OPENAI_API_KEY"); ok {
		t.Error("added the same name twice")
	}
	before2, after2, ok := env.withName("STRIPE_SECRET_KEY")
	if !ok || !strings.Contains(before2, "OPENAI_API_KEY=") || !strings.Contains(after2, "STRIPE_SECRET_KEY=") {
		t.Fatalf("second name: ok=%v\n%s\n%s", ok, before2, after2)
	}
	if strings.Contains(after2, "sk-") {
		t.Errorf("a value leaked into .env.example:\n%s", after2)
	}
}

// --- helpers --------------------------------------------------------------

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func replaceInFile(t *testing.T, path, old, new string) {
	t.Helper()
	body := readFile(t, path)
	if !strings.Contains(body, old) {
		t.Fatalf("%s does not contain %q", path, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(body, old, new, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A root reached through a symlink must still be usable. On macOS /var is a
// symlink to /private/var, so every t.TempDir() root is one; comparing a
// resolved file against an unresolved root refused the whole tree and made
// Reachable() report "unreachable" for code that was plainly imported.
func TestFixFileWorksThroughASymlinkedRoot(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(real, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "src", "app.ts"), []byte("export const a = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := fixFile(link, "src/app.ts")
	if err != nil {
		t.Fatalf("fixFile through a symlinked root: %v", err)
	}
	if want := filepath.Join(link, "src", "app.ts"); got != want {
		t.Fatalf("fixFile = %q, want %q", got, want)
	}
}

// The escape hatch must stay closed: a symlink inside the root that points
// outside it is still refused, resolved root or not.
func TestFixFileStillRefusesASymlinkEscapingTheRoot(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "secret.ts")
	if err := os.WriteFile(victim, []byte("export const secret = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(root, "linked.ts")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := fixFile(root, "linked.ts"); err == nil {
		t.Fatal("fixFile followed a symlink out of the root")
	}
}
