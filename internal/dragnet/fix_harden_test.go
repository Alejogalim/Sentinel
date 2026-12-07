package dragnet

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hardenVite is the StudyForge vite config, copied byte for byte into a temp root.
func hardenVite(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	body, err := os.ReadFile(filepath.Join("..", "..", "demo", "studyforge", "vite.config.ts"))
	if err != nil {
		t.Fatalf("read demo vite config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "vite.config.ts"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// changedLines counts the lines a diff adds and removes, not counting headers.
func changedLines(diff string) (added, removed []string) {
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "+++"), strings.HasPrefix(line, "---"):
		case strings.HasPrefix(line, "+"):
			added = append(added, line[1:])
		case strings.HasPrefix(line, "-"):
			removed = append(removed, line[1:])
		}
	}
	return added, removed
}

func TestHardenBuildStudyForgeFlipsMapsAndAddsOneEsbuildLine(t *testing.T) {
	root := hardenVite(t)
	before := readFile(t, filepath.Join(root, "vite.config.ts"))

	fx, err := HardenBuild(root)
	if err != nil {
		t.Fatalf("HardenBuild: %v", err)
	}
	if fx.Kind != KindBuildHarden || fx.FindingID != "HARDEN" || fx.Title != "Harden the production build" {
		t.Errorf("fix identity = %q %q %q", fx.Kind, fx.FindingID, fx.Title)
	}
	assertWellFormedDiff(t, fx)

	added, removed := changedLines(fx.Diff)
	if len(removed) != 1 || removed[0] != "    sourcemap: true," {
		t.Errorf("removed lines = %q, want only the sourcemap flag", removed)
	}
	var esbuild []string
	for _, l := range added {
		if strings.Contains(l, "esbuild:") {
			esbuild = append(esbuild, l)
		}
	}
	if len(added) != 2 || len(esbuild) != 1 {
		t.Fatalf("added lines = %q, want the flag and exactly one esbuild line", added)
	}
	if esbuild[0] != "  esbuild: { drop: process.argv.includes('build') ? ['console', 'debugger'] : [], legalComments: 'none' }," {
		t.Errorf("esbuild line = %q", esbuild[0])
	}

	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	after := readFile(t, filepath.Join(root, "vite.config.ts"))
	if strings.Count(after, "esbuild:") != 1 || !strings.Contains(after, "sourcemap: false,") {
		t.Errorf("config after apply:\n%s", after)
	}
	if !strings.Contains(after, "// Sourcemaps ON for production.") || !strings.Contains(after, "plugins: [react()]") {
		t.Errorf("comments or other settings were lost:\n%s", after)
	}
	if strings.Count(after, "\n") != strings.Count(before, "\n")+1 {
		t.Errorf("expected exactly one line added on top of the flag flip")
	}
}

// Idempotence: once applied, a second harden has nothing to do and says so.
func TestHardenBuildIsIdempotent(t *testing.T) {
	root := hardenVite(t)
	fx, err := HardenBuild(root)
	if err != nil {
		t.Fatalf("first HardenBuild: %v", err)
	}
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := HardenBuild(root); !IsNoFix(err) {
		t.Fatalf("second HardenBuild err = %v, want a no-fix answer", err)
	}
}

// A config that already drops console and only needs the flag flipped gets just
// that one line, and an unrelated config with no anchor is refused.
func TestHardenBuildEdgeCases(t *testing.T) {
	t.Run("esbuild already set", func(t *testing.T) {
		root := t.TempDir()
		write(t, filepath.Join(root, "vite.config.ts"),
			"export default {\n  esbuild: { drop: ['console'] },\n  build: {\n    sourcemap: true,\n  },\n}\n")
		fx, err := HardenBuild(root)
		if err != nil {
			t.Fatalf("HardenBuild: %v", err)
		}
		added, removed := changedLines(fx.Diff)
		if len(added) != 1 || len(removed) != 1 {
			t.Errorf("want only the flag flipped: +%q -%q", added, removed)
		}
	})
	t.Run("no anchor", func(t *testing.T) {
		root := t.TempDir()
		write(t, filepath.Join(root, "vite.config.ts"), "export default { server: { port: 1 } }\n")
		if _, err := HardenBuild(root); !IsNoFix(err) {
			t.Fatalf("err = %v, want a no-fix answer", err)
		}
	})
	t.Run("no vite config at the root", func(t *testing.T) {
		root := t.TempDir()
		write(t, filepath.Join(root, "web", "vite.config.ts"), "export default { build: { sourcemap: true } }\n")
		if _, err := HardenBuild(root); !IsNoFix(err) {
			t.Fatalf("err = %v, want a no-fix answer for a config only under web/", err)
		}
	})
}

// The self-check of the sourcemap finding on StudyForge closes it, the same as it
// does for the one-line flag fix.
func TestHardenBuildSelfCheckClosesTheSourcemapFinding(t *testing.T) {
	root := hardenVite(t)
	rep := scan(t, root)
	var finding Finding
	for _, f := range rep.Findings {
		if f.Category == CatSourcemap {
			finding = f
		}
	}
	if finding.ID == "" {
		t.Fatalf("no sourcemap finding in %+v", rep.Findings)
	}
	fx, err := HardenBuild(root)
	if err != nil {
		t.Fatal(err)
	}
	res, err := SelfCheck(context.Background(), root, fx, finding)
	if err != nil {
		t.Fatalf("self-check: %v", err)
	}
	if !res.Closed {
		t.Errorf("harden fix does not close the sourcemap finding: %+v", res)
	}
}

// A Next config flips productionBrowserSourceMaps on the line the finding names,
// and the Suggest path reaches it once the Vite path has no config to offer.
func TestSourcemapFixNextConfig(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "next.config.js"),
		"const nextConfig = {\n  reactStrictMode: true,\n  productionBrowserSourceMaps: true,\n}\nmodule.exports = nextConfig\n")
	f := Finding{ID: "F-001", Severity: High, Category: CatSourcemap,
		Location: Location{File: "next.config.js", Line: 3}, Autofix: true}
	fixes := suggest(t, root, Report{Kind: "folder", Findings: []Finding{f}})
	fx := fixOfKind(t, fixes, KindSourcemap)
	if fx.FindingID != "F-001" || fx.Path != "next.config.js" {
		t.Fatalf("fix = %+v", fx)
	}
	assertWellFormedDiff(t, fx)
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	got := readFile(t, filepath.Join(root, "next.config.js"))
	if !strings.Contains(got, "productionBrowserSourceMaps: false,") || strings.Contains(got, "productionBrowserSourceMaps: true") ||
		!strings.Contains(got, "reactStrictMode: true") {
		t.Errorf("next config after apply:\n%s", got)
	}
}

func TestSourcemapFixWebpackDevtool(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "webpack.config.js"),
		"module.exports = {\n  mode: 'production',\n  devtool: 'source-map',\n}\n")
	f := Finding{ID: "F-002", Severity: High, Category: CatSourcemap,
		Location: Location{File: "webpack.config.js", Line: 3}, Autofix: true}
	fx, err := suggestConfigSourcemap(root, f)
	if err != nil {
		t.Fatalf("suggestConfigSourcemap: %v", err)
	}
	if err := Apply(root, fx); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got := readFile(t, filepath.Join(root, "webpack.config.js")); !strings.Contains(got, "devtool: false,") {
		t.Errorf("webpack config after apply:\n%s", got)
	}
	if _, err := suggestConfigSourcemap(root, Finding{ID: "F-003", Category: CatSourcemap,
		Location: Location{File: "webpack.config.js", Line: 3}}); !IsNoFix(err) {
		t.Errorf("a second flip err = %v, want a no-fix answer", err)
	}
}
