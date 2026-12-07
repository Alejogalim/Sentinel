package dragnet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const selfCheckVite = "import { defineConfig } from 'vite'\nexport default defineConfig({\n  build: {\n    sourcemap: true,\n  },\n})\n"

// selfCheckFixture is a folder whose vite config ships source maps: the scanner
// flags the config line, and Suggest offers the one-line fix.
func selfCheckFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"name":"fx","devDependencies":{"vite":"5"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "vite.config.ts"), []byte(selfCheckVite), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// sourcemapFix scans root, and returns the one finding and its fix.
func sourcemapFix(t *testing.T, root string) (Finding, Fix) {
	t.Helper()
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Category != CatSourcemap {
		t.Fatalf("findings = %+v, want one sourcemap finding", rep.Findings)
	}
	fixes, err := Suggest(root, rep)
	if err != nil || len(fixes) != 1 {
		t.Fatalf("Suggest = %d fixes, err %v; want one", len(fixes), err)
	}
	return rep.Findings[0], fixes[0]
}

func TestSelfCheckClosesTheSourcemapFinding(t *testing.T) {
	root := selfCheckFixture(t)
	target, fx := sourcemapFix(t, root)

	res, err := SelfCheck(context.Background(), root, fx, target)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Closed || res.Before != 1 || res.After != 0 {
		t.Fatalf("SelfCheck = %+v, want closed, 1 before, 0 after", res)
	}
	body, err := os.ReadFile(filepath.Join(root, "vite.config.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != selfCheckVite {
		t.Fatalf("the real tree changed during a self-check:\n%s", body)
	}
}

func TestSelfCheckIsNotClosedByAFixThatDoesNothing(t *testing.T) {
	root := selfCheckFixture(t)
	target, _ := sourcemapFix(t, root)

	diff, files := BuildPatch([]Edit{{
		Path:   "vite.config.ts",
		Before: selfCheckVite,
		After:  strings.Replace(selfCheckVite, "export default", "// touched\nexport default", 1),
	}})
	noop := Fix{FindingID: target.ID, Kind: KindSourcemap, Path: "vite.config.ts", Diff: diff, Files: files}

	res, err := SelfCheck(context.Background(), root, noop, target)
	if err != nil {
		t.Fatal(err)
	}
	if res.Closed || res.Before != 1 || res.After != 1 {
		t.Fatalf("SelfCheck = %+v, want not closed, the finding still there", res)
	}
}

func TestSelfCheckRemovesItsCopy(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	root := selfCheckFixture(t)
	target, fx := sourcemapFix(t, root)

	if _, err := SelfCheck(context.Background(), root, fx, target); err != nil {
		t.Fatal(err)
	}
	left, err := filepath.Glob(filepath.Join(tmp, "sentinel-selfcheck-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("self-check left its copy behind: %v", left)
	}
}

func TestSelfCheckRefusesATreeTooLargeToCopy(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	root := selfCheckFixture(t)
	target, fx := sourcemapFix(t, root)
	// One file past the cap; empty files keep the test quick.
	for i := 0; i <= selfCheckMaxFiles; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%05d.txt", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	_, err := SelfCheck(context.Background(), root, fx, target)
	if err == nil || !strings.Contains(err.Error(), "too large for a self-check") {
		t.Fatalf("SelfCheck on %d files = %v, want the too-large error", selfCheckMaxFiles+1, err)
	}
	left, _ := filepath.Glob(filepath.Join(tmp, "sentinel-selfcheck-*"))
	if len(left) != 0 {
		t.Fatalf("a refused self-check left its copy behind: %v", left)
	}
}

func TestSelfCheckSkipsBuildOutput(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	root := selfCheckFixture(t)
	// Build output past the file cap is not copied, so it does not make the tree
	// "too large" for a check that never needed it.
	if err := os.MkdirAll(filepath.Join(root, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= selfCheckMaxFiles; i++ {
		if err := os.WriteFile(filepath.Join(root, "dist", fmt.Sprintf("f%05d.js", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	target, fx := sourcemapFix(t, root)
	res, err := SelfCheck(context.Background(), root, fx, target)
	if err != nil || !res.Closed {
		t.Fatalf("SelfCheck = %+v, %v; want closed", res, err)
	}
}
