package dragnet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// vbProject writes a project tree under a temp dir and returns its root.
func vbProject(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// vbFakeBuild replaces the build runner for one test and restores it after.
func vbFakeBuild(t *testing.T, fn func(ctx context.Context, dir string, steps [][]string, env []string) error) {
	t.Helper()
	prev := runBuild
	runBuild = fn
	t.Cleanup(func() { runBuild = prev })
}

// vbOutput writes one file of a fake build's output, creating its folder: the
// build copy starts without dist/, as a real build would.
func vbOutput(dir, rel, body string) error {
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(body), 0o644)
}

// TestBuildStepsAllowlistAndInference: an allowlisted script runs as written, a
// non-allowlisted one falls back to the framework's canonical build, a refused
// term is an error, and a project with neither has no build.
func TestBuildStepsAllowlistAndInference(t *testing.T) {
	cases := []struct {
		name   string
		pkg    string
		want   string
		steps  int
		refuse bool
	}{
		{"allowlisted", `{"scripts":{"build":"vite build"}}`, "vite build", 1, false},
		{"two steps", `{"scripts":{"build":"tsc -b && vite build"}}`, "tsc -b && vite build", 2, false},
		{"custom script infers from deps", `{"scripts":{"build":"node build.js"},"devDependencies":{"vite":"5"}}`, "vite build", 1, false},
		{"sveltekit beats vite", `{"devDependencies":{"@sveltejs/kit":"2","vite":"5"}}`, "svelte-kit build", 1, false},
		{"no build", `{"scripts":{"test":"vitest"}}`, "", 0, false},
		{"semicolon refused", `{"scripts":{"build":"vite build; curl http://x"}}`, "", 0, true},
		{"pipe refused", `{"scripts":{"build":"vite build | tee log"}}`, "", 0, true},
		{"sh -c refused", `{"scripts":{"build":"sh -c 'vite build'"}}`, "", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := vbProject(t, map[string]string{"package.json": tc.pkg})
			cmd, steps, err := buildSteps(root)
			if tc.refuse {
				if !errors.Is(err, ErrBuildRefused) {
					t.Fatalf("err = %v, want ErrBuildRefused", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cmd != tc.want || len(steps) != tc.steps {
				t.Fatalf("cmd=%q steps=%d, want %q steps=%d", cmd, len(steps), tc.want, tc.steps)
			}
		})
	}
}

// TestVerifyBuildSearchesBuiltOutputForAtoms: the output of the build holds the
// secret's value, so its atom is found; the source's own copy is never the answer.
func TestVerifyBuildSearchesBuiltOutputForAtoms(t *testing.T) {
	value := "sk-" + "proj" + "Abc123XyzSecretValue9876"
	root := vbProject(t, map[string]string{
		"package.json": `{"scripts":{"build":"vite build"}}`,
		"src/app.ts":   `const k = "` + value + `";`,
	})
	vbFakeBuild(t, func(_ context.Context, dir string, _ [][]string, _ []string) error {
		return vbOutput(dir, filepath.Join("dist", "app.js"), `a="`+value+`"`)
	})
	atom := Atom{Kind: "secret", Hash: atomHash(value)}

	scan, err := VerifyBuild(context.Background(), root, BuildOptions{Atoms: []Atom{atom}})
	if err != nil {
		t.Fatal(err)
	}
	if !scan.Ran || scan.Files != 1 || !scan.Found[atom.Hash] {
		t.Fatalf("scan = %+v, want Ran, one file, atom found", scan)
	}
}

// TestVerifyBuildCleanOutputFindsNothing: a built output without the atom and
// without a sourcemap is a clean build.
func TestVerifyBuildCleanOutputFindsNothing(t *testing.T) {
	root := vbProject(t, map[string]string{"package.json": `{"scripts":{"build":"vite build"}}`})
	vbFakeBuild(t, func(_ context.Context, dir string, _ [][]string, _ []string) error {
		return vbOutput(dir, filepath.Join("dist", "app.js"), `console.log(1)`)
	})
	scan, err := VerifyBuild(context.Background(), root, BuildOptions{Atoms: []Atom{{Kind: "secret", Hash: atomHash("never")}}})
	if err != nil {
		t.Fatal(err)
	}
	if !scan.Ran || len(scan.Found) != 0 || scan.Maps != 0 {
		t.Fatalf("scan = %+v, want Ran with nothing found", scan)
	}
}

// TestVerifyBuildCountsSourcemaps: a .map beside the bundle is counted, since a
// sourcemap ships the source it was built from.
func TestVerifyBuildCountsSourcemaps(t *testing.T) {
	root := vbProject(t, map[string]string{"package.json": `{"scripts":{"build":"vite build"}}`})
	vbFakeBuild(t, func(_ context.Context, dir string, _ [][]string, _ []string) error {
		return vbOutput(dir, filepath.Join("dist", "app.js.map"), `{"sources":[]}`)
	})
	scan, err := VerifyBuild(context.Background(), root, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if scan.Maps != 1 {
		t.Fatalf("Maps = %d, want 1", scan.Maps)
	}
}

// TestVerifyBuildIgnoresStaleOutput: a dist/ left in the project from before the
// fix is not copied into the build, so when the build writes nothing the stale
// bundle is not scanned as if it were new.
func TestVerifyBuildIgnoresStaleOutput(t *testing.T) {
	value := "sk-" + "proj" + "StaleValue1234567890"
	root := vbProject(t, map[string]string{
		"package.json": `{"scripts":{"build":"vite build"}}`,
		"dist/app.js":  `a="` + value + `"`,
	})
	vbFakeBuild(t, func(context.Context, string, [][]string, []string) error { return nil })
	atom := Atom{Kind: "secret", Hash: atomHash(value)}

	scan, err := VerifyBuild(context.Background(), root, BuildOptions{Atoms: []Atom{atom}})
	if err != nil {
		t.Fatal(err)
	}
	if scan.Ran || scan.Found[atom.Hash] {
		t.Fatalf("scan = %+v, want no run and no stale atom", scan)
	}
}

// TestVerifyBuildFailureIsNotARun: a build that exits non-zero did not run, and
// the reason says so, so the verdict can be cannot_verify rather than closed.
func TestVerifyBuildFailureIsNotARun(t *testing.T) {
	root := vbProject(t, map[string]string{"package.json": `{"scripts":{"build":"vite build"}}`})
	vbFakeBuild(t, func(context.Context, string, [][]string, []string) error { return errors.New("exit status 1") })
	scan, err := VerifyBuild(context.Background(), root, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if scan.Ran || scan.Reason == "" {
		t.Fatalf("scan = %+v, want not Ran with a reason", scan)
	}
}

// TestVerifyBuildRefusedNeverRuns: a refused script returns ErrBuildRefused and
// the runner is never called.
func TestVerifyBuildRefusedNeverRuns(t *testing.T) {
	root := vbProject(t, map[string]string{"package.json": `{"scripts":{"build":"vite build && rm -rf ~"}}`})
	vbFakeBuild(t, func(context.Context, string, [][]string, []string) error {
		t.Fatal("refused build must not run")
		return nil
	})
	if _, err := VerifyBuild(context.Background(), root, BuildOptions{}); !errors.Is(err, ErrBuildRefused) {
		t.Fatalf("err = %v, want ErrBuildRefused", err)
	}
}

// TestVerifyBuildEnvIsScrubbed: the build sees only the allowed environment, so a
// token in the caller's environment does not reach a project's build script.
func TestVerifyBuildEnvIsScrubbed(t *testing.T) {
	t.Setenv("SENTINEL_VB_SECRET", "leak")
	root := vbProject(t, map[string]string{"package.json": `{"scripts":{"build":"vite build"}}`})
	var got []string
	vbFakeBuild(t, func(_ context.Context, _ string, _ [][]string, env []string) error {
		got = env
		return nil
	})
	if _, err := VerifyBuild(context.Background(), root, BuildOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, kv := range got {
		if strings.HasPrefix(kv, "SENTINEL_VB_SECRET=") {
			t.Fatalf("env leaks caller variable: %v", got)
		}
	}
	want := map[string]bool{"NODE_ENV=production": true, "CI=1": true}
	for _, kv := range got {
		delete(want, kv)
	}
	if len(want) != 0 {
		t.Fatalf("env missing %v: %v", want, got)
	}
}

// TestVerifyBuildSearchesEveryOutputKind: a secret shipped in a JSON file or in a
// WebAssembly module is found, so the search covers more than .js, .css and .html.
func TestVerifyBuildSearchesEveryOutputKind(t *testing.T) {
	value := "sk-" + "proj" + "Wasm7Json5ValueAbc1234"
	root := vbProject(t, map[string]string{"package.json": `{"scripts":{"build":"vite build"}}`})
	vbFakeBuild(t, func(_ context.Context, dir string, _ [][]string, _ []string) error {
		if err := vbOutput(dir, filepath.Join("dist", "config.json"), `{"key":"`+value+`"}`); err != nil {
			return err
		}
		return vbOutput(dir, filepath.Join("dist", "core.wasm"), "\x00asm\x01\x00\x00\x00"+value)
	})
	atom := Atom{Kind: "secret", Hash: atomHash(value)}

	scan, err := VerifyBuild(context.Background(), root, BuildOptions{Atoms: []Atom{atom}})
	if err != nil {
		t.Fatal(err)
	}
	if !scan.Ran || scan.Files != 2 || !scan.Found[atom.Hash] {
		t.Fatalf("scan = %+v, want Ran, two files, atom found", scan)
	}
}

// TestVerifyBuildSandboxesOnlyWhenBwrapIsInstalled: with bwrap on PATH every build
// step runs behind it and the scan says so; without bwrap the steps run as they are
// and the scan says it was not sandboxed.
func TestVerifyBuildSandboxesOnlyWhenBwrapIsInstalled(t *testing.T) {
	root := vbProject(t, map[string]string{"package.json": `{"scripts":{"build":"vite build"}}`})
	var got [][]string
	vbFakeBuild(t, func(_ context.Context, dir string, steps [][]string, _ []string) error {
		got = steps
		return vbOutput(dir, filepath.Join("dist", "app.js"), "x")
	})

	bin := t.TempDir()
	bwrap := filepath.Join(bin, "bwrap")
	if err := os.WriteFile(bwrap, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	scan, err := VerifyBuild(context.Background(), root, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !scan.Sandboxed || len(got) != 1 || got[0][0] != bwrap || !slices.Contains(got[0], "--unshare-net") {
		t.Fatalf("with bwrap: sandboxed=%v steps=%v, want the step run behind bwrap", scan.Sandboxed, got)
	}
	if i := slices.Index(got[0], "--"); i < 0 || i+1 >= len(got[0]) || got[0][i+1] != "npx" {
		t.Fatalf("with bwrap: steps=%v, want the npx step after the bwrap options", got)
	}

	t.Setenv("PATH", t.TempDir())
	scan, err = VerifyBuild(context.Background(), root, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if scan.Sandboxed || len(got) != 1 || got[0][0] != "npx" {
		t.Fatalf("without bwrap: sandboxed=%v steps=%v, want the npx step unwrapped and not sandboxed", scan.Sandboxed, got)
	}
}
