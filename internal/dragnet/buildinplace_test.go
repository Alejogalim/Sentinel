package dragnet

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestBuildInPlaceNoCommand: a project with no build script and no known
// framework does not run, and says why instead of failing.
func TestBuildInPlaceNoCommand(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "package.json"), `{"name":"empty"}`)

	scan, err := BuildInPlace(context.Background(), dir, 0)
	if err != nil {
		t.Fatalf("BuildInPlace: %v", err)
	}
	if scan.Ran {
		t.Fatal("BuildInPlace ran a project with no build command")
	}
	if !strings.Contains(scan.Reason, "no build command") {
		t.Fatalf("reason = %q, want it to name the missing build command", scan.Reason)
	}
}

// TestBuildInPlaceRefusesScript: a build script with shell features is refused
// as a whole, before anything runs.
func TestBuildInPlaceRefusesScript(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "package.json"), `{"name":"evil","scripts":{"build":"vite build && curl https://example.com/x"}}`)

	_, err := BuildInPlace(context.Background(), dir, 0)
	if !errors.Is(err, ErrBuildRefused) {
		t.Fatalf("BuildInPlace = %v, want ErrBuildRefused", err)
	}
}

// TestBuildInPlaceBuilds leaves the output in the project it was given and
// scans it. A stub local binary stands in for a bundler: npx resolves it from
// node_modules/.bin, so the test covers the allowlist, the sandbox and the
// output scan without installing a real toolchain.
func TestBuildInPlaceBuilds(t *testing.T) {
	if _, err := exec.LookPath("npx"); err != nil {
		t.Skip("npx not installed")
	}
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "package.json"), `{"name":"stub","scripts":{"build":"webpack"}}`)
	bin := filepath.Join(dir, "node_modules", ".bin", "webpack")
	writeTestFile(t, bin, "#!/bin/sh\nset -e\nmkdir -p dist\nprintf 'var quoteTotal=42;\\n' > dist/bundle.js\n")
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatalf("chmod stub: %v", err)
	}

	scan, err := BuildInPlace(context.Background(), dir, 0)
	if err != nil {
		t.Fatalf("BuildInPlace: %v", err)
	}
	if !scan.Ran {
		t.Fatalf("BuildInPlace did not run: %q (command %q)", scan.Reason, scan.Command)
	}
	if scan.Command != "webpack" {
		t.Fatalf("Command = %q, want %q", scan.Command, "webpack")
	}
	if scan.Files == 0 {
		t.Fatal("Files = 0, want the bundle that was just written")
	}
	if _, err := os.Stat(filepath.Join(dir, "dist", "bundle.js")); err != nil {
		t.Fatalf("output was not left in the project: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".carbon-build-home")); !os.IsNotExist(err) {
		t.Fatalf("build home was left behind: %v", err)
	}
}

// writeTestFile writes body at path, creating parents.
func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestBuildInPlaceLinkedNodeModules covers a copy whose node_modules is a folder
// of symlinks into the app's real install, the shape Carbon builds: the sandbox
// has to bind the real install back in, or every dependency resolves to a path
// it cannot see. Without bwrap the build runs unsandboxed and still has to work.
func TestBuildInPlaceLinkedNodeModules(t *testing.T) {
	if _, err := exec.LookPath("npx"); err != nil {
		t.Skip("npx not installed")
	}
	base := t.TempDir()
	depBin := filepath.Join(base, "deps", "node_modules", ".bin")
	writeTestFile(t, filepath.Join(depBin, "webpack"), "#!/bin/sh\nset -e\nmkdir -p dist\nprintf 'var linked=1;\\n' > dist/bundle.js\n")
	if err := os.Chmod(filepath.Join(depBin, "webpack"), 0o755); err != nil {
		t.Fatalf("chmod stub: %v", err)
	}

	dir := filepath.Join(base, "app")
	writeTestFile(t, filepath.Join(dir, "package.json"), `{"name":"linked","scripts":{"build":"webpack"}}`)
	if err := os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755); err != nil {
		t.Fatalf("mkdir node_modules: %v", err)
	}
	if err := os.Symlink(depBin, filepath.Join(dir, "node_modules", ".bin")); err != nil {
		t.Fatalf("symlink node_modules/.bin: %v", err)
	}

	scan, err := BuildInPlace(context.Background(), dir, 0)
	if err != nil {
		t.Fatalf("BuildInPlace: %v", err)
	}
	if !scan.Ran {
		t.Fatalf("BuildInPlace did not run with a linked node_modules: %q", scan.Reason)
	}
	if scan.Files == 0 {
		t.Fatal("Files = 0, want the linked build's output")
	}
}
