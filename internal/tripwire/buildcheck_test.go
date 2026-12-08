package tripwire

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The patch is only safe if the app still builds: that is the check the feature
// was missing. A broken tree must be reported, not silently accepted.
func TestCheckBuildSeesABrokenTree(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module busted\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() { this does not compile }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := CheckBuild(root)
	if !res.Ran || res.OK {
		t.Fatalf("broken tree = %+v, want ran and failed", res)
	}
	if res.Output == "" {
		t.Fatal("a failed build reported no output")
	}
}

func TestCheckBuildPassesAGoodTree(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module fine\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := CheckBuild(root)
	if !res.Ran || !res.OK {
		t.Fatalf("good tree = %+v, want a clean build", res)
	}
}

// No toolchain means "not checked", never "failed".
func TestCheckBuildSkipsWhatItCannotCheck(t *testing.T) {
	root := t.TempDir() // empty: no go.mod, no package.json
	res := CheckBuild(root)
	if res.Ran || res.OK {
		t.Fatalf("empty tree = %+v, want a skip", res)
	}
	if res.Skipped == "" {
		t.Fatal("a skip must say why")
	}
}
