package dragnet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedHomeTree(t *testing.T) {
	for dir, want := range map[string]bool{
		"/home/u":        true,
		"/home/u/.local": true,
		"/home/u/.local/share/mise/installs/node/22": false,
		"/home/linuxbrew/.linuxbrew":                 true,
		"/root":                                      true,
		"/home/u/.cache":                             true,
	} {
		if got := sharedHomeTree(dir); got != want {
			t.Errorf("sharedHomeTree(%q) = %v, want %v", dir, got, want)
		}
	}
}

// node_modules inside the build tree must be writable (Vite writes .vite-temp there)
// while its packages still resolve to the project's own, untouched, node_modules.
func TestLinkNodeModulesIsWritableAndLeavesTheSourceAlone(t *testing.T) {
	src := filepath.Join(t.TempDir(), "node_modules")
	if err := os.MkdirAll(filepath.Join(src, "react"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "react", "index.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "node_modules")
	if err := linkNodeModules(src, dst); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dst, ".vite-temp"), 0o755); err != nil {
		t.Fatalf("link folder is not writable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(src, ".vite-temp")); err == nil {
		t.Fatal("a write into the build's node_modules reached the project's")
	}
	if b, err := os.ReadFile(filepath.Join(dst, "react", "index.js")); err != nil || string(b) != "x" {
		t.Fatalf("package does not resolve through the link: %q %v", b, err)
	}
}

func TestStepLabelHidesTheSandboxPrefix(t *testing.T) {
	argv := []string{"/usr/bin/bwrap", "--unshare-net", "--ro-bind", "/", "/", "--", "npx", "--no-install", "vite", "build"}
	if got := stepLabel(argv); got != "npx --no-install vite build" {
		t.Errorf("stepLabel = %q", got)
	}
	if got := stepLabel([]string{"npx", "tsc"}); got != "npx tsc" {
		t.Errorf("stepLabel without prefix = %q", got)
	}
}

func TestTailWriterKeepsTheEndOfTheLog(t *testing.T) {
	w := &tailWriter{max: 10}
	_, _ = w.Write([]byte(strings.Repeat("a", 50)))
	_, _ = w.Write([]byte("THE-ERROR"))
	if got := w.String(); len(got) != 10 || !strings.HasSuffix(got, "THE-ERROR") {
		t.Errorf("tail = %q", got)
	}
}
