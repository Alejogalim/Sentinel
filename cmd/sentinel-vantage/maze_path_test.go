package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// An app name is user input that becomes a file name on Maze approval. The audit
// resolved "../../../../../../tmp/audit-poc" to /tmp/audit-poc.bundle.json, which
// would let a local user clobber a bundle outside the data directory.
func TestBundleFileNameStaysInsideTheDataDir(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"../../../../../../tmp/audit-poc": "tmp-audit-poc",
		"../../etc/passwd":                "etc-passwd",
		`..\..\windows\system32`:          "windows-system32",
		"Tradequote source":               "Tradequote source",
		"...":                             "app-7",
		"":                                "app-7",
	}
	for name, want := range cases {
		got := bundleFileName(name, 7)
		if strings.ContainsAny(got, `/\`) || strings.Contains(got, "..") {
			t.Errorf("bundleFileName(%q) = %q still contains a path separator or parent", name, got)
		}
		joined := filepath.Join(dir, got+".bundle.json")
		if filepath.Dir(joined) != dir {
			t.Errorf("bundleFileName(%q) resolves outside the data dir: %s", name, joined)
		}
		if want != "" && got != want {
			t.Errorf("bundleFileName(%q) = %q, want %q", name, got, want)
		}
	}
}
