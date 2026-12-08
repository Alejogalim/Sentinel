package dragnet

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The firebase fixture carries a debug_artifact finding in browser code. It is
// used as a known-positive body, so these tests never write a secret to disk.
const wireFixture = "testdata/precision/firebase-config/src/firebase.ts"

func writeWireTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func findingsByFile(t *testing.T, root string) map[string]int {
	t.Helper()
	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, f := range rep.Findings {
		counts[f.Location.File]++
	}
	return counts
}

func TestFolderScanSkipsSentinelIgnoredFolders(t *testing.T) {
	body, err := os.ReadFile(wireFixture)
	if err != nil {
		t.Fatal(err)
	}
	dir := writeWireTree(t, map[string]string{
		"src/firebase.ts": string(body),
		"gen/firebase.ts": string(body),
		".sentinelignore": "gen/\n",
	})
	counts := findingsByFile(t, dir)
	if counts["src/firebase.ts"] == 0 {
		t.Fatalf("control file produced no findings: %v", counts)
	}
	if n := counts["gen/firebase.ts"]; n != 0 {
		t.Errorf("sentinel-ignored folder produced %d findings", n)
	}
}

func TestFolderScanIgnoresTheSameBodyWithoutSentinelFile(t *testing.T) {
	body, err := os.ReadFile(wireFixture)
	if err != nil {
		t.Fatal(err)
	}
	dir := writeWireTree(t, map[string]string{"gen/firebase.ts": string(body)})
	if counts := findingsByFile(t, dir); counts["gen/firebase.ts"] == 0 {
		t.Fatalf("file without .sentinelignore produced no findings; the skip test would pass vacuously")
	}
}

func TestEnvFileNamingKeysOnExtensionOrPrefix(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"dev.env", true},
		{"public.env", true},
		{".env", true},
		{".env.local", true},
		{".env.example", false},
		{".env.sample", false},
		{".env.template", false},
		{"env.ts", false},
		{"config.env.ts", false},
	}
	for _, c := range cases {
		if got := envFileName(c.name); got != c.want {
			t.Errorf("envFileName(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}
