package dragnet

import (
	"os"
	"path/filepath"
	"testing"
)

func writeSentinelIgnore(t *testing.T, body string) sentinelIgnore {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, sentinelIgnoreFile), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return loadSentinelIgnore(dir)
}

func TestSentinelIgnoreMatches(t *testing.T) {
	s := writeSentinelIgnore(t, "# generated output\n\n*.generated.ts\ndist/\n/secret.json\nsrc/**/fixtures\n*.env\n!keep.env\n")
	cases := []struct {
		rel  string
		want bool
	}{
		{"src/api.generated.ts", true},
		{"src/api.ts", false},
		{"dist/app.js", true},
		{"nested/dist/app.js", true},
		{"secret.json", true},
		{"src/secret.json", false},
		{"src/fixtures/a.json", true},
		{"src/a/b/fixtures/a.json", true},
		{"other/fixtures/a.json", false},
		{"config/prod.env", true},
		{"config/keep.env", false},
	}
	for _, c := range cases {
		if got := s.ignored(c.rel, false); got != c.want {
			t.Errorf("ignored(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
}

func TestSentinelIgnoreFolderTakesContents(t *testing.T) {
	// A negated file inside an ignored folder stays ignored: gitignore semantics,
	// and the only way a folder rule means "everything under it".
	s := writeSentinelIgnore(t, "vendor/\n!vendor/keep.ts\n")
	if !s.ignored("vendor/keep.ts", false) {
		t.Error("vendor/keep.ts re-included under an ignored folder")
	}
}

func TestSentinelIgnoreDirOnlyIgnoresFile(t *testing.T) {
	s := writeSentinelIgnore(t, "dist/\n")
	if s.ignored("dist", false) {
		t.Error("dist/ matched a file named dist")
	}
}

func TestSentinelIgnoreMissingFile(t *testing.T) {
	s := loadSentinelIgnore(t.TempDir())
	if s.ignored("anything.ts", false) {
		t.Error("missing .sentinelignore ignored a file")
	}
}
