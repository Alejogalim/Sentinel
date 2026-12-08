package dragnet

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// autofixSecretKey is an OpenAI-style key the secrets scanner flags.
var autofixSecretKey = "sk-" + strings.Repeat("aB3", 12)

// A folder with a patchable sourcemap in inline form, and a secret in a .env
// file and in a markdown doc, which no fix can rewrite. Only the first may be
// flagged autofix.
func TestAutofixFlagsOnlyFindingsSuggestCanPatch(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "package.json"), `{"name":"fx","devDependencies":{"vite":"5"}}`)
	write(t, filepath.Join(root, "vite.config.ts"), "export default defineConfig({\n  build: { sourcemap: true },\n})\n")
	write(t, filepath.Join(root, ".env"), "OPENAI_API_KEY="+autofixSecretKey+"\n")
	write(t, filepath.Join(root, "README.md"), "Key: "+autofixSecretKey+"\n")

	rep, err := ScanFolder(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	fixes, err := Suggest(root, rep)
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range rep.Findings {
		if f.Autofix && !hasFixFor(fixes, f.ID) {
			t.Errorf("%s flagged autofix with no fix: %s", locPath(f), f.Category)
		}
	}

	sawSourcemap, sawEnvOrDoc := false, false
	for _, f := range rep.Findings {
		switch locPath(f) {
		case "vite.config.ts":
			sawSourcemap = true
			if !f.Autofix {
				t.Errorf("inline sourcemap finding is not flagged autofix")
			}
		case ".env", "README.md":
			sawEnvOrDoc = true
			if f.Autofix {
				t.Errorf("%s secret flagged autofix, but no fix can rewrite it", locPath(f))
			}
		}
	}
	if !sawSourcemap || !sawEnvOrDoc {
		t.Fatalf("fixture gave findings %+v, want the sourcemap and the .env or doc secret", rep.Findings)
	}

	var fx Fix
	for _, x := range fixes {
		if x.Path == "vite.config.ts" {
			fx = x
		}
	}
	if fx.Path == "" {
		t.Fatal("no fix for vite.config.ts")
	}
	if err := Apply(root, fx); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, filepath.Join(root, "vite.config.ts"))
	if !strings.Contains(got, "build: { sourcemap: false }") {
		t.Errorf("inline sourcemap not turned off:\n%s", got)
	}
}

func TestInlineSourcemapTrueOnlyMatchesCode(t *testing.T) {
	cases := []struct {
		line string
		ok   bool
	}{
		{"  build: { sourcemap: true },", true},
		{`const s = "sourcemap: true"`, false},
		{"// sourcemap: true", false},
		{"a: { sourcemap: true }, b: { sourcemap: true }", false},
	}
	for _, c := range cases {
		at, ok := inlineSourcemapTrue(c.line)
		if ok != c.ok {
			t.Errorf("inlineSourcemapTrue(%q) ok = %v, want %v", c.line, ok, c.ok)
			continue
		}
		if ok && c.line[at:at+len("true")] != "true" {
			t.Errorf("inlineSourcemapTrue(%q) points at %q, want the value", c.line, c.line[at:])
		}
	}
}
