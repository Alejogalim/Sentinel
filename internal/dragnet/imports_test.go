package dragnet

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// writeTree writes files (slash paths) under a fresh temp dir.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// importFixture is a Vite-shaped app: index.html starts src/main.tsx, which
// reaches a through App.tsx. Type-only edges and a dynamic import sit beside it.
func importFixture(t *testing.T) string {
	return writeTree(t, map[string]string{
		"index.html":   `<!doctype html><script type="module" src="/src/main.tsx"></script>`,
		"src/main.tsx": "import App from './App'\n",
		"src/App.tsx": "import { a } from './lib/a'\n" +
			"import type { T } from './lib/typed'\n" +
			"const Lazy = () => import('./lib/lazy')\n",
		"src/lib/a.ts":     "export function a() { return 1 }\n",
		"src/lib/typed.ts": "export type T = 1\n",
		"src/lib/lazy.ts":  "export const z = 2\n",
		"src/lib/only.ts":  "export const o = 3\n",
		"src/types.ts":     "import type { T } from './lib/only'\nexport type X = T\n",
	})
}

func TestImportsReachableFollowsValueEdgesOnly(t *testing.T) {
	root := importFixture(t)

	ok, chain, err := Reachable(root, "src/lib/a.ts")
	if err != nil || !ok {
		t.Fatalf("a.ts reachable = %v, %v; want true", ok, err)
	}
	want := []string{"src/main.tsx", "src/App.tsx", "src/lib/a.ts"}
	if !reflect.DeepEqual(chain, want) {
		t.Fatalf("chain = %v, want %v", chain, want)
	}

	if ok, _, _ := Reachable(root, "src/lib/lazy.ts"); !ok {
		t.Fatal("a dynamic import() edge must count as reachable")
	}
	if ok, _, _ := Reachable(root, "src/lib/typed.ts"); ok {
		t.Fatal("an import type edge must not make a module reachable")
	}
	if ok, _, _ := Reachable(root, "src/lib/only.ts"); ok {
		t.Fatal("a module imported only with import type is not in the client graph")
	}
}

func TestImportersOfSkipsTypeOnlyAndServerEdges(t *testing.T) {
	root := importFixture(t)
	// A server module importing the client must not count as a client importer.
	if err := os.MkdirAll(filepath.Join(root, "server"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server", "s.mjs"), []byte("import { a } from '../src/lib/a'\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	refs, err := ImportersOf(root, "src/lib/a.ts")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].From != "src/App.tsx" || refs[0].Line != 1 || refs[0].Names != "a" || refs[0].Spec != "./lib/a" {
		t.Fatalf("importers of a.ts = %+v, want App.tsx:1 importing {a}", refs)
	}

	refs, err = ImportersOf(root, "src/lib/only.ts")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 0 {
		t.Fatalf("a type-only importer counted: %+v", refs)
	}
}

func TestImportsMultiLineAndSpecForms(t *testing.T) {
	src := "import {\n  first,\n  second\n} from './lib/a'\n" +
		"import type { T } from './lib/typed'\n" +
		"export { x } from './lib/x'\n" +
		"export type * from './lib/typed'\n" +
		"import './side'\n" +
		"import React from 'react'\n"
	root := writeTree(t, map[string]string{"src/m.ts": src})
	refs, err := jsImports(root, "src/m.ts")
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		line  int
		spec  string
		names string
		typed bool
	}
	var got []row
	for _, r := range refs {
		got = append(got, row{r.Line, r.Spec, r.Names, r.TypeOnly})
	}
	want := []row{
		{1, "./lib/a", "first, second", false},
		{5, "./lib/typed", "T", true},
		{6, "./lib/x", "x", false},
		{7, "./lib/typed", "*", true},
		{8, "./side", "", false},
		{9, "react", "React", false}, // jsImports keeps bare names; resolveSpec drops them
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("refs =\n%+v\nwant\n%+v", got, want)
	}
	if _, ok := resolveSpec(root, "src/m.ts", "react"); ok {
		t.Fatal("a bare package name is not a local file")
	}
}

func TestResolveSpecOrderAndJsToTs(t *testing.T) {
	root := writeTree(t, map[string]string{
		"src/App.tsx":          "",
		"src/lib/a.ts":         "",
		"src/lib/dir/index.ts": "",
	})
	cases := map[string]string{
		"./lib/a":    "src/lib/a.ts",
		"./lib/a.js": "src/lib/a.ts", // NodeNext-style spec for a TypeScript source
		"./lib/dir":  "src/lib/dir/index.ts",
	}
	for spec, want := range cases {
		got, ok := resolveSpec(root, "src/App.tsx", spec)
		if !ok || got != want {
			t.Fatalf("resolve %q = %q, %v; want %q", spec, got, ok, want)
		}
	}
	if _, ok := resolveSpec(root, "src/App.tsx", "../../outside"); ok {
		t.Fatal("a spec that leaves the root must not resolve")
	}
}

func TestReachableSurvivesCycles(t *testing.T) {
	root := writeTree(t, map[string]string{
		"index.html":    `<script type="module" src="src/main.ts"></script>`,
		"src/main.ts":   "import './c1'\n",
		"src/c1.ts":     "import './c2'\nexport const one = 1\n",
		"src/c2.ts":     "import './c1'\nexport const two = 2\n",
		"src/island.ts": "import './c2'\n",
	})
	ok, chain, err := Reachable(root, "src/c2.ts")
	if err != nil || !ok {
		t.Fatalf("c2 reachable = %v, %v", ok, err)
	}
	if want := []string{"src/main.ts", "src/c1.ts", "src/c2.ts"}; !reflect.DeepEqual(chain, want) {
		t.Fatalf("chain = %v, want %v", chain, want)
	}
	if ok, _, _ := Reachable(root, "src/island.ts"); ok {
		t.Fatal("a file nothing from the entry imports is not reachable")
	}
}
