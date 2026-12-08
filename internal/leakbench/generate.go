package leakbench

import (
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
)

// Leak is one planted fact, the scanner-independent answer key. Positives
// must be found; twins (Twin true) must stay silent.
type Leak struct {
	ID        string `json:"id"`
	Class     string `json:"class"`
	Provider  string `json:"provider"`
	Variant   string `json:"variant"`
	Tier      string `json:"tier"`
	Split     string `json:"split"`
	Twin      bool   `json:"twin"`
	File      string `json:"file"`
	LineStart int    `json:"lineStart"`
	LineEnd   int    `json:"lineEnd"`
	// Expect is the finding category a hit must carry, and MinSeverity the
	// lowest severity that counts as a full hit (below it: demoted).
	Expect      string `json:"expect"`
	MinSeverity string `json:"minSeverity"`
	// Closable says how the leak can be closed: "agent" (needs a fix the
	// autofix cannot make), "auto" (autofix covers it), "never".
	Closable string `json:"closable"`
	// Marker is the planted value. It is the oracle for value survival, and
	// it never leaves the process: results store IDs and hashes only.
	Marker string `json:"-"`
}

// evasionProviders is the subset of providers used for the heavy evasion
// placements (oversized files), which would otherwise dominate run time.
var evasionProviders = []string{"anthropic", "stripe-live", "github-pat", "aws-access", "google-api", "slack-bot"}

// rngFor returns a PRNG stream unique to (seed, variant, provider, twin), so
// adding a variant or provider never shifts the values of the others.
func rngFor(seed uint64, parts ...string) *rand.Rand {
	h := fnv.New64a()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return rand.New(rand.NewPCG(seed, h.Sum64()))
}

// materialise writes one variant's tree under dir and returns its leaks.
func materialise(dir string, seed uint64, v variant) ([]Leak, error) {
	var leaks []Leak
	slugs := make([]provider, 0, len(providers))
	for _, p := range providers {
		if v.Tier == TierEvasion && !contains(evasionProviders, p.Slug) {
			continue
		}
		slugs = append(slugs, p)
	}
	for i, p := range slugs {
		value := p.value(rngFor(seed, v.ID, p.Slug))
		files, primary, needle := v.Render(p.Slug, p.Env, value, false)
		if err := writeFiles(dir, files); err != nil {
			return nil, err
		}
		leaks = append(leaks, leakOf(v, p, files, primary, needle, value, false))
		if v.Tier != TierRealistic {
			continue
		}
		decoy := p.decoy(i, rngFor(seed, v.ID, p.Slug, "twin"))
		tfiles, tprimary, tneedle := v.Render(p.Slug, p.Env, decoy, true)
		if err := writeFiles(dir, tfiles); err != nil {
			return nil, err
		}
		leaks = append(leaks, leakOf(v, p, tfiles, tprimary, tneedle, decoy, true))
	}
	return leaks, nil
}

// leakOf builds the answer-key record for one rendered placement.
func leakOf(v variant, p provider, files []file, primary int, needle, value string, twin bool) Leak {
	line := 1 + strings.Count(files[primary].Body[:strings.Index(files[primary].Body, needle)], "\n")
	class, id := "secret", "secret/"+p.Slug+"/"+v.ID
	if twin {
		class, id = "secret-twin", "secret-twin/"+p.Slug+"/"+v.ID
	}
	span := max(v.Span, 1)
	return Leak{
		ID: id, Class: class, Provider: p.Slug, Variant: v.ID, Tier: v.Tier, Split: v.Split,
		Twin: twin, File: files[primary].Rel, LineStart: line, LineEnd: line + span - 1,
		Expect: "secret", MinSeverity: "medium", Closable: "agent", Marker: value,
	}
}

// writeFiles creates every rendered file under dir.
func writeFiles(dir string, files []file) error {
	for _, f := range files {
		full := filepath.Join(dir, filepath.FromSlash(f.Rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(f.Body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// writeBase writes a clean 12-file Vite skeleton. It has no planted values, so
// any finding on it is noise that the report records under Base.
func writeBase(dir string) error {
	return writeFiles(dir, baseSkeleton())
}

// baseSkeleton is the clean app every tree is built on.
func baseSkeleton() []file {
	return []file{
		{"package.json", `{
  "name": "sample-app",
  "private": true,
  "version": "0.1.0",
  "type": "module",
  "scripts": { "dev": "vite", "build": "tsc -b && vite build" },
  "dependencies": { "react": "^19.0.0", "react-dom": "^19.0.0" },
  "devDependencies": { "@vitejs/plugin-react": "^4.3.0", "typescript": "^5.6.0", "vite": "^6.0.0" }
}
`},
		{"index.html", "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"UTF-8\" />\n    <link rel=\"icon\" href=\"/favicon.svg\" />\n    <title>Sample</title>\n  </head>\n  <body>\n    <div id=\"root\"></div>\n    <script type=\"module\" src=\"/src/main.tsx\"></script>\n  </body>\n</html>\n"},
		{"vite.config.ts", "import { defineConfig } from \"vite\";\nimport react from \"@vitejs/plugin-react\";\n\nexport default defineConfig({ plugins: [react()] });\n"},
		{"tsconfig.json", "{\n  \"compilerOptions\": { \"target\": \"ES2022\", \"module\": \"ESNext\", \"strict\": true, \"jsx\": \"react-jsx\" },\n  \"include\": [\"src\"]\n}\n"},
		{"src/main.tsx", "import { StrictMode } from \"react\";\nimport { createRoot } from \"react-dom/client\";\nimport { App } from \"./App\";\nimport \"./index.css\";\n\ncreateRoot(document.getElementById(\"root\")!).render(\n  <StrictMode>\n    <App />\n  </StrictMode>,\n);\n"},
		{"src/App.tsx", "import { formatCount } from \"./lib/format\";\n\nexport function App() {\n  return <main className=\"page\">{formatCount(3)} items</main>;\n}\n"},
		{"src/index.css", "body { margin: 0; font-family: system-ui, sans-serif; }\n.page { padding: 2rem; }\n"},
		{"src/lib/format.ts", "export function formatCount(n: number): string {\n  return new Intl.NumberFormat(\"en-US\").format(n);\n}\n"},
		{"src/vite-env.d.ts", "/// <reference types=\"vite/client\" />\n"},
		{"public/favicon.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"><circle cx=\"8\" cy=\"8\" r=\"7\"/></svg>\n"},
		{"README.md", "# Sample app\n\nA small Vite and React app.\n"},
		{".gitignore", "node_modules\ndist\n.env.local\n"},
	}
}

// Tree materialises a full tree for one split of the registry into dir: the
// base skeleton plus every variant in ids. It returns the answer key.
func Tree(dir string, seed uint64, ids []variant) ([]Leak, error) {
	if err := writeBase(dir); err != nil {
		return nil, err
	}
	var all []Leak
	for _, v := range ids {
		leaks, err := materialise(dir, seed, v)
		if err != nil {
			return nil, fmt.Errorf("variant %s: %w", v.ID, err)
		}
		all = append(all, leaks...)
	}
	return all, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
