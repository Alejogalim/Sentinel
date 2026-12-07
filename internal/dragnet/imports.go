package dragnet

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ImportRef is one edge in a JS-family file: an import, an export-from, a
// side-effect import, or a dynamic import or require. TypeOnly edges are types
// only and never ship code, so reachability ignores them.
type ImportRef struct {
	From     string `json:"from"`
	Line     int    `json:"line"`
	Spec     string `json:"spec"`
	Names    string `json:"names"`
	TypeOnly bool   `json:"typeOnly"`
}

// The clause of a static import: braces, a namespace, or a default with an
// optional brace or namespace after it. Multi-line braces are one clause.
const importClause = `\{[^}]*\}|\*\s*as\s+[\w$]+|[\w$]+(?:\s*,\s*(?:\{[^}]*\}|\*\s*as\s+[\w$]+))?`

var (
	staticImportRe = regexp.MustCompile(`(?m)^[ \t]*import\s+(type\s+)?(` + importClause + `)\s*from\s*['"]([^'"\n]+)['"]`)
	exportFromRe   = regexp.MustCompile(`(?m)^[ \t]*export\s+(type\s+)?(\*(?:\s+as\s+[\w$]+)?|\{[^}]*\})\s*from\s*['"]([^'"\n]+)['"]`)
	sideEffectRe   = regexp.MustCompile(`(?m)^[ \t]*import\s*['"]([^'"\n]+)['"]`)
	dynamicRe      = regexp.MustCompile(`\b(?:import|require)\s*\(\s*['"]([^'"\n]+)['"]\s*\)`)
)

// skipWalkDir names the folders a graph walk never enters: dependencies, build
// output, history and the generated server (which imports the client, not the
// other way round).
func skipWalkDir(name string) bool {
	switch name {
	case "node_modules", "dist", "build", ".git", "server":
		return true
	}
	return false
}

// jsImports reads every import edge in one file. Lines are 1-based and name the
// line the statement starts on, even when its braces span several lines.
func jsImports(root, rel string) ([]ImportRef, error) {
	full, err := fixFile(root, rel)
	if err != nil {
		return nil, err
	}
	body, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	text := string(body)
	var refs []ImportRef
	add := func(m []int, typed bool, names bool, spec int) {
		ref := ImportRef{From: rel, Line: 1 + strings.Count(text[:m[0]], "\n"), Spec: text[m[spec]:m[spec+1]], TypeOnly: typed}
		if names {
			ref.Names = clauseNames(text[m[4]:m[5]])
		}
		refs = append(refs, ref)
	}
	for _, m := range staticImportRe.FindAllStringSubmatchIndex(text, -1) {
		add(m, m[2] >= 0, true, 6)
	}
	for _, m := range exportFromRe.FindAllStringSubmatchIndex(text, -1) {
		add(m, m[2] >= 0, true, 6)
	}
	for _, m := range sideEffectRe.FindAllStringSubmatchIndex(text, -1) {
		add(m, false, false, 2)
	}
	for _, m := range dynamicRe.FindAllStringSubmatchIndex(text, -1) {
		add(m, false, false, 2)
	}
	sort.SliceStable(refs, func(i, j int) bool { return refs[i].Line < refs[j].Line })
	return refs, nil
}

// clauseNames is the imported names without the braces: "computeTotals, money".
func clauseNames(clause string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("{", " ", "}", " ").Replace(clause)), " ")
}

// resolveSpec maps a relative specifier to a root-relative file. Bare package
// names are not local files and answer false. The order is the one bundlers use:
// the path itself, then with each extension, then an index file. A `.js` spec
// that names a TypeScript source resolves to that source.
func resolveSpec(root, fromRel, spec string) (string, bool) {
	if !strings.HasPrefix(spec, "./") && !strings.HasPrefix(spec, "../") {
		return "", false
	}
	base := path.Join(path.Dir(fromRel), spec)
	if base == ".." || strings.HasPrefix(base, "../") {
		return "", false
	}
	exts := []string{".ts", ".tsx", ".js", ".jsx", ".mjs"}
	cands := []string{base}
	for _, e := range exts {
		cands = append(cands, base+e)
	}
	if stem := strings.TrimSuffix(base, path.Ext(base)); stem != base {
		switch path.Ext(base) {
		case ".js", ".jsx", ".mjs":
			for _, e := range exts[:2] {
				cands = append(cands, stem+e)
			}
		}
	}
	for _, e := range exts {
		cands = append(cands, path.Join(base, "index"+e))
	}
	for _, c := range cands {
		if regularFile(root, c) {
			return c, true
		}
	}
	return "", false
}

// regularFile reports whether rel is an existing file under root.
func regularFile(root, rel string) bool {
	st, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil && st.Mode().IsRegular()
}

// walkJS calls fn with every JS-family file under root, skipping skipWalkDir
// folders and files too large to be source.
func walkJS(root string, fn func(rel string) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && skipWalkDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if l, ok := langOf(d.Name()); !ok || l != langJS {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > maxFileBytes {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		return fn(filepath.ToSlash(rel))
	})
}

// ImportersOf lists the value imports (not type-only) that resolve to targetRel.
// These are the call sites a move to the server has to switch.
func ImportersOf(root, targetRel string) ([]ImportRef, error) {
	target := path.Clean(filepath.ToSlash(targetRel))
	var out []ImportRef
	err := walkJS(root, func(rel string) error {
		refs, err := jsImports(root, rel)
		if err != nil {
			return nil
		}
		for _, r := range refs {
			if r.TypeOnly {
				continue
			}
			if to, ok := resolveSpec(root, rel, r.Spec); ok && to == target {
				out = append(out, r)
			}
		}
		return nil
	})
	return out, err
}

// htmlFolders lists the folders holding an index.html at depth two or less, in
// walk order. A Vite app is one of these; a monorepo may hold it one level down.
func htmlFolders(root string) []string {
	var dirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (skipWalkDir(d.Name()) || strings.Count(rel, "/") >= 2) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "index.html" && strings.Count(rel, "/") <= 2 {
			dirs = append(dirs, path.Dir(rel))
		}
		return nil
	})
	return dirs
}

var (
	entryTagRe    = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	entryModuleRe = regexp.MustCompile(`(?i)(?:^|\s)type\s*=\s*["']module["']`)
	entrySrcRe    = regexp.MustCompile(`(?i)(?:^|\s)src\s*=\s*["']([^"']+)["']`)
)

// clientEntries are the modules the browser starts from: each index.html's
// module scripts, and src/main.{ts,tsx,js,jsx} beside it when present. A src
// beginning with "/" is relative to the index.html's folder, as Vite reads it.
func clientEntries(root string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(rel string) {
		if !seen[rel] && regularFile(root, rel) {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	for _, dir := range htmlFolders(root) {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dir), "index.html"))
		if err != nil {
			continue
		}
		for _, tag := range entryTagRe.FindAllStringSubmatch(string(body), -1) {
			if !entryModuleRe.MatchString(tag[1]) {
				continue
			}
			src := entrySrcRe.FindStringSubmatch(tag[1])
			if src == nil || strings.Contains(src[1], "://") || strings.HasPrefix(src[1], "//") {
				continue
			}
			clean := strings.SplitN(strings.SplitN(src[1], "?", 2)[0], "#", 2)[0]
			rel := path.Join(dir, clean)
			if rel == ".." || strings.HasPrefix(rel, "../") {
				continue
			}
			add(rel)
		}
		for _, ext := range []string{"ts", "tsx", "js", "jsx"} {
			if regularFile(root, path.Join(dir, "src/main."+ext)) {
				add(path.Join(dir, "src/main."+ext))
				break
			}
		}
	}
	return out
}

// Reachable reports whether targetRel is in the client's module graph: some
// chain of non-type imports leads from a client entry to it. The chain is
// returned entry first. Type-only edges never count, and the visited set keeps
// a cycle from looping.
func Reachable(root, targetRel string) (bool, []string, error) {
	target := path.Clean(filepath.ToSlash(targetRel))
	parent := map[string]string{}
	var queue []string
	for _, e := range clientEntries(root) {
		if _, seen := parent[e]; !seen {
			parent[e] = ""
			queue = append(queue, e)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == target {
			return true, chainTo(parent, cur), nil
		}
		refs, err := jsImports(root, cur)
		if err != nil {
			continue
		}
		for _, r := range refs {
			if r.TypeOnly {
				continue
			}
			next, ok := resolveSpec(root, cur, r.Spec)
			if !ok {
				continue
			}
			if _, seen := parent[next]; seen {
				continue
			}
			parent[next] = cur
			queue = append(queue, next)
		}
	}
	return false, nil, nil
}

// chainTo walks the parents back to an entry, which has no parent.
func chainTo(parent map[string]string, node string) []string {
	var chain []string
	for n := node; n != ""; n = parent[n] {
		chain = append([]string{n}, chain...)
	}
	return chain
}
