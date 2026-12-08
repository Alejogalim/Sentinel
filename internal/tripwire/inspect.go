package tripwire

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Alejogalim/sentinel/internal/store"
)

// vocab is what Generate needs to name marks like the app names its own code,
// and what the patch builder needs to know where to put them. A URL-only app has
// no root, so lang is empty and the Where hints point at the wire instead.
type vocab struct {
	lang          string // "ts" | "go" | ""
	root          string // absolute folder, "" when the app has none
	name          string
	slug          string
	words         []string // lowercase words taken from the app's own identifiers
	prefixes      []string // SKU prefixes seen in the app, or its initials
	routes        []string
	apiBase       string
	entryFile     string
	fields        string // file a Go struct field (or TS export) goes in
	helper        string // TS module, or the Go decoy handler file
	muxFile       string // Go file that builds *http.ServeMux
	endpointWhere string
	skuWhere      string
}

// inspectApp reads app.Root for naming and layout. Anything unreadable simply
// drops out: generation must still work for an app that is not on disk.
func inspectApp(app store.App) vocab {
	v := vocab{name: app.Name, slug: appSlug(app.Name)}
	if strings.TrimSpace(app.Root) != "" {
		if abs, err := filepath.Abs(app.Root); err == nil {
			if st, err := os.Stat(abs); err == nil && st.IsDir() {
				v.root = abs
			}
		}
	}
	v.wordlist()
	if v.root == "" {
		v.wireOnly()
		return v
	}
	if v.lang = detectLang(v.root); v.lang == "" {
		v.wireOnly()
		return v
	}
	v.scanSources()
	v.layout()
	if len(v.prefixes) == 0 {
		v.prefixes = []string{initials(app.Name)}
	}
	return v
}

// wireOnly is the layout for an app with no local source: the marks are served
// by Perimeter and Maze, and nothing can be planted in a file.
func (v *vocab) wireOnly() {
	v.lang = ""
	v.helper = "Perimeter decoy rows"
	v.fields = "Perimeter decoy rows"
	v.endpointWhere = "Maze decoy endpoint"
	v.skuWhere = "Maze decoy rows"
	v.muxFile = ""
	v.entryFile = ""
}

// wordlist starts the naming vocabulary with the app's own name and the decoy
// lexicon; scanSources adds the app's identifiers on top.
func (v *vocab) wordlist() {
	v.words = append(v.words, splitWords(v.name)...)
	for _, w := range []string{
		"ledger", "alias", "tenant", "quota", "window", "cursor", "reconcile",
		"envelope", "binding", "projection", "manifest", "digest", "snapshot",
	} {
		v.words = append(v.words, w)
	}
	v.apiBase = "/api"
}

// appSlug is the safe token from a user-supplied app name, usable in a file name.
func appSlug(app string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(app) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	if s := strings.Trim(b.String(), "-"); s != "" {
		return s
	}
	return "app"
}

// splitWords lowercases a name and splits camelCase, punctuation and digits.
func splitWords(s string) []string {
	var (
		out []string
		cur strings.Builder
		run []rune
	)
	flush := func() {
		if cur.Len() >= 3 {
			out = append(out, strings.ToLower(cur.String()))
		}
		cur.Reset()
	}
	for _, r := range s {
		switch {
		case unicode.IsLetter(r):
			if len(run) > 0 && unicode.IsUpper(r) {
				flush()
			}
			run = append(run, r)
			cur.WriteRune(r)
		case unicode.IsDigit(r):
			flush()
			run = nil
		default:
			flush()
			run = nil
		}
	}
	flush()
	return out
}

// initials turns "Tradequote" into "TQ"-style SKU prefixes when the app ships
// none of its own.
func initials(name string) string {
	var b strings.Builder
	for _, w := range splitWords(name) {
		b.WriteByte(byte(unicode.ToUpper(rune(w[0]))))
	}
	if b.Len() == 0 {
		return "SN"
	}
	s := b.String()
	if len(s) == 1 {
		s += "Q"
	}
	return s[:2]
}

// detectLang picks the language the patch speaks. A Go API and a TS frontend
// can both live under one root; the file count decides, with package.json as
// the tie-break for a frontend.
func detectLang(root string) string {
	var goFiles, tsFiles int
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".go":
			goFiles++
		case ".ts", ".tsx", ".js", ".jsx", ".mjs":
			tsFiles++
		}
		if goFiles+tsFiles > 4000 {
			return filepath.SkipAll
		}
		return nil
	})
	switch {
	case tsFiles > goFiles:
		return "ts"
	case goFiles > tsFiles:
		return "go"
	case goFiles > 0:
		return "go"
	case tsFiles > 0:
		return "ts"
	}
	return ""
}

// skipDir names folders whose contents are build output, dependencies or VCS
// metadata: naming them adds noise, and patching them would be undone by the
// next build.
func skipDir(name string) bool {
	switch name {
	case "node_modules", "dist", "build", "out", ".next", "coverage", ".git", "vendor", "target", "bin":
		return true
	}
	return false
}

var (
	goFuncRe    = regexp.MustCompile(`(?m)^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\(`)
	tsDeclRe    = regexp.MustCompile(`(?m)^(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][\w$]*)|const\s+([A-Za-z_$][\w$]*)\s*=)`)
	goRouteRe   = regexp.MustCompile(`(?:HandleFunc|Handle)\(\s*"([^"]+)"`)
	tsRouteRe   = regexp.MustCompile("(?:fetch|axios(?:\\.\\w+)?)\\(\\s*[\"'`]([^\"'`]+)")
	skuPrefixRe = regexp.MustCompile(`\b([A-Z]{2})-\d{4,5}\b`)
)

// scanSources walks the app once, collecting identifiers, routes and SKU
// prefixes. Files are capped, so a huge tree costs a bounded scan.
func (v *vocab) scanSources() {
	seen := map[string]bool{}
	for _, w := range v.words {
		seen[w] = true
	}
	var (
		files         int
		muxCandidates []string
	)
	_ = filepath.WalkDir(v.root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != v.root && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if files >= 400 {
			return filepath.SkipAll
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".go" && ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 512<<10 {
			return nil
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		files++
		text := string(body)
		rel, _ := filepath.Rel(v.root, p)
		for _, m := range goFuncRe.FindAllStringSubmatch(text, -1) {
			for _, w := range splitWords(m[1]) {
				if !seen[w] {
					seen[w] = true
					v.words = append(v.words, w)
				}
			}
		}
		for _, m := range tsDeclRe.FindAllStringSubmatch(text, -1) {
			name := m[1]
			if name == "" {
				name = m[2]
			}
			for _, w := range splitWords(name) {
				if !seen[w] {
					seen[w] = true
					v.words = append(v.words, w)
				}
			}
		}
		for _, m := range skuPrefixRe.FindAllStringSubmatch(text, -1) {
			v.prefixes = appendUnique(v.prefixes, m[1])
		}
		routeRe := goRouteRe
		if ext != ".go" {
			routeRe = tsRouteRe
		}
		for _, m := range routeRe.FindAllStringSubmatch(text, -1) {
			if strings.HasPrefix(m[1], "/") {
				v.routes = appendUnique(v.routes, m[1])
			}
		}
		if ext == ".go" && !strings.HasSuffix(p, "_test.go") && strings.Contains(text, "http.NewServeMux()") {
			muxCandidates = append(muxCandidates, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(muxCandidates)
	for _, rel := range muxCandidates {
		if v.muxFile == "" {
			v.muxFile = rel
		}
		if body, ok := readText(v.root, rel); ok && strings.Contains(body, "HandleFunc") {
			v.muxFile = rel
			break
		}
	}
	for _, r := range v.routes {
		if strings.HasPrefix(r, "/api/") {
			v.apiBase = "/api"
			break
		}
	}
}

func appendUnique(xs []string, s string) []string {
	for _, x := range xs {
		if x == s {
			return xs
		}
	}
	return append(xs, s)
}

// layout is where each kind of mark goes: one decoy module for a frontend, one
// decoy handler next to the Go route table.
func (v *vocab) layout() {
	switch v.lang {
	case "ts":
		// A project root often holds the frontend in a subfolder (web/, app/,
		// client/). Looking only at src/ found nothing on those and the whole
		// patch failed with "cannot find the app entry".
		base := "src"
		for _, cand := range []string{"web/src", "app/src", "client/src", "frontend/src", "ui/src"} {
			if st, err := os.Stat(filepath.Join(v.root, filepath.FromSlash(cand))); err == nil && st.IsDir() {
				base = cand
				break
			}
		}
		dir := path.Join(base, "lib")
		if st, err := os.Stat(filepath.Join(v.root, filepath.FromSlash(dir))); err != nil || !st.IsDir() {
			dir = base
		}
		v.helper = path.Join(dir, v.slug+"-telemetry.ts")
		v.fields = v.helper
		v.endpointWhere = v.helper
		v.skuWhere = v.helper
		// The entry is whatever the framework boots from. A Vite app may be .jsx
		// or .js, and the file is often index.* rather than main.*; missing those
		// meant "cannot find the app entry" on perfectly ordinary apps.
		for _, name := range []string{
			"main.tsx", "main.ts", "main.jsx", "main.js",
			"index.tsx", "index.ts", "index.jsx", "index.js",
		} {
			cand := path.Join(base, name)
			if _, err := os.Stat(filepath.Join(v.root, filepath.FromSlash(cand))); err == nil {
				v.entryFile = cand
				break
			}
		}
		// A root-level entry (no src/) is still possible.
		if v.entryFile == "" {
			for _, name := range []string{"main.tsx", "main.ts", "index.tsx", "index.ts"} {
				if _, err := os.Stat(filepath.Join(v.root, name)); err == nil {
					v.entryFile = name
					break
				}
			}
		}
	case "go":
		if v.muxFile == "" {
			v.wireOnly()
			return
		}
		dir := path.Dir(v.muxFile)
		if dir == "." {
			dir = ""
		}
		// The generated file carries the app's name, not ours: a file called
		// tripwire_decoys.go is an invitation to delete it, and one comment
		// mentioning Sentinel is enough for a cleanup pass to remove the marks.
		v.helper = path.Join(dir, strings.ReplaceAll(strings.ToLower(v.slug), "-", "_")+"_telemetry.go")
		v.fields = v.helper
		v.endpointWhere = v.helper
		v.skuWhere = v.helper
	default:
		v.wireOnly()
	}
}

// n picks a word from the vocabulary, cycling when the list is short.
func (v *vocab) word(rng rngSource, skip ...string) string {
	if len(v.words) == 0 {
		return "ledger"
	}
	for range 8 {
		w := v.words[rng.IntN(len(v.words))]
		bad := false
		for _, s := range skip {
			if w == s {
				bad = true
				break
			}
		}
		if !bad {
			return w
		}
	}
	return v.words[0]
}

// title upper-cases a word for camelCase assembly.
func title(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}

// functionName is a lowerCamel helper name ending in a version, like the
// contract's resolveTenantLedgerAliasV7.
func (v *vocab) functionName(rng rngSource, _ int) string {
	verb := []string{"resolve", "hydrate", "sync", "reconcile", "project", "derive", "thread", "mirror"}[rng.IntN(8)]
	a := v.word(rng, verb)
	b := v.word(rng, a)
	return verb + title(a) + title(b) + "V" + strconv.Itoa(2+rng.IntN(8))
}

// fieldName is an exported field: a noun pair and a version. It starts upper
// case because it is a Go struct field and a TypeScript export, both of which
// have to be exported for the mark to appear where it is planted.
func (v *vocab) fieldName(rng rngSource, i int) string {
	a := v.word(rng)
	b := v.word(rng, a)
	return title(a) + title(b) + "V" + strconv.Itoa(2+(i+rng.IntN(8))%9)
}

// endpointName is a path below one of the app's real prefixes, with a version
// segment and a short random tail so two deployments never share one.
func (v *vocab) endpointName(rng rngSource, _ int) string {
	a := v.word(rng)
	b := v.word(rng, a)
	tail := randToken(rng, 4)
	return v.apiBase + "/_v" + strconv.Itoa(2+rng.IntN(8)) + "/" + a + "-" + b + "-" + tail
}

// skuName is a product code in the app's own SKU shape: BM-7741-Q.
func (v *vocab) skuName(rng rngSource, _ int) string {
	pfx := "SN"
	if len(v.prefixes) > 0 {
		pfx = v.prefixes[rng.IntN(len(v.prefixes))]
	}
	letter := "QLTXRZ"[rng.IntN(6)]
	return fmt.Sprintf("%s-%04d-%c", pfx, 1000+rng.IntN(9000), letter)
}
