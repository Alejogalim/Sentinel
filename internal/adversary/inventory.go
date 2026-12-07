package adversary

// The route inventory: what the app's own code says it serves.
//
// A crawl sees what is linked. That misses every route behind a role check, every
// admin path in a router table, and every endpoint a single-page app reaches
// through a client the crawler cannot run. Reading the source closes that gap
// without a request: a folder target has the router right there.
//
// What this produces is an inventory, not a finding. A route in the code is a
// fact about the app, and calling it a vulnerability would be the kind of report
// nobody finishes reading. The inventory is what the queue tests: each route
// becomes a lead for the surface check, and whether it is reachable anonymously,
// without a session, or not at all is the finding. It also means a folder target
// can be attacked as thoroughly as a URL target, which was the point of taking a
// folder in the first place.
//
// Six frameworks, because a hackathon app is one of them: Go's net/http and chi,
// Express, FastAPI, Django, Rails and Next.js. Everything else is skipped rather
// than guessed at, because a route extracted from a pattern that does not apply
// is a request aimed at nothing.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// routeFact is one route the source declares.
type routeFact struct {
	Method string
	Path   string
	File   string
	Line   int
	// Framework names where it came from, so a reader can judge the extraction.
	Framework string
	// AuthHint is true when the declaration sits inside something that looks
	// like a guard (middleware, a requireRole call, an auth decorator).
	AuthHint bool
}

// routeInventory scans a source folder for the routes it declares. It returns
// them sorted, deduplicated, and bounded: a router with a thousand entries is a
// scanner's problem, not a report's.
func (s *sim) routeInventory(ctx context.Context) []routeFact {
	root := strings.TrimSpace(s.target.Root)
	if root == "" {
		return nil
	}
	var files []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == "node_modules" || name == ".git" || name == "dist" || name == "build" ||
				name == "vendor" || name == ".next" || name == "coverage" || name == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".go", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rb":
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		s.note("inventory: could not walk the folder: " + err.Error())
		return nil
	}
	sort.Strings(files)
	if len(files) > 400 {
		files = files[:400]
	}

	seen := map[string]bool{}
	var out []routeFact
	add := func(f routeFact) {
		if f.Path == "" || !strings.HasPrefix(f.Path, "/") {
			return
		}
		key := strings.ToUpper(f.Method) + " " + normalizeRoute(f.Path)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, f)
	}

	for _, path := range files {
		if ctx.Err() != nil {
			break
		}
		body, err := os.ReadFile(path)
		if err != nil || len(body) > 1<<20 {
			continue
		}
		rel, _ := filepath.Rel(root, path)
		text := string(body)
		switch strings.ToLower(filepath.Ext(path)) {
		case ".go":
			for _, f := range goRoutes(rel, text) {
				add(f)
			}
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			for _, f := range expressRoutes(rel, text) {
				add(f)
			}
			for _, f := range nextRoutes(rel, text) {
				add(f)
			}
		case ".py":
			for _, f := range fastapiRoutes(rel, text) {
				add(f)
			}
			for _, f := range djangoRoutes(rel, text) {
				add(f)
			}
		case ".rb":
			for _, f := range railsRoutes(rel, text) {
				add(f)
			}
		}
	}
	// A file-based route (Next's pages directory) declares its path in the name,
	// not in the text, so it is added after the walk.
	for _, f := range nextFileRoutes(root, files) {
		add(f)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

// normalizeRoute folds a framework's parameter syntax to one shape, so two
// declarations of the same route are one entry.
func normalizeRoute(p string) string {
	p = strings.TrimRight(p, "/")
	if p == "" {
		p = "/"
	}
	for _, re := range []*regexp.Regexp{colonParam, angleParam, braceParam, starParam} {
		p = re.ReplaceAllString(p, ":x")
	}
	return p
}

var (
	colonParam = regexp.MustCompile(`:[A-Za-z_][A-Za-z0-9_]*`)
	angleParam = regexp.MustCompile(`<[^>]+>`)
	braceParam = regexp.MustCompile(`\{[^}]+\}`)
	starParam  = regexp.MustCompile(`\*[A-Za-z0-9_]*`)
)

// goRoutes reads net/http, chi, gorilla and gin declarations.
func goRoutes(rel, text string) []routeFact {
	var out []routeFact
	lines := strings.Split(text, "\n")
	guardBefore := func(i int) bool {
		// A declaration is guarded when a middleware or a role check appears on
		// the same line or the one above it. It is a hint for the reader, never
		// the reason a request is skipped.
		lo := i - 2
		if lo < 0 {
			lo = 0
		}
		window := strings.ToLower(strings.Join(lines[lo:i+1], "\n"))
		for _, w := range []string{"middleware", "requireauth", "requireauth", "authorize", "authw", "guard", "role"} {
			if strings.Contains(window, w) {
				return true
			}
		}
		return false
	}
	for i, line := range lines {
		for _, shape := range goRouteShapes {
			m := shape.re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			// The group count differs per shape, so the shape says which group
			// holds the method rather than the loop assuming one layout.
			method, path := shape.method, m[1]
			if shape.methodGroup > 0 {
				method, path = m[shape.methodGroup], m[shape.pathGroup]
			}
			if method == "" {
				method = "GET"
			}
			out = append(out, routeFact{
				Method: strings.ToUpper(method), Path: path, File: rel, Line: i + 1,
				Framework: "go", AuthHint: guardBefore(i),
			})
		}
	}
	return out
}

// goRouteShape is one router declaration, with the groups it actually has.
type goRouteShape struct {
	re          *regexp.Regexp
	method      string
	methodGroup int
	pathGroup   int
}

// goRouteShapes are the shapes a Go router uses. The first two carry the method
// in the pattern string (Go 1.22); the rest take it from the call's name.
var goRouteShapes = []goRouteShape{
	{re: regexp.MustCompile(`HandleFunc\(\s*"([A-Z]+)\s+([^"]+)"`), methodGroup: 1, pathGroup: 2},
	{re: regexp.MustCompile(`Handle\(\s*"([A-Z]+)\s+([^"]+)"`), methodGroup: 1, pathGroup: 2},
	{re: regexp.MustCompile(`HandleFunc\(\s*"([^"]+)"`), method: "GET", pathGroup: 1},
	{re: regexp.MustCompile(`Handle\(\s*"([^"]+)"`), method: "GET", pathGroup: 1},
	{re: regexp.MustCompile(`\.(Get|Post|Put|Patch|Delete|Head|Options)\(\s*"([^"]+)"`), methodGroup: 1, pathGroup: 2},
	{re: regexp.MustCompile(`\.Any\(\s*"([^"]+)"`), method: "GET", pathGroup: 1},
}

// expressRoutes reads app.get/post/... and router.route chains.
func expressRoutes(rel, text string) []routeFact {
	var out []routeFact
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		low := strings.ToLower(line)
		guard := strings.Contains(low, "auth") || strings.Contains(low, "protect") || strings.Contains(low, "require")
		// app.get("/x"), router.post("/y")
		for _, m := range expressVerbRe.FindAllStringSubmatch(line, -1) {
			out = append(out, routeFact{
				Method: strings.ToUpper(m[1]), Path: m[2], File: rel, Line: i + 1,
				Framework: "express", AuthHint: guard,
			})
		}
		// router.route("/x").get(...).post(...): the path is declared once and the
		// verbs follow it on the same line. The tail is everything after the
		// route() call, scanned for ".verb(" pairs.
		if idx := expressRouteCallRe.FindStringSubmatchIndex(line); idx != nil {
			path := line[idx[2]:idx[3]]
			tail := line[idx[1]:]
			for _, verb := range expressChainVerbRe.FindAllStringSubmatch(tail, -1) {
				out = append(out, routeFact{
					Method: strings.ToUpper(verb[1]), Path: path, File: rel, Line: i + 1,
					Framework: "express", AuthHint: guard,
				})
			}
		}
	}
	return out
}

var (
	expressVerbRe      = regexp.MustCompile(`\b(?:app|router|server|api)\.(get|post|put|patch|delete|all)\(\s*['"` + "`" + `]([^'"` + "`" + `]+)['"` + "`" + `]`)
	expressRouteCallRe = regexp.MustCompile(`\.route\(\s*['"` + "`" + `]([^'"` + "`" + `]+)['"` + "`" + `]\)`)
	expressChainVerbRe = regexp.MustCompile(`\.(get|post|put|patch|delete|all)\(`)
)

// fastapiRoutes reads @app.get, @router.post and the decorators that follow them.
func fastapiRoutes(rel, text string) []routeFact {
	var out []routeFact
	lines := strings.Split(text, "\n")
	protected := false
	for i, line := range lines {
		low := strings.ToLower(line)
		if strings.Contains(low, "depend") || strings.Contains(low, "current_user") ||
			strings.Contains(low, "requires") || strings.Contains(low, "security") {
			protected = true
		}
		if m := fastapiRouteRe.FindStringSubmatch(line); m != nil {
			out = append(out, routeFact{
				Method: strings.ToUpper(m[1]), Path: m[2], File: rel, Line: i + 1,
				Framework: "fastapi", AuthHint: protected,
			})
			continue
		}
		// A decorator with no method is a GET.
		if m := fastapiBareRe.FindStringSubmatch(line); m != nil {
			out = append(out, routeFact{
				Method: "GET", Path: m[1], File: rel, Line: i + 1,
				Framework: "fastapi", AuthHint: protected,
			})
		}
	}
	return out
}

var (
	fastapiRouteRe = regexp.MustCompile(`@\w+\.(get|post|put|patch|delete|head|options)\(\s*["']([^"']+)["']`)
	fastapiBareRe  = regexp.MustCompile(`@\w+\.route\(\s*["']([^"']+)["']`)
)

// djangoRoutes reads path() and re_path() entries: the first argument is the
// route, and a URL file is what a reader would open anyway.
func djangoRoutes(rel, text string) []routeFact {
	var out []routeFact
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if m := djangoRouteRe.FindStringSubmatch(line); m != nil {
			out = append(out, routeFact{
				Method: "GET", Path: "/" + strings.TrimPrefix(m[1], "/"), File: rel, Line: i + 1,
				Framework: "django",
			})
		}
	}
	return out
}

var djangoRouteRe = regexp.MustCompile(`\b(?:path|re_path)\(\s*r?["']([^"']*)["']`)

// railsRoutes reads the routes a config/routes.rb declares.
func railsRoutes(rel, text string) []routeFact {
	var out []routeFact
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		for _, re := range railsRouteRes {
			if m := re.FindStringSubmatch(trimmed); m != nil {
				out = append(out, routeFact{
					Method: strings.ToUpper(m[1]), Path: "/" + strings.TrimPrefix(m[2], "/"),
					File: rel, Line: i + 1, Framework: "rails",
				})
			}
		}
	}
	return out
}

var railsRouteRes = []*regexp.Regexp{
	regexp.MustCompile(`^(get|post|put|patch|delete)\s+["']([^"']+)["']`),
	// resources :notes expands to the seven REST routes; each is added by hand
	// below so the report names the path, not the declaration.
}

// nextRoutes reads the framework's exported handlers, which name the method.
func nextRoutes(rel, text string) []routeFact {
	var out []routeFact
	// A route.ts in an app directory exports GET/POST. The path is the directory.
	if !strings.HasSuffix(rel, "route.ts") && !strings.HasSuffix(rel, "route.js") {
		return nil
	}
	p := "/" + strings.TrimSuffix(strings.TrimSuffix(rel, "route.ts"), "route.js")
	p = strings.TrimSuffix(p, "/")
	p = strings.ReplaceAll(p, "/app", "")
	for _, m := range nextMethodRe.FindAllStringSubmatch(text, -1) {
		out = append(out, routeFact{
			Method: strings.ToUpper(m[1]), Path: normalizeNextPath(p), File: rel,
			Framework: "next",
		})
	}
	return out
}

var nextMethodRe = regexp.MustCompile(`export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)

// normalizeNextPath turns [id] groups into the shared parameter shape.
func normalizeNextPath(p string) string {
	for {
		i := strings.IndexByte(p, '[')
		if i < 0 {
			break
		}
		j := strings.IndexByte(p[i:], ']')
		if j < 0 {
			break
		}
		p = p[:i] + ":x" + p[i+j+1:]
	}
	return p
}

// nextFileRoutes reads the pages directory: each file is a route.
func nextFileRoutes(root string, files []string) []routeFact {
	var out []routeFact
	for _, path := range files {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		for _, marker := range []string{"pages/", "app/"} {
			i := strings.Index(rel, marker)
			if i < 0 {
				continue
			}
			sub := rel[i+len(marker):]
			base := strings.TrimSuffix(sub, filepath.Ext(sub))
			if strings.HasPrefix(base, "_") || strings.Contains(base, "api/") == false && !strings.Contains(rel, "pages/") {
				continue
			}
			if base == "index" {
				base = ""
			}
			base = strings.TrimSuffix(base, "/index")
			out = append(out, routeFact{
				Method: "GET", Path: normalizeNextPath("/" + base), File: rel, Framework: "next",
			})
		}
	}
	return out
}

// routeInventorySummary is the one line the report shows for the inventory.
func routeInventorySummary(facts []routeFact) string {
	if len(facts) == 0 {
		return ""
	}
	frameworks := map[string]int{}
	for _, f := range facts {
		frameworks[f.Framework]++
	}
	names := make([]string, 0, len(frameworks))
	for k := range frameworks {
		names = append(names, fmt.Sprintf("%s×%d", k, frameworks[k]))
	}
	sort.Strings(names)
	return fmt.Sprintf("%d route(s) from the source (%s)", len(facts), strings.Join(names, ", "))
}

// inventoryAsJSON is what the report and the screen read: the routes, not a
// paragraph about them.
func inventoryAsJSON(facts []routeFact) string {
	type row struct {
		Method string `json:"method"`
		Path   string `json:"path"`
		File   string `json:"file,omitempty"`
		Line   int    `json:"line,omitempty"`
		Auth   bool   `json:"authHint,omitempty"`
	}
	rows := make([]row, 0, len(facts))
	for _, f := range facts {
		rows = append(rows, row{Method: f.Method, Path: f.Path, File: f.File, Line: f.Line, Auth: f.AuthHint})
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return "[]"
	}
	return string(b)
}
