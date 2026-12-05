package dragnet

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
)

const (
	maxPageBytes  = 2 << 20 // one HTML page
	maxAssetBytes = 3 << 20 // one JS asset
	maxFileBytes  = 1 << 20 // one file in folder mode
	maxAssets     = 12      // assets per URL scan
	maxFindings   = 200     // keep a pathological repo from flooding the UI
	httpTimeout   = 20 * time.Second
)

var httpClient = &http.Client{Timeout: httpTimeout}

var (
	scriptSrcRe = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+)["']`)
	inlineRe    = regexp.MustCompile(`(?is)<script[^>]*>(.*?)</script>`)

	// Stylesheets are matched tag-first rather than with one big pattern: href
	// and rel come in either order, and a <link rel="preload"> is not a sheet.
	linkTagRe  = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	relAttrRe  = regexp.MustCompile(`(?is)\brel\s*=\s*["']([^"']*)["']`)
	hrefAttrRe = regexp.MustCompile(`(?is)\bhref\s*=\s*["']([^"']+)["']`)

	// cssImportRe covers the three ways @import names a sheet: url("x"), url(x)
	// and bare "x" (optionally followed by a media query, which we ignore).
	cssImportRe = regexp.MustCompile(`(?i)@import\s+(?:url\(\s*(?:["']([^"')]+)["']|([^"')\s]+))\s*\)|["']([^"']+)["'])`)

	// cssURLRe finds the target of url(…) inside a stylesheet, quoted or not.
	cssURLRe = regexp.MustCompile(`(?i)url\(\s*["']?([^"')\s]+)["']?\s*\)`)
)

// Options tunes a scan. The zero value is a rules-only scan, which is what
// every existing caller and test gets.
type Options struct {
	// AI, when set, runs triage on text that a model can read usefully. Minified
	// assets are skipped: their single huge line is better left to the rules.
	AI ai.Client
	// Local providers (Ollama) need no consent preview; cloud ones do.
	Local bool
	// Consent records that the user has seen the redacted preview and allowed
	// the call. Without it a cloud provider is not used at all.
	Consent bool
	// MaxAIChunks caps how many chunks reach the model per scan.
	MaxAIChunks int
	// Collect, when set, receives the redacted preview of every body triage
	// prepares, once per body and before any model call. The Vantage core uses
	// it for POST /api/dragnet/consent: a scan run with AI nil reports what a
	// cloud call would send without ever reaching a provider.
	Collect func(Consent)
}

// ScanURL walks a live app: page, its scripts, its stylesheets, and any source
// maps they point at. It reads only these assets, so it needs no credentials and
// no code.
func ScanURL(ctx context.Context, target string) (Report, error) {
	return ScanURLWith(ctx, target, Options{})
}

// ScanURLWith is ScanURL plus optional AI triage.
func ScanURLWith(ctx context.Context, target string, opts Options) (Report, error) {
	started := time.Now()
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	base, err := url.Parse(target)
	if err != nil {
		return Report{}, fmt.Errorf("invalid url: %w", err)
	}

	rep := Report{Target: target, Kind: "url", ScannedAt: started.UTC()}
	page, err := fetch(ctx, target, maxPageBytes)
	if err != nil {
		return rep, fmt.Errorf("fetch page: %w", err)
	}
	rep.Files++
	rep.Bytes += int64(len(page))

	loc := func(line int) Location { return Location{URL: target, Line: line} }
	pageText := string(page)
	rep.Findings = append(rep.Findings, analyzeText(pageText, KindMarkup, loc)...)

	// Inline scripts are part of the page and worth the same rules.
	for _, m := range inlineRe.FindAllStringSubmatch(pageText, -1) {
		if len(m[1]) > 200 {
			rep.Findings = append(rep.Findings, analyzeText(m[1], KindCode, loc)...)
		}
	}

	assets := map[string]bool{}
	var ordered []string
	var largestScript, largestScriptURL string
	for _, m := range scriptSrcRe.FindAllStringSubmatch(pageText, -1) {
		u := resolve(base, m[1])
		if u == "" || assets[u] {
			continue
		}
		assets[u] = true
		ordered = append(ordered, u)
	}

	if len(ordered) > maxAssets {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d scripts found, scanned the first %d", len(ordered), maxAssets))
		ordered = ordered[:maxAssets]
	}
	skippedHosts := map[string]bool{}
	for _, u := range ordered {
		au, err := url.Parse(u)
		if err != nil || au.Host != base.Host {
			if err == nil {
				skippedHosts[au.Host] = true
			}
			continue
		}
		body, err := fetch(ctx, u, maxAssetBytes)
		if err != nil {
			rep.Notes = append(rep.Notes, "could not fetch "+u+": "+err.Error())
			continue
		}
		rep.Files++
		rep.Bytes += int64(len(body))
		if len(body) > len(largestScript) {
			largestScript = string(body)
			largestScriptURL = u
		}
		rep.Findings = append(rep.Findings, analyzeText(string(body), KindCode, func(line int) Location {
			return Location{URL: u, Line: line}
		})...)

		if mapURL := findSourcemapURL(body, u); mapURL != "" && !hasSourcemapFor(rep.Findings, u) {
			if _, err := fetch(ctx, mapURL, maxAssetBytes); err == nil {
				rep.Findings = append(rep.Findings, Finding{
					Severity: High,
					Category: CatSourcemap,
					Location: Location{URL: mapURL},
					Evidence: redactEvidence(mapURL),
					Why:      "The source map is downloadable, so your original source is public.",
					Fix:      "Build without sourcemaps, or keep them off the public host.",
					Autofix:  true,
				})
			}
		}
	}
	collectCSS(ctx, base, pageText, &rep, skippedHosts)
	for h := range skippedHosts {
		rep.Notes = append(rep.Notes, "third-party host not scanned: "+h)
	}

	if f, note := triageText(ctx, opts, pageText, target, "", rep.Findings); len(f) > 0 || note != "" {
		rep.Findings = append(rep.Findings, f...)
		if note != "" {
			rep.Notes = append(rep.Notes, note)
		}
	}
	// The bundle is where the logic and prompts live, so the largest script gets
	// triaged too, split into readable chunks.
	if largestScript != "" {
		if f, note := triageText(ctx, opts, largestScript, largestScriptURL, "", rep.Findings); len(f) > 0 || note != "" {
			rep.Findings = append(rep.Findings, f...)
			if note != "" {
				rep.Notes = append(rep.Notes, note)
			}
		}
	}

	// Nothing here can be patched: a URL scan has no files to write.
	for i := range rep.Findings {
		rep.Findings[i].Autofix = false
	}

	finish(&rep, started)
	return rep, nil
}

// findSourcemapURL prefers the pointer inside the asset, then falls back to the
// usual .js.map guess (which is how most projects ship them by default).
func findSourcemapURL(js []byte, assetURL string) string {
	if m := sourcemapRe.FindSubmatch(js); m != nil {
		ref := strings.TrimSpace(string(m[1]))
		if ref != "" && !strings.HasPrefix(ref, "data:") {
			if strings.Contains(ref, "://") {
				return ref
			}
			base, err := url.Parse(assetURL)
			if err == nil {
				r, err := base.Parse(ref)
				if err == nil {
					return r.String()
				}
			}
		}
	}
	return assetURL + ".map"
}

// hasSourcemapFor reports whether the asset's own sourceMappingURL comment was
// already recorded; fetching the map then adds detail, not a second finding.
func hasSourcemapFor(fs []Finding, asset string) bool {
	for _, f := range fs {
		if f.Category == CatSourcemap && strings.HasPrefix(f.Location.String(), asset) {
			return true
		}
	}
	return false
}

func resolve(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "data:") {
		return ""
	}
	u, err := base.Parse(ref)
	if err != nil {
		return ""
	}
	return u.String()
}

// collectCSS scans the stylesheets a page loads, plus one level of @import.
// CSS holds no business logic, but it does map a product's routes: url(/api/…)
// in a rule is exactly the kind of surface Dragnet reports for scripts. The
// breadth-first walk keeps a page with a hundred sheets, or a sheet that imports
// twelve others, inside the same caps as the scripts.
func collectCSS(ctx context.Context, base *url.URL, pageText string, rep *Report, skippedHosts map[string]bool) {
	type sheet struct {
		href  string
		depth int // 0 = linked from the page, 1 = @import inside such a sheet
	}

	seen := map[string]bool{}
	var queue []sheet
	for _, u := range cssLinks(pageText, base) {
		if seen[u] {
			continue
		}
		seen[u] = true
		queue = append(queue, sheet{href: u})
	}
	if len(queue) > maxAssets {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d stylesheets found, scanned the first %d", len(queue), maxAssets))
		queue = queue[:maxAssets]
	}

	// The budget counts attempts, not successes: a broken link must not buy the
	// scan more requests than a working one.
	budget := maxAssets
	for i := 0; i < len(queue); i++ {
		if budget <= 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("%d stylesheets left unscanned (%d asset cap)", len(queue)-i, maxAssets))
			break
		}
		budget--
		sh := queue[i]
		au, err := url.Parse(sh.href)
		if err != nil || au.Host != base.Host {
			if err == nil {
				skippedHosts[au.Host] = true
			}
			continue
		}
		body, err := fetch(ctx, sh.href, maxAssetBytes)
		if err != nil {
			rep.Notes = append(rep.Notes, "could not fetch "+sh.href+": "+err.Error())
			continue
		}
		rep.Files++
		rep.Bytes += int64(len(body))
		rep.Findings = append(rep.Findings, cssFindings(string(body), func(line int) Location {
			return Location{URL: sh.href, Line: line}
		})...)

		// One level deep only: a sheet that imports itself, or an import chain
		// built by a bundler, must not turn one scan into a crawl.
		if sh.depth > 0 {
			continue
		}
		for _, imp := range cssImportURLs(string(body), sh.href) {
			if seen[imp] {
				continue
			}
			seen[imp] = true
			queue = append(queue, sheet{href: imp, depth: 1})
		}
	}
}

// cssLinks returns the stylesheet URLs a page links to. The host check happens
// in collectCSS, so a skipped third party lands in the report's notes.
func cssLinks(page string, base *url.URL) []string {
	var out []string
	for _, tag := range linkTagRe.FindAllString(page, -1) {
		rel := relAttrRe.FindStringSubmatch(tag)
		href := hrefAttrRe.FindStringSubmatch(tag)
		if rel == nil || href == nil {
			continue
		}
		if !hasWord(strings.ToLower(rel[1]), "stylesheet") {
			continue
		}
		if u := resolve(base, href[1]); u != "" {
			out = append(out, u)
		}
	}
	return out
}

// cssImportURLs returns the sheets one stylesheet imports, resolved against the
// stylesheet itself rather than the page that linked it.
func cssImportURLs(text, sheetURL string) []string {
	base, err := url.Parse(sheetURL)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range cssImportRe.FindAllStringSubmatch(text, -1) {
		ref := m[1]
		if ref == "" {
			ref = m[2]
		}
		if ref == "" {
			ref = m[3]
		}
		if u := resolve(base, ref); u != "" {
			out = append(out, u)
		}
	}
	return out
}

// hasWord reports whether a space-separated attribute value contains word, so
// rel="stylesheet alternate" still counts and rel="preload" does not.
func hasWord(value, word string) bool {
	for _, w := range strings.Fields(value) {
		if w == word {
			return true
		}
	}
	return false
}

// cssFindings keeps only what a stylesheet can honestly prove. The code rules
// see CSS as text, so a class named .discount.tax would read as a pricing engine
// and content: "you are here" as a prompt: reporting those would inflate the
// score without telling the user anything. An endpoint map is real here, and a
// secret in a stylesheet is still a secret.
func cssFindings(text string, loc func(line int) Location) []Finding {
	found := analyzeText(text, KindCode, loc)
	out := found[:0]
	for _, f := range found {
		// Endpoints are re-derived below, because the shared rule keys on a
		// quoted path and a stylesheet writes url(/api/…) without quotes.
		if f.Category == CatSecret {
			out = append(out, f)
		}
	}
	return append(out, endpointFinding(cssEndpointSource(text), loc)...)
}

// cssEndpointSource rewrites a stylesheet line for line: each url(…) target
// becomes the quoted route the endpoint rule expects, and every other byte
// becomes blank. Keeping one output line per input line is what lets the
// finding point at the line the route really sits on.
func cssEndpointSource(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		var b strings.Builder
		for _, m := range cssURLRe.FindAllStringSubmatch(line, -1) {
			fmt.Fprintf(&b, "%q ", m[1])
		}
		lines[i] = b.String()
	}
	return strings.Join(lines, "\n")
}

func fetch(ctx context.Context, target string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Sentinel-Dragnet/0.1 (exposure scan)")
	req.Header.Set("Accept", "*/*")
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s -> %s", target, res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

// ScanFolder walks a source tree. It respects .gitignore, skips dependencies,
// and detects the stack so the report can say what it looked at.
func ScanFolder(ctx context.Context, root string) (Report, error) {
	return ScanFolderWith(ctx, root, Options{})
}

// ScanFolderWith is ScanFolder plus optional AI triage.
func ScanFolderWith(ctx context.Context, root string, opts Options) (Report, error) {
	started := time.Now()
	abs, err := filepath.Abs(root)
	if err != nil {
		return Report{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return Report{}, err
	}
	if !info.IsDir() {
		return Report{}, fmt.Errorf("%s is not a folder", abs)
	}

	rep := Report{Target: abs, Kind: "folder", ScannedAt: started.UTC()}
	ignore := loadGitignore(abs)
	rep.Notes = append(rep.Notes, "stack: "+detectStack(abs))

	err = filepath.WalkDir(abs, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip, don't fail the scan
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(abs, path)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if shouldSkipDir(d.Name(), rel, ignore) {
				return filepath.SkipDir
			}
			return nil
		}
		if ignore(rel) {
			return nil
		}
		if !textExt(filepath.Ext(path)) {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > maxFileBytes {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rep.Files++
		rep.Bytes += int64(len(body))

		if strings.HasSuffix(path, ".map") {
			rep.Findings = append(rep.Findings, Finding{
				Severity: High,
				Category: CatSourcemap,
				Location: Location{File: rel},
				Evidence: "committed source map: " + filepath.Base(path),
				Why:      "A shipped source map restores your original source for anyone who asks.",
				Fix:      "Stop committing maps; upload them to your error tracker only.",
				Autofix:  true,
			})
			return nil
		}
		found := analyzeText(string(body), kindOf(rel), func(line int) Location {
			return Location{File: rel, Line: line}
		})
		found = append(found, configFindings(rel, string(body), func(line int) Location {
			return Location{File: rel, Line: line}
		})...)
		// Build output is regenerated, so patching it would be a lie: the next
		// build restores the leak. The fix belongs in the source that produced it.
		if isBuildOutput(rel) {
			for i := range found {
				found[i].Autofix = false
			}
		}
		rep.Findings = append(rep.Findings, found...)
		return nil
	})
	if err != nil {
		return rep, err
	}

	// Triage a few small source files rather than the whole tree: one focused
	// snippet per request is what stops the model from inventing findings. A
	// consent-only pass counts the same bodies, so its preview lists the files a
	// real folder scan would send.
	if opts.AI != nil || opts.Collect != nil {
		triaged := 0
		seen := map[string]bool{}
		for i := range rep.Findings {
			if triaged >= 3 {
				break
			}
			f := rep.Findings[i]
			// A file with a secret is worth sending *because* Prepare redacts it:
			// the preview then shows the safety rather than claiming it.
			if f.Category != CatLogic && f.Category != CatPrompt && f.Category != CatSecret {
				continue
			}
			if seen[f.Location.File] {
				continue
			}
			seen[f.Location.File] = true
			body, err := os.ReadFile(filepath.Join(abs, f.Location.File))
			if err != nil || len(body) > 32<<10 {
				continue
			}
			triaged++
			if extra, note := triageText(ctx, opts, string(body), "", f.Location.File, rep.Findings); len(extra) > 0 || note != "" {
				rep.Findings = append(rep.Findings, extra...)
				if note != "" {
					rep.Notes = append(rep.Notes, note)
				}
			}
		}
	}

	finish(&rep, started)
	return rep, nil
}

// triageText runs the model over one body when a provider is configured and
// allowed. It returns findings to append and a note explaining any skip, so the
// report never hides why AI did or did not run.
//
// The consent preview is prepared first and before any provider decision: it
// must show the bytes a call would send, and a consent-only pass (Collect set,
// AI nil) has to reach every body a real call would reach without the call.
func triageText(ctx context.Context, opts Options, text, url, file string, known []Finding) ([]Finding, string) {
	// A bundled asset is split on statement boundaries by Chunks; capping keeps
	// one 250 KB bundle from costing a hundred model calls.
	maxChunks := 0
	if isMinified(text) {
		maxChunks = 4
	}
	consent, chunks, err := Prepare(TriageRequest{Text: text, URL: url, File: file, Local: opts.Local})
	if err != nil {
		return nil, "AI triage skipped: " + err.Error()
	}
	if opts.Collect != nil && len(consent.Chunks) > 0 {
		opts.Collect(consent)
	}
	if opts.AI == nil {
		return nil, ""
	}
	if !opts.Local && !opts.Consent {
		return nil, "AI triage skipped: cloud provider needs a consent preview"
	}
	if maxChunks == 0 {
		maxChunks = opts.MaxAIChunks
	}
	if maxChunks > 0 && len(chunks) > maxChunks {
		chunks = chunks[:maxChunks]
	}
	if len(chunks) == 0 {
		return nil, ""
	}
	found, err := Triage(ctx, opts.AI, chunks, known)
	if err != nil {
		return nil, "AI triage failed: " + err.Error()
	}
	return found, fmt.Sprintf("AI triage: %d chunk(s), %d value(s) redacted before sending", len(chunks), consent.Redactions)
}

// ProviderFromEnv resolves the model provider from the SENTINEL_AI_* env vars.
// It lives next to the scan that uses it so the Vantage core has one decision to
// share between a scan and GET /api/ai/status: a status reply can never promise
// a provider the next scan would not use.
func ProviderFromEnv() ai.Provider {
	if os.Getenv("SENTINEL_AI_PROVIDER") == "ollama" {
		model := os.Getenv("SENTINEL_AI_MODEL")
		if model == "" {
			model = "qwen2.5:3b"
		}
		return ai.Ollama(model)
	}
	return ai.SentinelCloud()
}

// Configured reports whether p can be used at all: a local model needs no key,
// a hosted one is useless without one.
func Configured(p ai.Provider) bool {
	return p.Local || p.APIKey != ""
}

// isMinified is a proxy for "a bundler wrote this": real source keeps lines
// short, bundles do not.
func isMinified(text string) bool {
	lines := strings.Split(text, "\n")
	if len(lines) < 3 {
		return len(text) > 4000
	}
	return len(text)/len(lines) > 1200
}

// sourcemapFlagRe finds a bundler asked to emit production source maps.
var configSourcemapRe = regexp.MustCompile(`(?m)^\s*sourcemap:\s*true\b`)

// configFindings looks at the bundler configuration itself. A committed
// `sourcemap: true` is the cause of the shipped `.map` file, so it is where the
// fix belongs — the built output is regenerated on the next build.
func configFindings(rel, body string, loc func(line int) Location) []Finding {
	base := filepath.Base(rel)
	if !strings.Contains(base, "vite.config") && !strings.Contains(base, "webpack.config") &&
		!strings.Contains(base, "rollup.config") && !strings.Contains(base, "next.config") {
		return nil
	}
	m := configSourcemapRe.FindString(body)
	if m == "" {
		return nil
	}
	return []Finding{{
		Severity: High,
		Category: CatSourcemap,
		Location: loc(lineOf(body, m)),
		Evidence: redactEvidence(strings.TrimSpace(m)),
		Why:      "The build is configured to publish source maps, so your original source ships with the app.",
		Fix:      "Turn production source maps off, or upload them to your error tracker only.",
		Autofix:  true,
	}}
}

// isBuildOutput reports whether a path is generated rather than authored.
func isBuildOutput(rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, dir := range []string{"dist/", "build/", "out/", "node_modules/", "coverage/", ".next/"} {
		if strings.HasPrefix(rel, dir) || strings.Contains(rel, "/"+dir) {
			return true
		}
	}
	base := filepath.Base(rel)
	return strings.Contains(base, ".min.") || strings.HasSuffix(base, "-bundle.js")
}

// kindOf maps a path to what the rules should look for in it.
func kindOf(rel string) ContentKind {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".md", ".txt":
		return KindDoc
	case ".html", ".htm":
		return KindMarkup
	}
	return KindCode
}

// textExt limits folder scans to files that can hold a leak we understand.
func textExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
		".go", ".py", ".rb", ".php", ".java", ".kt", ".swift",
		".json", ".yaml", ".yml", ".toml", ".ini", ".conf",
		".html", ".htm", ".md", ".txt", ".env", ".map":
		return true
	}
	return false
}

func shouldSkipDir(name, rel string, ignore func(string) bool) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".idea", ".vscode":
		return true
	// Build output is generated from the source we are about to scan. Counting
	// it twice inflates the score with copies of the same leak and offers fixes
	// that the next build would simply undo.
	case "dist", "build", "out", "coverage", ".next", ".nuxt", ".output":
		return true
	}
	return ignore(rel + "/")
}

// loadGitignore returns a matcher for the repo's own .gitignore. It supports the
// common cases (comments, directories, globs, negation) and is deliberately
// conservative: matching too little only means scanning a file we could skip.
func loadGitignore(root string) func(string) bool {
	body, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		return func(string) bool { return false }
	}
	var patterns []string
	var negations []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			negations = append(negations, strings.TrimPrefix(line, "!"))
			continue
		}
		patterns = append(patterns, strings.TrimPrefix(line, "/"))
	}
	match := func(p, rel string) bool {
		p = strings.TrimSuffix(p, "/")
		if p == "" {
			return false
		}
		if strings.Contains(p, "*") {
			if ok, _ := filepath.Match(p, filepath.Base(rel)); ok {
				return true
			}
			ok, _ := filepath.Match(p, rel)
			return ok
		}
		if strings.Contains(p, "/") {
			return strings.HasPrefix(rel, p)
		}
		for _, seg := range strings.Split(rel, "/") {
			if seg == p {
				return true
			}
		}
		return false
	}
	return func(rel string) bool {
		for _, n := range negations {
			if match(n, rel) {
				return false
			}
		}
		for _, p := range patterns {
			if match(p, rel) {
				return true
			}
		}
		return false
	}
}

// detectStack reports what the folder is built with, from the usual manifests.
func detectStack(root string) string {
	var found []string
	if exists(filepath.Join(root, "go.mod")) {
		found = append(found, "Go")
	}
	if exists(filepath.Join(root, "package.json")) {
		pkg, _ := os.ReadFile(filepath.Join(root, "package.json"))
		s := string(pkg)
		switch {
		case strings.Contains(s, `"next"`):
			found = append(found, "Next.js")
		case strings.Contains(s, `"vite"`):
			found = append(found, "Vite")
		case strings.Contains(s, `"react"`):
			found = append(found, "React")
		}
		if !strings.Contains(strings.Join(found, ","), "React") && !strings.Contains(strings.Join(found, ","), "Vite") {
			found = append(found, "Node")
		}
	}
	if exists(filepath.Join(root, "requirements.txt")) || exists(filepath.Join(root, "pyproject.toml")) {
		found = append(found, "Python")
	}
	if len(found) == 0 {
		return "unknown"
	}
	return strings.Join(found, " + ")
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// finish deduplicates, sorts, numbers and scores a report.
func finish(rep *Report, started time.Time) {
	rep.Findings = dedupe(rep.Findings)
	rep.Findings = collapse(rep.Findings)
	sortFindings(rep.Findings)
	if len(rep.Findings) > maxFindings {
		rep.Findings = rep.Findings[:maxFindings]
	}
	number(rep.Findings)
	rep.Score = Score(rep.Findings)
	rep.Duration = time.Since(started)
}

func dedupe(fs []Finding) []Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		key := string(f.Category) + "|" + f.Location.String() + "|" + f.Evidence
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// collapse keeps one finding per repeated class: a pricing engine copied into
// five files is one problem, and an endpoint map repeated per bundle is one
// surface. Counting them separately would inflate the score and read as noise.
func collapse(fs []Finding) []Finding {
	groups := map[string]int{}
	out := fs[:0]
	for _, f := range fs {
		var key string
		switch f.Category {
		case CatLogic, CatEndpoints, CatSourcemap:
			key = string(f.Category) + "|" + f.Evidence
		default:
			out = append(out, f)
			continue
		}
		if i, ok := groups[key]; ok {
			if !strings.Contains(out[i].Evidence, "+") {
				out[i].Evidence += fmt.Sprintf(" (+%d more)", 1)
			}
			continue
		}
		groups[key] = len(out)
		out = append(out, f)
	}
	return out
}

// severityOrder sorts the worst first, then by location.
func severityOrder(s Severity) int {
	switch s {
	case Critical:
		return 0
	case High:
		return 1
	case Medium:
		return 2
	default:
		return 3
	}
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if a, b := severityOrder(fs[i].Severity), severityOrder(fs[j].Severity); a != b {
			return a < b
		}
		if a, b := fs[i].Category, fs[j].Category; a != b {
			return a < b
		}
		return fs[i].Location.String() < fs[j].Location.String()
	})
}
