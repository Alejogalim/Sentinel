package dragnet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	// HTTP, when set, is the client every URL fetch uses. It lets a caller
	// (Vantage's simulation) supply a client that re-checks the destination
	// and counts the requests against its own budget. Nil means the package
	// default.
	HTTP *http.Client
	// Collect, when set, receives the redacted preview of every body triage
	// prepares, once per body and before any model call. The Vantage core uses
	// it for POST /api/dragnet/consent: a scan run with AI nil reports what a
	// cloud call would send without ever reaching a provider.
	Collect func(Consent)
}

// ScanURL walks a live app: page, its scripts, its stylesheets, and any source maps they point
// at. It reads only these assets, so it needs no credentials and no code.
func ScanURL(ctx context.Context, target string) (Report, error) {
	return ScanURLWith(ctx, target, Options{})
}

// ScanURLWith is ScanURL plus optional AI triage.
func ScanURLWith(ctx context.Context, target string, opts Options) (Report, error) {
	started := time.Now()
	inlineBefore := inlineSuppressed.Load()
	in, err := readURL(ctx, target, opts)
	if err != nil {
		rep := Report{Target: in.target, Kind: "url", ScannedAt: started.UTC()}
		rep.Coverage = Coverage{Rules: RuleCount(), FetchFailed: true}
		return Assess(rep), err
	}

	rep := Report{Target: in.target, Kind: "url", ScannedAt: started.UTC()}
	rep.Files = 1 // the page itself
	rep.Bytes = int64(len(in.page))
	rep.Notes = append(rep.Notes, in.notes...)
	rep.Coverage.Skipped = in.skipped
	rep.Coverage.Truncated = in.truncated

	loc := func(line int) Location { return Location{URL: in.target, Line: line} }
	pageText := in.page
	rep.Findings = append(rep.Findings, analyzeText(pageText, KindMarkup, loc)...)

	// Inline scripts are part of the page and worth the same rules.
	for _, m := range inlineRe.FindAllStringSubmatch(pageText, -1) {
		if len(m[1]) > 200 {
			rep.Findings = append(rep.Findings, analyzeText(m[1], KindCode, loc)...)
		}
	}

	var scripts []scriptBody
	unfetched := 0
	for _, u := range in.assets {
		body, err := fetch(ctx, opts, u, maxAssetBytes)
		if err != nil {
			rep.Notes = append(rep.Notes, "could not fetch "+u+": "+err.Error())
			unfetched++
			continue
		}
		rep.Files++
		rep.Bytes += int64(len(body))
		scanScriptBody(ctx, opts, u, body, &rep)
		scripts = append(scripts, scriptBody{url: u, body: body})
	}
	if unfetched > 0 {
		rep.Coverage.Skipped = append(rep.Coverage.Skipped, Skip{What: "linked scripts", Why: "could not be fetched", Count: unfetched})
	}
	collectLazy(ctx, opts, in.base, pageText, scripts, &rep)
	// Probes are origin paths an app should never serve. Each one is a request, so
	// they run once per scan, after the assets the page itself links.
	rep.Findings = append(rep.Findings, probeFindings(ctx, in.base, probeGet(opts))...)

	// Stylesheets map a product's routes the way scripts do: url(/api/…) in a
	// rule is a surface worth reporting.
	collectCSSFrom(ctx, opts, in.base, in.css, &rep)

	found, note, ran := triageText(ctx, opts, pageText, in.target, "", rep.Findings)
	rep.Findings = append(rep.Findings, found...)
	if note != "" {
		rep.Notes = append(rep.Notes, note)
	}
	rep.Coverage.AITriage = ran

	// Nothing here can be patched: a URL scan has no files to write.
	for i := range rep.Findings {
		rep.Findings[i].Autofix = false
	}

	rep.Coverage.Suppressed.Inline = int(inlineSuppressed.Load() - inlineBefore)
	finish(&rep, started)
	return rep, nil
}

// urlAssets is what one URL read actually collected: the page text, the
// same-host scripts worth reading, and the notes the report should carry.
// A scan and a consent preview both start here, so the redacted preview the
// user approves lists exactly the bodies the scan would hand a model.
type urlAssets struct {
	target    string
	base      *url.URL
	page      string
	assets    []string
	css       []string
	notes     []string
	skipped   []Skip
	truncated bool
}

// readURL fetches the page and resolves the script URLs it references.
func readURL(ctx context.Context, target string, opts Options) (urlAssets, error) {
	in := urlAssets{target: target}
	if !strings.Contains(target, "://") {
		target = "http://" + target
		in.target = target
	}
	base, err := url.Parse(target)
	if err != nil {
		return in, fmt.Errorf("invalid url: %w", err)
	}
	in.base = base
	page, err := fetch(ctx, opts, target, maxPageBytes)
	if err != nil {
		return in, fmt.Errorf("fetch page: %w", err)
	}
	in.page = string(page)

	seen := map[string]bool{}
	for _, m := range scriptSrcRe.FindAllStringSubmatch(in.page, -1) {
		u := resolve(base, m[1])
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		in.assets = append(in.assets, u)
	}

	for _, u := range cssLinks(in.page, base) {
		in.css = append(in.css, u)
	}

	if len(in.assets) > maxAssets {
		cut := len(in.assets) - maxAssets
		in.notes = append(in.notes, fmt.Sprintf("%d scripts found, scanned the first %d", len(in.assets), maxAssets))
		in.assets = in.assets[:maxAssets]
		in.truncated = true
		in.skipped = append(in.skipped, Skip{What: "scripts beyond the scan limit", Why: fmt.Sprintf("only the first %d scripts are read", maxAssets), Count: cut})
	}
	// Third-party scripts are named, not fetched: they say nothing about this
	// app's code, and reading them would send the visitor's IP to their host.
	seenHosts := map[string]bool{}
	var sameHost []string
	thirdParty := 0
	for _, u := range in.assets {
		au, err := url.Parse(u)
		if err != nil {
			continue
		}
		if au.Host != base.Host {
			seenHosts[au.Host] = true
			thirdParty++
			continue
		}
		sameHost = append(sameHost, u)
	}
	in.assets = sameHost
	for h := range seenHosts {
		in.notes = append(in.notes, "third-party host not scanned: "+h)
	}
	if thirdParty > 0 {
		in.skipped = append(in.skipped, Skip{What: "third-party scripts", Why: "named, not fetched: their code says nothing about this app, and fetching would send the visitor's IP to their host", Count: thirdParty})
	}
	return in, nil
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

// dropSourcemapFor removes the asset's sourceMappingURL comment finding. The map
// the comment names is fetched and reported with its recoverability instead, so
// the comment is not counted twice.
func dropSourcemapFor(fs []Finding, asset string) []Finding {
	out := fs[:0]
	for _, f := range fs {
		if f.Category == CatSourcemap && strings.HasPrefix(f.Location.String(), asset) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// mapSourceFindings scans the original sources a source map carries for named
// secrets. The map itself may be fine to show; its sources are the code.
func mapSourceFindings(body []byte, loc Location) []Finding {
	var m struct {
		SourcesContent []*string `json:"sourcesContent"`
	}
	if json.Unmarshal(body, &m) != nil {
		return nil
	}
	at := func(int) Location { return loc }
	var out []Finding
	for _, src := range m.SourcesContent {
		if src != nil {
			out = append(out, namedSecretLines(*src, at)...)
		}
	}
	return out
}

// urlSourcemapFindings reports a source map the page serves. It counts only when
// the body is a real map, since a 200 on a guessed path is not a leak. The
// sources it carries are scanned for named secrets.
func urlSourcemapFindings(mapURL string, body []byte) []Finding {
	ok, embedded, n := validSourceMapBody(body)
	if !ok {
		return nil
	}
	f := Finding{
		Category: CatSourcemap,
		Location: Location{URL: mapURL},
		Autofix:  true,
		Fix:      "Build without sourcemaps, or keep them off the public host.",
	}
	if embedded > 0 {
		f.Severity = High
		f.Rule = "sourcemap.recoverable"
		f.Evidence = redactEvidence(fmt.Sprintf("%s: %d original source files recoverable", mapURL, embedded))
		f.Why = fmt.Sprintf("The source map is downloadable and embeds the original source of %d of its %d files, so that code is public.", embedded, n)
	} else {
		f.Severity = Medium
		f.Rule = "sourcemap.layout"
		f.Evidence = redactEvidence(fmt.Sprintf("%s lists %d source files, no original source embedded", mapURL, n))
		f.Why = "The source map is downloadable and lists your file layout. It embeds no original source, so the code itself is not in it."
	}
	return append([]Finding{f}, mapSourceFindings(body, Location{URL: mapURL})...)
}

// probeGet fetches one probe path through the scan's own transport. A non-200
// answer is an error, so probeFindings reads it as absent.
func probeGet(opts Options) func(ctx context.Context, u string) (int, []byte, error) {
	return func(ctx context.Context, u string) (int, []byte, error) {
		body, err := fetch(ctx, opts, u, maxAssetBytes)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, body, nil
	}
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

// collectCSSFrom scans the stylesheets a page links, plus one level of @import.
// CSS holds no business logic, but it does map a product's routes: url(/api/…)
// in a rule is exactly the kind of surface Dragnet reports for scripts. The
// breadth-first walk keeps a page with a hundred sheets, or a sheet that imports
// twelve others, inside the same caps as the scripts.
func collectCSSFrom(ctx context.Context, opts Options, base *url.URL, links []string, rep *Report) {
	type sheet struct {
		href  string
		depth int // 0 = linked from the page, 1 = @import inside such a sheet
	}

	seen := map[string]bool{}
	skippedHosts := map[string]bool{}
	var queue []sheet
	for _, u := range links {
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
		body, err := fetch(ctx, opts, sh.href, maxAssetBytes)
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
	for h := range skippedHosts {
		rep.Notes = append(rep.Notes, "third-party host not scanned: "+h)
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

func fetch(ctx context.Context, opts Options, target string, limit int64) ([]byte, error) {
	body, _, _, err := getBounded(ctx, opts, target, limit)
	return body, err
}

// ScanFolder walks a source tree. It respects .gitignore, skips dependencies,
// and detects the stack so the report can say what it looked at.
func ScanFolder(ctx context.Context, root string) (Report, error) {
	return ScanFolderWith(ctx, root, Options{})
}

// triageText runs the model over one body when a provider is configured and
// allowed. It returns findings to append and a note explaining any skip, so the
// report never hides why AI did or did not run.
func triageText(ctx context.Context, opts Options, text, url, file string, known []Finding) ([]Finding, string, bool) {
	if opts.AI == nil && opts.Collect == nil {
		return nil, "", false
	}
	if isMinified(text) {
		return nil, "AI triage skipped: minified asset (rules still ran)", false
	}
	consent, chunks, err := Prepare(TriageRequest{Text: text, URL: url, File: file, Local: opts.Local})
	if err != nil {
		return nil, "AI triage skipped: " + err.Error(), false
	}
	// The preview is collected before any provider decision: a consent-only pass
	// (Collect set, AI nil) must reach every body a real call would reach, and a
	// refused call still shows what it would have sent.
	if opts.Collect != nil && len(consent.Chunks) > 0 {
		opts.Collect(consent)
	}
	if opts.AI == nil {
		return nil, "", false
	}
	if !opts.Local && !opts.Consent {
		return nil, "AI triage skipped: cloud provider needs a consent preview", false
	}
	if max := opts.MaxAIChunks; max > 0 && len(chunks) > max {
		chunks = chunks[:max]
	}
	if len(chunks) == 0 {
		return nil, "", false
	}
	found, err := Triage(ctx, opts.AI, chunks, known)
	if err != nil {
		return nil, "AI triage failed: " + err.Error(), true
	}
	return found, fmt.Sprintf("AI triage: %d chunk(s), %d value(s) redacted before sending", len(chunks), consent.Redactions), true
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

// configSourcemapRe matches a bundler setting that publishes source maps: Vite's
// build.sourcemap, webpack's devtool, and Next's productionBrowserSourceMaps.
var configSourcemapRe = regexp.MustCompile(`\bsourcemap:\s*(?:true\b|['"]inline['"])|\bproductionBrowserSourceMaps:\s*true\b|\bdevtool:\s*['"](?:source-map|inline-source-map|eval-source-map|cheap-module-source-map)['"]`)

// configHiddenMapRe matches the settings that write maps without a pointer in
// the bundle. They are still shipped if the output folder is deployed.
var configHiddenMapRe = regexp.MustCompile(`\bsourcemap:\s*['"]hidden['"]|\bdevtool:\s*['"]hidden-source-map['"]`)

// configFindings looks at the bundler configuration itself. A committed source
// map setting is the cause of the shipped .map file, so the fix belongs there:
// built output is regenerated on the next build.
func configFindings(rel, body string, loc func(line int) Location) []Finding {
	base := filepath.Base(rel)
	if !strings.Contains(base, "vite.config") && !strings.Contains(base, "webpack.config") &&
		!strings.Contains(base, "rollup.config") && !strings.Contains(base, "next.config") {
		return nil
	}
	if m := configSourcemapRe.FindString(body); m != "" {
		return []Finding{{
			Severity: High,
			Category: CatSourcemap,
			Location: loc(lineOf(body, m)),
			Evidence: redactEvidence(strings.TrimSpace(m)),
			Why:      "The build is configured to publish source maps, so your original source ships with the app.",
			Fix:      "Turn production source maps off, or upload them to your error tracker only.",
			// Only the exact `sourcemap: true` line has a deterministic fix.
			Autofix: strings.HasPrefix(strings.TrimSpace(m), "sourcemap") && strings.HasSuffix(strings.TrimSpace(m), "true"),
		}}
	}
	if m := configHiddenMapRe.FindString(body); m != "" {
		return []Finding{{
			Severity: Low,
			Category: CatSourcemap,
			Location: loc(lineOf(body, m)),
			Evidence: redactEvidence(strings.TrimSpace(m)),
			Why:      "Hidden source maps leave no pointer in the bundle, but they are still written to the output, and anyone who finds the .map file reads your source.",
			Fix:      "Upload the maps to your error tracker and delete them from the deployed output.",
		}}
	}
	return nil
}

// isBuildOutput reports whether a path is generated rather than authored.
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
	// that the next build would simply undo. The URL scan is what reports the
	// shipped bundle.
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
		rep.Coverage.Truncated = true
	}
	number(rep.Findings)
	rep.Coverage.Rules = RuleCount()
	rep.Coverage.Files = rep.Files
	rep.Coverage.Bytes = rep.Bytes
	rep.Duration = time.Since(started)
	*rep = Assess(*rep)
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
// The first member stays (the fixers and fingerprints are built on its location),
// and Why lists where the rest are so nobody fixes one file and believes it done.
func collapse(fs []Finding) []Finding {
	groups := map[string]int{}
	others := map[string][]string{}
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		switch f.Category {
		case CatLogic, CatEndpoints, CatSourcemap:
		default:
			out = append(out, f)
			continue
		}
		key := string(f.Category) + "|" + f.Evidence
		_, ok := groups[key]
		if !ok {
			groups[key] = len(out)
			out = append(out, f)
			continue
		}
		others[key] = append(others[key], f.Location.String())
	}
	for key, i := range groups {
		o := others[key]
		if len(o) == 0 {
			continue
		}
		list := o
		if len(list) > 4 {
			list = append(slices.Clone(o[:4]), fmt.Sprintf("%d more", len(o)-4))
		}
		out[i].Why += " Also in: " + strings.Join(list, ", ") + "."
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
