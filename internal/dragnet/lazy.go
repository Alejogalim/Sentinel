package dragnet

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Limits on what a URL scan follows beyond the scripts the page names. Each
// one bounds requests or bytes, so a large app stays a bounded scan.
const (
	maxLazyRequests = 40
	maxLazyBytes    = 20 << 20
	maxLazyChunk    = 2 << 20
	// maxLazyDepth: items fetched at depth below it name more items; items at
	// this depth are read and scanned, but what they name is not followed.
	maxLazyDepth   = 2
	maxWasmModules = 4
	maxWasmBytes   = 8 << 20
	minWasmRun     = 16
)

var wasmMagic = []byte("\x00asm")

// getBounded GETs target and reads at most limit bytes. over reports that the
// body is longer than limit; body then holds the first limit bytes. A non-200
// answer is an error; status tells a missing file from a failed one.
func getBounded(ctx context.Context, opts Options, target string, limit int64) (body []byte, status int, over bool, err error) {
	client := httpClient
	if opts.HTTP != nil {
		client = opts.HTTP
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("User-Agent", "Sentinel-Dragnet/0.1 (exposure scan)")
	req.Header.Set("Accept", "*/*")
	res, err := client.Do(req)
	if err != nil {
		return nil, 0, false, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode, false, fmt.Errorf("%s -> %s", target, res.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, res.StatusCode, false, err
	}
	if int64(len(raw)) > limit {
		return raw[:limit], res.StatusCode, true, nil
	}
	return raw, res.StatusCode, false, nil
}

// scriptBody is one script the page loads, read and scanned already.
type scriptBody struct {
	url  string
	body []byte
}

// scanScriptBody runs the script rules over one fetched script and, when the
// script names a source map, fetches that map. It reports the map bytes read
// and whether a map request was made, for the crawl's budgets.
func scanScriptBody(ctx context.Context, opts Options, u string, body []byte, rep *Report) (mapBytes int, mapFetched bool) {
	rep.Findings = append(rep.Findings, analyzeText(string(body), KindCode, func(line int) Location {
		return Location{URL: u, Line: line}
	})...)
	mapURL := findSourcemapURL(body, u)
	if mapURL == "" {
		return 0, false
	}
	mapBody, err := fetch(ctx, opts, mapURL, maxAssetBytes)
	if err != nil {
		return 0, true
	}
	mapFs := urlSourcemapFindings(mapURL, mapBody)
	if len(mapFs) == 0 {
		return len(mapBody), true
	}
	rep.Findings = append(dropSourcemapFor(rep.Findings, u), mapFs...)
	return len(mapBody), true
}

// Patterns for the references a bundle or service worker makes to other
// scripts. They read the shapes Vite, webpack and Workbox emit; they are
// heuristics, so a miss is a coverage gap, not a clean result.
var (
	lazyLinkRe     = regexp.MustCompile(`(?i)<link\b[^>]*>`)
	lazyRelRe      = regexp.MustCompile(`(?i)\brel\s*=\s*["']?([a-z ]+)`)
	lazyHrefRe     = regexp.MustCompile(`(?i)\bhref\s*=\s*["']([^"']+)["']`)
	lazyAsScriptRe = regexp.MustCompile(`(?i)\bas\s*=\s*["']?script\b`)
	lazyImportRe   = regexp.MustCompile(`import\(\s*["'](\.{1,2}/[^"'\s]+|/[^"'\s]+)["']`)
	lazyViteRe     = regexp.MustCompile(`\.f\|\|\(\w+\.f=\[([^\]]*)\]\)`)
	lazyQuotedRe   = regexp.MustCompile(`["']([^"'\s]+)["']`)
	// "prefix"+({id:"name"}[e]||e)+"mid"+{id:"hash"}[e]+"suffix". Go's regexp has
	// no backreferences, so the three uses of the id variable are checked after.
	lazyWebpackRe = regexp.MustCompile(`"([^"]*)"\s*\+\s*\(\{([^{}]*)\}\[(\w+)\]\s*\|\|\s*(\w+)\)\s*\+\s*"([^"]*)"\s*\+\s*\{([^{}]*)\}\[(\w+)\]\s*\+\s*"([^"]*)"`)
	lazyKeyRe     = regexp.MustCompile(`([\w$]+)\s*:\s*"([^"]*)"`)
	lazyWBRe      = regexp.MustCompile(`__WB_MANIFEST[^\[]{0,40}\[([^\]]*)\]`)
	lazySWRe      = regexp.MustCompile(`serviceWorker\.register\(\s*["']([^"']+)["']`)
	lazyWasmRe    = regexp.MustCompile(`["']([^"'\s]+\.wasm)(?:[?#][^"'\s]*)?["']`)
)

var lazyScriptExts = map[string]bool{".js": true, ".mjs": true, ".cjs": true}

// lazyScriptURL reports whether u names a script by extension. Other
// references (images, styles, data) are ignored without a request.
func lazyScriptURL(u string) bool {
	p, err := url.Parse(u)
	return err == nil && lazyScriptExts[strings.ToLower(path.Ext(p.Path))]
}

// resolveLazy resolves ref the way the crawl follows it: "./" and "../" are
// relative to the script that names them, anything else is origin-relative.
// It returns "" when ref does not parse.
func resolveLazy(script, root *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "data:") {
		return ""
	}
	rel, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	if strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "../") {
		return script.ResolveReference(rel).String()
	}
	if !strings.HasPrefix(ref, "/") && !rel.IsAbs() {
		if rel, err = url.Parse("/" + ref); err != nil {
			return ""
		}
	}
	return root.ResolveReference(rel).String()
}

// lazyItem is one URL the crawl may read: a script, or a manifest that names
// scripts. depth counts hops from the page. A speculative item is a path the
// page never named, so a missing one is not a gap.
type lazyItem struct {
	url         string
	depth       int
	manifest    bool
	speculative bool
}

type lazyCrawl struct {
	opts     Options
	root     *url.URL
	rep      *Report
	queue    []lazyItem
	seen     map[string]bool
	wasm     []string
	wasmSeen map[string]bool
	requests int
	bytes    int64
	overSize int
	notEJS   int
	failed   int
}

// collectLazy follows the chunks, manifests and service-worker scripts the
// page's scripts name, scans each one with the script rules, then reads the
// WebAssembly modules those scripts reference. Findings and coverage go to rep.
func collectLazy(ctx context.Context, opts Options, base *url.URL, page string, scripts []scriptBody, rep *Report) {
	c := &lazyCrawl{opts: opts, rep: rep, seen: map[string]bool{}, wasmSeen: map[string]bool{}}
	c.root = &url.URL{Scheme: base.Scheme, Host: base.Host, Path: "/"}
	for _, s := range scripts {
		c.seen[s.url] = true
	}
	for _, s := range scripts {
		c.enqueueRefs(s.url, s.body, 1)
		c.noteWasm(s.url, s.body)
	}
	for _, tag := range lazyLinkRe.FindAllString(page, -1) {
		rel := lazyRelRe.FindStringSubmatch(tag)
		href := lazyHrefRe.FindStringSubmatch(tag)
		if rel == nil || href == nil {
			continue
		}
		switch r := strings.ToLower(rel[1]); {
		case r == "modulepreload", r == "preload" && lazyAsScriptRe.MatchString(tag):
			c.enqueueScript(resolve(base, href[1]), 1, false)
		case r == "manifest":
			c.enqueue(resolve(base, href[1]), 1, true, false)
		}
	}
	for _, p := range []string{"/sw.js", "/service-worker.js"} {
		c.enqueueScript(resolveLazy(c.root, c.root, p), 1, true)
	}
	for _, p := range []string{"/asset-manifest.json", "/manifest.json"} {
		c.enqueue(resolveLazy(c.root, c.root, p), 1, true, true)
	}
	c.run(ctx)
	c.scanWasm(ctx)
	if c.overSize > 0 {
		rep.Coverage.Skipped = append(rep.Coverage.Skipped, Skip{What: "lazy chunks over 2 MiB", Why: "too large to read; not scanned", Count: c.overSize})
		rep.Coverage.Truncated = true
	}
	if c.notEJS > 0 {
		rep.Coverage.Skipped = append(rep.Coverage.Skipped, Skip{What: "lazy chunks answered with HTML", Why: "a page, not a script; not scanned", Count: c.notEJS})
	}
	if c.failed > 0 {
		rep.Coverage.Skipped = append(rep.Coverage.Skipped, Skip{What: "lazy chunks that could not be fetched", Why: "the request failed; not scanned", Count: c.failed})
	}
}

func (c *lazyCrawl) sameOrigin(u string) bool {
	p, err := url.Parse(u)
	return err == nil && p.Scheme == c.root.Scheme && p.Host == c.root.Host
}

func (c *lazyCrawl) enqueue(u string, depth int, manifest, speculative bool) {
	if u == "" || c.seen[u] || !c.sameOrigin(u) {
		return
	}
	c.seen[u] = true
	c.queue = append(c.queue, lazyItem{url: u, depth: depth, manifest: manifest, speculative: speculative})
}

func (c *lazyCrawl) enqueueScript(u string, depth int, speculative bool) {
	if lazyScriptURL(u) {
		c.enqueue(u, depth, false, speculative)
	}
}

// enqueueRefs queues the scripts scriptURL's body names, at depth.
func (c *lazyCrawl) enqueueRefs(scriptURL string, body []byte, depth int) {
	src, err := url.Parse(scriptURL)
	if err != nil {
		return
	}
	add := func(ref string) { c.enqueueScript(resolveLazy(src, c.root, ref), depth, false) }
	for _, m := range lazyImportRe.FindAllSubmatch(body, -1) {
		add(string(m[1]))
	}
	for _, m := range lazyViteRe.FindAllSubmatch(body, -1) {
		for _, q := range lazyQuotedRe.FindAllSubmatch(m[1], -1) {
			add(string(q[1]))
		}
	}
	for _, m := range lazyWebpackRe.FindAllStringSubmatch(string(body), -1) {
		if m[3] != m[4] || m[4] != m[7] {
			continue
		}
		names := map[string]string{}
		for _, n := range lazyKeyRe.FindAllStringSubmatch(m[2], -1) {
			names[n[1]] = n[2]
		}
		for _, h := range lazyKeyRe.FindAllStringSubmatch(m[6], -1) {
			name := h[1]
			if n, ok := names[h[1]]; ok {
				name = n
			}
			add(m[1] + name + m[5] + h[2] + m[8])
		}
	}
	for _, m := range lazyWBRe.FindAllSubmatch(body, -1) {
		for _, q := range lazyQuotedRe.FindAllSubmatch(m[1], -1) {
			add(string(q[1]))
		}
	}
	for _, m := range lazySWRe.FindAllSubmatch(body, -1) {
		add(string(m[1]))
	}
}

// enqueueManifest queues the scripts a JSON manifest lists: CRA's files map,
// entrypoints and assets arrays. The manifest itself is not scanned as code.
func (c *lazyCrawl) enqueueManifest(manifestURL string, body []byte, depth int) {
	var m struct {
		Files       map[string]string `json:"files"`
		Entrypoints []string          `json:"entrypoints"`
		Assets      []string          `json:"assets"`
	}
	if json.Unmarshal(body, &m) != nil {
		return
	}
	src, err := url.Parse(manifestURL)
	if err != nil {
		return
	}
	refs := append([]string(nil), m.Entrypoints...)
	refs = append(refs, m.Assets...)
	keys := make([]string, 0, len(m.Files))
	for k := range m.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		refs = append(refs, m.Files[k])
	}
	for _, ref := range refs {
		c.enqueueScript(resolveLazy(src, c.root, ref), depth, false)
	}
}

// noteWasm records the WebAssembly modules a script names, once each.
func (c *lazyCrawl) noteWasm(scriptURL string, body []byte) {
	src, err := url.Parse(scriptURL)
	if err != nil {
		return
	}
	for _, m := range lazyWasmRe.FindAllSubmatch(body, -1) {
		u := resolveLazy(src, c.root, string(m[1]))
		if u == "" || c.wasmSeen[u] || !c.sameOrigin(u) {
			continue
		}
		c.wasmSeen[u] = true
		c.wasm = append(c.wasm, u)
	}
}

func (c *lazyCrawl) run(ctx context.Context) {
	for len(c.queue) > 0 {
		if ctx.Err() != nil {
			c.stop("lazy chunks not read", "the scan was cancelled", false)
			return
		}
		if c.requests >= maxLazyRequests || c.bytes >= maxLazyBytes {
			c.stop("lazy chunks beyond the scan limit", fmt.Sprintf("at most %d requests and %d MiB are read", maxLazyRequests, maxLazyBytes>>20), true)
			return
		}
		it := c.queue[0]
		c.queue = c.queue[1:]
		c.requests++
		c.read(ctx, it)
	}
}

// stop drops what is still queued and records the referenced items it leaves
// unread. Speculative paths the page never named are not counted.
func (c *lazyCrawl) stop(what, why string, limit bool) {
	n := 0
	for _, it := range c.queue {
		if !it.speculative {
			n++
		}
	}
	c.queue = nil
	if n > 0 {
		c.rep.Coverage.Skipped = append(c.rep.Coverage.Skipped, Skip{What: what, Why: why, Count: n})
		if limit {
			c.rep.Coverage.Truncated = true
		}
	}
}

func (c *lazyCrawl) read(ctx context.Context, it lazyItem) {
	body, status, over, err := getBounded(ctx, c.opts, it.url, maxLazyChunk)
	if over {
		c.overSize++
		return
	}
	if err != nil {
		if it.speculative && status == http.StatusNotFound {
			return
		}
		c.rep.Notes = append(c.rep.Notes, "could not fetch "+it.url+": "+err.Error())
		if !it.speculative {
			c.failed++
		}
		return
	}
	if probeIsHTML(body) {
		if !it.speculative {
			c.notEJS++
		}
		return
	}
	c.rep.Files++
	c.rep.Bytes += int64(len(body))
	c.bytes += int64(len(body))
	if it.manifest {
		if it.depth < maxLazyDepth {
			c.enqueueManifest(it.url, body, it.depth+1)
		}
		return
	}
	mapBytes, mapFetched := scanScriptBody(ctx, c.opts, it.url, body, c.rep)
	c.bytes += int64(mapBytes)
	if mapFetched {
		c.requests++
	}
	c.noteWasm(it.url, body)
	if it.depth < maxLazyDepth {
		c.enqueueRefs(it.url, body, it.depth+1)
	}
}

// scanWasm reads each WebAssembly module the scripts named and scans its
// printable strings. Code and data are not decoded, so the report says so.
func (c *lazyCrawl) scanWasm(ctx context.Context) {
	read, overSize, notWasm, failed := 0, 0, 0, 0
	for i, u := range c.wasm {
		if i >= maxWasmModules {
			c.rep.Coverage.Skipped = append(c.rep.Coverage.Skipped, Skip{What: "wasm modules beyond the scan limit", Why: fmt.Sprintf("only the first %d modules are read", maxWasmModules), Count: len(c.wasm) - i})
			c.rep.Coverage.Truncated = true
			break
		}
		body, _, over, err := getBounded(ctx, c.opts, u, maxWasmBytes)
		switch {
		case err != nil:
			c.rep.Notes = append(c.rep.Notes, "could not fetch "+u+": "+err.Error())
			failed++
		case over:
			overSize++
		case !bytes.HasPrefix(body, wasmMagic):
			notWasm++
		default:
			read++
			c.rep.Files++
			c.rep.Bytes += int64(len(body))
			c.rep.Findings = append(c.rep.Findings, wasmFindings(u, body)...)
		}
	}
	if read > 0 {
		c.rep.Coverage.Skipped = append(c.rep.Coverage.Skipped, Skip{What: "wasm modules: printable strings only, not decoded", Why: "a module's strings are scanned as text; its code and data are not decoded", Count: read})
	}
	if overSize > 0 {
		c.rep.Coverage.Skipped = append(c.rep.Coverage.Skipped, Skip{What: "wasm modules over 8 MiB", Why: "too large to read; not scanned", Count: overSize})
		c.rep.Coverage.Truncated = true
	}
	if notWasm > 0 {
		c.rep.Coverage.Skipped = append(c.rep.Coverage.Skipped, Skip{What: "wasm references that were not wasm", Why: "the answer lacked the wasm header; not scanned", Count: notWasm})
	}
	if failed > 0 {
		c.rep.Coverage.Skipped = append(c.rep.Coverage.Skipped, Skip{What: "wasm modules that could not be fetched", Why: "the request failed; not scanned", Count: failed})
	}
}

// wasmRuns returns the printable ASCII runs of at least minWasmRun bytes.
func wasmRuns(body []byte) []string {
	var runs []string
	start := -1
	for i := 0; i <= len(body); i++ {
		if i < len(body) && body[i] >= 0x20 && body[i] <= 0x7e {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minWasmRun {
			runs = append(runs, string(body[start:i]))
		}
		start = -1
	}
	return runs
}

// wasmFindings runs the named-secret and instruction rules over a module's
// printable strings. The findings carry the module URL, not a line.
func wasmFindings(u string, body []byte) []Finding {
	runs := wasmRuns(body)
	at := func(int) Location { return Location{URL: u} }
	var out []Finding
	for _, f := range namedSecretLines(strings.Join(runs, "\n"), at) {
		if f.Rule == "" {
			f.Rule = "wasm.secret"
		}
		out = append(out, f)
	}
	for _, run := range runs {
		m := promptAt("", run, "")
		if m == "" {
			continue
		}
		out = append(out, Finding{
			Severity: High,
			Category: CatPrompt,
			Rule:     "wasm.prompt",
			Location: Location{URL: u},
			Evidence: redactEvidence(m),
			Why:      "Your system prompt ships with the app; anyone can reuse or jailbreak it.",
			Fix:      "Move prompt assembly to the server and send only the user's text.",
			Autofix:  false,
			Atoms:    promptAtoms("", run, ""),
		})
	}
	return out
}
