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
)

// ScanURL walks a live app: page, its scripts, and any source maps they point
// at. It reads only these assets, so it needs no credentials and no code.
func ScanURL(ctx context.Context, target string) (Report, error) {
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
	rep.Findings = append(rep.Findings, analyzeText(pageText, loc)...)

	// Inline scripts are part of the page and worth the same rules.
	for _, m := range inlineRe.FindAllStringSubmatch(pageText, -1) {
		if len(m[1]) > 200 {
			rep.Findings = append(rep.Findings, analyzeText(m[1], loc)...)
		}
	}

	assets := map[string]bool{}
	var ordered []string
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
		rep.Findings = append(rep.Findings, analyzeText(string(body), func(line int) Location {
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
	for h := range skippedHosts {
		rep.Notes = append(rep.Notes, "third-party host not scanned: "+h)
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
		rep.Findings = append(rep.Findings, analyzeText(string(body), func(line int) Location {
			return Location{File: rel, Line: line}
		})...)
		return nil
	})
	if err != nil {
		return rep, err
	}

	finish(&rep, started)
	return rep, nil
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
