package dragnet

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// A Fix is one reviewable patch for one finding: the before/after as a unified
// diff the UI can render in a <pre>, plus the files it touches.
//
// Path and every file in Files are root-relative with forward slashes, so a
// fix can be stored, sent to the browser and handed back to Apply without ever
// baking a machine's absolute paths into the report.
type Fix struct {
	FindingID string   `json:"findingId"`
	Title     string   `json:"title"`
	Kind      string   `json:"kind"` // "sourcemap" | "secret_env" | "secret_proxy" | "debug_strip" | "move_to_server"
	Path      string   `json:"path"`
	Diff      string   `json:"diff"`
	Files     []string `json:"files"`
	// Followups are the call sites the caller must change by hand, one line each.
	// Sentinel does not rewrite them; a move_to_server fix is proven by LogicShipped.
	Followups []string `json:"followups,omitempty"`
}

// Fix kinds. The UI keys its one-click buttons and its copy off these strings.
const (
	KindSourcemap  = "sourcemap"
	KindSecretEnv  = "secret_env"
	KindDebugStrip = "debug_strip"
)

// errNoFix marks a finding that is real but not safely patchable from here:
// Suggest drops those instead of failing the whole list.
var errNoFix = errors.New("no autofix")

// Suggest returns the fixes available for a report, given the scanned root.
// Folder scans only: a URL report names assets on someone else's server, so
// there is no file to patch and the result is empty.
//
// The order is deterministic (report order), and a fix's diff is built against
// the state the previous fix would leave behind, so apply in the order given.
func Suggest(root string, rep Report) ([]Fix, error) {
	if rep.Kind != "folder" || len(rep.Findings) == 0 {
		return nil, nil
	}
	abs, err := fixRoot(root)
	if err != nil {
		return nil, err
	}

	// .env.example is shared by every secret fix, so it accumulates names here
	// rather than being rebuilt per finding.
	env := loadEnvExample(abs)

	var fixes []Fix
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		var (
			fx  Fix
			err error
		)
		switch f.Category {
		case CatSourcemap:
			fx, err = suggestSourcemap(abs, f)
			if errors.Is(err, errNoFix) {
				fx, err = suggestConfigSourcemap(abs, f)
			}
		case CatSecret:
			// The proxy is the real fix for a key in client code. Whatever it
			// refuses falls back to the environment rewrite, as it always did.
			fx, err = suggestSecretProxy(abs, f, env)
			if errors.Is(err, errNoFix) {
				fx, err = suggestSecretEnv(abs, f, env)
			}
		case CatDebug:
			fx, err = suggestDebugStrip(abs, f)
		case CatLogic:
			// Logic in the client is moved behind an endpoint: a new server module
			// and a typed shim, with the call sites listed for the agent to switch.
			fx, err = suggestMoveLogic(abs, f)
		default:
			// Prompts and endpoint maps need a design decision, not a text substitution.
			continue
		}
		switch {
		case errors.Is(err, errNoFix):
			continue
		case err != nil:
			return nil, err
		}
		key := fx.Kind + "\x00" + fx.Path + "\x00" + fx.Diff
		if seen[key] {
			// One source map flag explains several findings; patch it once.
			continue
		}
		seen[key] = true
		fixes = append(fixes, fx)
	}
	return fixes, nil
}

// Apply writes a fix. Every hunk is matched against the file's current text
// first, so a file edited after Suggest is refused instead of clobbered; a
// concurrent edit elsewhere in the file is preserved because the new content is
// rebuilt from what is on disk now, not from a stale snapshot.
//
// Nothing is written unless every file in the patch checks out.
func Apply(root string, fx Fix) error {
	abs, err := fixRoot(root)
	if err != nil {
		return err
	}
	files, err := parsePatch(fx.Diff)
	if err != nil {
		return fmt.Errorf("fix: %s: %w", fx.FindingID, err)
	}
	if len(files) == 0 {
		return fmt.Errorf("fix: %s: patch touches no files", fx.FindingID)
	}

	type write struct {
		rel   string
		full  string
		body  string
		mode  os.FileMode
		mkdir bool // a new file may sit in a folder that does not exist yet
	}
	var writes []write

	for _, pf := range files {
		rel := pf.newPath
		if pf.oldPath == devNull {
			// Creating a file: the body is the whole content.
			full, err := fixFile(abs, rel)
			if err != nil {
				return err
			}
			if err := refuseEnvFile(rel); err != nil {
				return err
			}
			body, err := newFileBody(pf)
			if err != nil {
				return err
			}
			if existing, err := os.ReadFile(full); err == nil {
				if string(existing) == body {
					continue // already applied
				}
				return fmt.Errorf("fix: refusing to apply: %s already exists and was not created by this fix", rel)
			}
			writes = append(writes, write{rel: rel, full: full, body: body, mode: 0o644, mkdir: true})
			continue
		}

		full, err := fixFile(abs, rel)
		if err != nil {
			return err
		}
		if err := refuseEnvFile(rel); err != nil {
			return err
		}
		info, err := os.Stat(full)
		if err != nil {
			return fmt.Errorf("fix: refusing to apply: %w", err)
		}
		body, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("fix: refusing to apply: %w", err)
		}
		lines, nl := splitLines(string(body))
		patched, err := applyHunks(lines, pf)
		if err != nil {
			return fmt.Errorf("fix: refusing to apply %s: %w", rel, err)
		}
		writes = append(writes, write{
			rel:  rel,
			full: full,
			body: joinLines(patched, nl),
			mode: info.Mode().Perm(),
		})
	}

	// Second pass: all hunks matched, so writing cannot leave a half-applied fix.
	for _, w := range writes {
		if w.mkdir {
			if err := os.MkdirAll(filepath.Dir(w.full), 0o755); err != nil {
				return fmt.Errorf("fix: create %s: %w", w.rel, err)
			}
		}
		if err := os.WriteFile(w.full, []byte(w.body), w.mode); err != nil {
			return fmt.Errorf("fix: write %s: %w", w.rel, err)
		}
	}
	return nil
}

// --- guard rails -----------------------------------------------------------

const devNull = "/dev/null"

// fixRoot resolves a scan root once so every later path check compares against
// the same absolute, symlink-free directory.
func fixRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New("fix: no root given")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("fix: resolve root: %w", err)
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("fix: resolve root: %w", err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("fix: %w", err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("fix: %s is not a folder", abs)
	}
	return abs, nil
}

// fixFile turns a root-relative path into an absolute one, refusing anything
// that escapes the root by traversal, by absolute path, or by symlink.
func fixFile(root, rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", errors.New("fix: patch names an empty path")
	}
	if filepath.IsAbs(filepath.FromSlash(rel)) || filepath.VolumeName(rel) != "" {
		return "", fmt.Errorf("fix: refusing absolute path %q", rel)
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("fix: refusing path %q outside the scanned root", rel)
	}
	full := filepath.Join(root, clean)
	if back, err := filepath.Rel(root, full); err != nil || back == ".." || strings.HasPrefix(back, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("fix: refusing path %q outside the scanned root", rel)
	}
	// A symlinked file inside the tree must not lead out of it. Both sides are
	// resolved before the comparison: on macOS a temp or project path under /var
	// is a symlink to /private/var, so a resolved file path never shares a prefix
	// with an unresolved root and every patch would be refused.
	resolvedRoot := root
	if r, err := filepath.EvalSymlinks(root); err == nil {
		resolvedRoot = r
	}
	if real, err := filepath.EvalSymlinks(full); err == nil {
		if back, err := filepath.Rel(resolvedRoot, real); err != nil || back == ".." || strings.HasPrefix(back, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("fix: refusing %q: it resolves outside the scanned root", rel)
		}
	}
	return full, nil
}

// refuseEnvFile keeps real environment files out of every patch: they hold live
// credentials and are not ours to rewrite.
func refuseEnvFile(rel string) error {
	base := path.Base(rel)
	if strings.HasPrefix(base, ".env") && base != ".env.example" {
		return fmt.Errorf("fix: refusing to write %s: only .env.example is safe to patch", rel)
	}
	return nil
}

// isGenerated reports paths a build writes. A literal in a bundle or a log in a
// minified asset cannot be patched here: the next build overwrites it, and the
// real source is elsewhere.
func isGenerated(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		switch seg {
		case "dist", "build", "out", ".next", "coverage", "node_modules", ".git":
			return true
		}
	}
	return strings.Contains(path.Base(rel), ".min.")
}

// --- sourcemap -------------------------------------------------------------

// sourcemapFlagRe matches only the whole-line flag, because a fix has to be
// boring: an inline or computed value is a human's call, not a substitution.
var sourcemapFlagRe = regexp.MustCompile(`^(\s*)sourcemap\s*:\s*true\s*(,?)\s*$`)

const sourcemapWhy = " // production source maps are public: ship without them"

func suggestSourcemap(root string, f Finding) (Fix, error) {
	if f.Location.File == "" {
		return Fix{}, fmt.Errorf("%w: sourcemap finding has no file", errNoFix)
	}
	rel, err := findViteConfig(root, path.Dir(locPath(f)))
	if err != nil {
		return Fix{}, err
	}
	_, lines, nl, err := readLines(root, rel)
	if err != nil {
		return Fix{}, err
	}
	for i, line := range lines {
		m := sourcemapFlagRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		after := append([]string(nil), lines...)
		after[i] = m[1] + "sourcemap: false" + m[2] + sourcemapWhy
		return sourcemapPatch(f, rel, lines, after, nl), nil
	}
	// The inline form, `build: { sourcemap: true }`: only the value changes, so
	// the rest of the line keeps its formatting.
	for i, line := range lines {
		at, ok := inlineSourcemapTrue(line)
		if !ok {
			continue
		}
		after := append([]string(nil), lines...)
		after[i] = line[:at] + "false" + line[at+len("true"):]
		return sourcemapPatch(f, rel, lines, after, nl), nil
	}
	return Fix{}, fmt.Errorf("%w: %s has no sourcemap: true to turn off", errNoFix, rel)
}

// sourcemapPatch is the patch that turns the maps off in rel, from before to after.
func sourcemapPatch(f Finding, rel string, before, after []string, nl bool) Fix {
	diff, files := buildPatch([]fileEdit{{
		path:   rel,
		before: joinLines(before, nl),
		after:  joinLines(after, nl),
	}})
	return Fix{
		FindingID: f.ID,
		Title:     "Stop shipping source maps",
		Kind:      KindSourcemap,
		Path:      rel,
		Diff:      diff,
		Files:     files,
	}
}

// findViteConfig walks up from the finding towards the root, so a map built in
// web/dist still finds web/vite.config.ts. The fallback covers a config that
// sits in a sibling folder.
func findViteConfig(root, fromDir string) (string, error) {
	dir := path.Clean(strings.TrimSpace(fromDir))
	if dir == "" || dir == ".." || strings.HasPrefix(dir, "../") || path.IsAbs(dir) {
		dir = "."
	}
	for {
		for _, name := range viteConfigNames {
			rel := path.Join(dir, name)
			if hasSourcemapTrue(root, rel) {
				return rel, nil
			}
		}
		if dir == "." {
			break
		}
		dir = path.Dir(dir)
	}

	// Fallback: the nearest config that still turns maps on.
	var found []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		sub, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		sub = filepath.ToSlash(sub)
		if d.IsDir() {
			if sub != "." && isGenerated(sub) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isViteConfigName(path.Base(sub)) {
			return nil
		}
		if hasSourcemapTrue(root, sub) {
			found = append(found, sub)
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("fix: find vite config: %w", err)
	}
	if len(found) == 0 {
		return "", fmt.Errorf("%w: no vite config turns source maps on", errNoFix)
	}
	sort.Slice(found, func(i, j int) bool {
		di, dj := sharedDepth(fromDir, found[i]), sharedDepth(fromDir, found[j])
		if di != dj {
			return di > dj
		}
		return found[i] < found[j]
	})
	return found[0], nil
}

var viteConfigNames = []string{
	"vite.config.ts", "vite.config.js", "vite.config.mts",
	"vite.config.mjs", "vite.config.cts", "vite.config.cjs",
}

func isViteConfigName(name string) bool {
	for _, n := range viteConfigNames {
		if n == name {
			return true
		}
	}
	return false
}

func hasSourcemapTrue(root, rel string) bool {
	_, lines, _, err := readLines(root, rel)
	if err != nil {
		return false
	}
	for _, line := range lines {
		if sourcemapFlagRe.MatchString(line) {
			return true
		}
		if _, ok := inlineSourcemapTrue(line); ok {
			return true
		}
	}
	return false
}

// inlineSourcemapRe finds a `sourcemap: true` property anywhere on a line.
var inlineSourcemapRe = regexp.MustCompile(`\bsourcemap\s*:\s*true\b`)

// inlineSourcemapTrue returns the offset of the `true` in the one `sourcemap: true`
// property on line that sits in code, outside strings and comments. It reports
// false when there are none or several: which one to change is then a human's call.
func inlineSourcemapTrue(line string) (int, bool) {
	code := codeBytes(line)
	at, n := 0, 0
	for _, m := range inlineSourcemapRe.FindAllStringIndex(line, -1) {
		if !code[m[0]] {
			continue
		}
		at = m[1] - len("true")
		n++
	}
	return at, n == 1
}

// codeBytes marks the bytes of a line that are code: not inside a quoted string
// and not after a // comment.
func codeBytes(line string) []bool {
	code := make([]bool, len(line))
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '/' && i+1 < len(line) && line[i+1] == '/':
			return code
		default:
			code[i] = true
		}
	}
	return code
}

// sharedDepth counts the leading path segments two strings have in common.
func sharedDepth(a, b string) int {
	as := strings.Split(path.Clean(a), "/")
	bs := strings.Split(path.Clean(b), "/")
	n := 0
	for n < len(as) && n < len(bs) && as[n] == bs[n] {
		n++
	}
	return n
}

// --- secret_env ------------------------------------------------------------

// quotedLitRe finds a literal a human typed. Only quoted single-line values can
// be swapped safely; a multi-line key or a concatenation is not a fix.
var quotedLitRe = regexp.MustCompile("\"([^\"\\\\\\n]{8,})\"|'([^'\\\\\\n]{8,})'|`([^`\\n]{8,})`")

// nameTailRe finds the identifier a literal is assigned to, on the same line or
// on the line above (formatters happily put the value on its own line).
var nameTailRe = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::=|[:=])\s*$`)

// providerEnv is the name a provider's own docs use, for when the code around
// the literal does not name it.
var providerEnv = map[string]string{
	"OpenAI-style API key":     "OPENAI_API_KEY",
	"Anthropic API key":        "ANTHROPIC_API_KEY",
	"OpenRouter API key":       "OPENROUTER_API_KEY",
	"AWS access key":           "AWS_ACCESS_KEY_ID",
	"AWS temporary access key": "AWS_ACCESS_KEY_ID",
	"GitHub token":             "GITHUB_TOKEN",
	"GitHub app token":         "GITHUB_TOKEN",
	"Google API key":           "GOOGLE_API_KEY",
	"Stripe secret key":        "STRIPE_SECRET_KEY",
	"Stripe test key":          "STRIPE_SECRET_KEY",
	"npm token":                "NPM_TOKEN",
	"npm auth token":           "NPM_TOKEN",
	"Private key":              "PRIVATE_KEY",
	"Credential assignment":    "API_KEY",
}

func suggestSecretEnv(root string, f Finding, env *envExample) (Fix, error) {
	rel := locPath(f)
	if rel == "" {
		return Fix{}, fmt.Errorf("%w: secret finding has no file", errNoFix)
	}
	if isGenerated(rel) {
		return Fix{}, fmt.Errorf("%w: %s is build output; fix the source it came from", errNoFix, rel)
	}
	if strings.HasPrefix(path.Base(rel), ".env") {
		return Fix{}, fmt.Errorf("%w: %s holds live values; only .env.example is patched", errNoFix, rel)
	}
	if clientSecretFile(rel) {
		return Fix{}, fmt.Errorf("%w: %s is client code; an env rewrite would ship process.env, so the call has to move to the server", errNoFix, rel)
	}
	lang, ok := langOf(rel)
	if !ok {
		return Fix{}, fmt.Errorf("%w: %s is not a language we can rewrite", errNoFix, rel)
	}

	text, lines, nl, err := readLines(root, rel)
	if err != nil {
		return Fix{}, err
	}
	idx := f.Location.Line - 1
	if idx < 0 || idx >= len(lines) {
		return Fix{}, fmt.Errorf("%w: %s no longer has line %d", errNoFix, rel, f.Location.Line)
	}
	start, end, value, ok := secretSpan(lines[idx])
	if !ok {
		return Fix{}, fmt.Errorf("%w: could not isolate the literal on %s:%d", errNoFix, rel, f.Location.Line)
	}

	if lang == langGo && !strings.Contains(text, `"os"`) {
		// Adding the import is a second edit with its own formatting rules.
		return Fix{}, fmt.Errorf("%w: %s would need an `os` import", errNoFix, rel)
	}

	name := envNameFor(lines, idx, start, value)
	if name == "" {
		return Fix{}, fmt.Errorf("%w: no name for the credential on %s:%d", errNoFix, rel, f.Location.Line)
	}

	line := lines[idx][:start] + envReference(lang, name) + lines[idx][end:]
	after := append([]string(nil), lines...)
	after[idx] = line

	edits := []fileEdit{{path: rel, before: text, after: joinLines(after, nl)}}
	if before, envAfter, ok := env.withName(name); ok {
		edits = append(edits, fileEdit{
			path:   env.path,
			before: before,
			after:  envAfter,
			create: !env.onDisk && before == "",
		})
	}

	diff, files := buildPatch(edits)
	return Fix{
		FindingID: f.ID,
		Title:     "Move " + name + " to the environment",
		Kind:      KindSecretEnv,
		Path:      rel,
		Diff:      diff,
		Files:     files,
	}, nil
}

// secretSpan picks the literal the scanner actually flagged, so a line holding
// a key and a base URL leaves the URL alone.
func secretSpan(line string) (start, end int, value string, ok bool) {
	lits := quotedLitRe.FindAllStringSubmatchIndex(line, -1)
	if len(lits) == 0 {
		return 0, 0, "", false
	}
	for _, rule := range secretRules {
		m := rule.re.FindStringIndex(line)
		if m == nil {
			continue
		}
		for _, lit := range lits {
			if lit[0] < m[1] && m[0] < lit[1] {
				return lit[0], lit[1], litValue(line, lit), true
			}
		}
	}
	return 0, 0, "", false
}

func litValue(line string, lit []int) string {
	switch {
	case lit[2] >= 0:
		return line[lit[2]:lit[3]]
	case lit[4] >= 0:
		return line[lit[4]:lit[5]]
	default:
		return line[lit[6]:lit[7]]
	}
}

// envNameFor prefers the name the code already uses (OPENAI_API_KEY, apiKey →
// API_KEY) so the patch reads like the author wrote it, and falls back to the
// provider's documented variable name.
func envNameFor(lines []string, idx, start int, value string) string {
	for i := idx; i >= 0 && i >= idx-2; i-- {
		head := lines[i]
		if i == idx {
			head = lines[i][:start]
		}
		trimmed := strings.TrimSpace(head)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		m := nameTailRe.FindStringSubmatch(strings.TrimRight(head, " \t"))
		if m == nil {
			continue
		}
		if name := screamingSnake(m[1]); credentialish(name) {
			return name
		}
	}
	flagged := strings.TrimSpace(lines[idx])
	for _, rule := range secretRules {
		if rule.re.MatchString(flagged) {
			if name, ok := providerEnv[rule.name]; ok {
				return name
			}
		}
	}
	return ""
}

// credentialish keeps a fix from turning a stray `url: "sk-…"` into URL=.
func credentialish(name string) bool {
	for _, part := range []string{"KEY", "TOKEN", "SECRET", "PASS", "AUTH", "CRED"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// screamingSnake turns apiKeySettings into API_KEY_SETTINGS.
func screamingSnake(s string) string {
	var (
		b    strings.Builder
		prev rune
	)
	for _, r := range s {
		switch {
		case r == '_' || r == '-' || r == ' ':
			b.WriteByte('_')
		case r >= 'A' && r <= 'Z':
			if isLowerRune(prev) || (prev >= '0' && prev <= '9') {
				b.WriteByte('_')
			}
			b.WriteRune(r)
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		prev = r
	}
	out := b.String()
	for strings.Contains(out, "__") {
		out = strings.ReplaceAll(out, "__", "_")
	}
	return strings.Trim(out, "_")
}

func isLowerRune(r rune) bool { return r >= 'a' && r <= 'z' }

// locPath is the finding's file as a root-relative, slash-separated path, which
// is what a diff header and Apply both expect.
func locPath(f Finding) string {
	return strings.TrimPrefix(filepath.ToSlash(f.Location.File), "./")
}

type langKind int

const (
	langJS langKind = iota
	langGo
)

func langOf(rel string) (langKind, bool) {
	switch strings.ToLower(path.Ext(rel)) {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte":
		return langJS, true
	case ".go":
		return langGo, true
	}
	return 0, false
}

func envReference(lang langKind, name string) string {
	if lang == langGo {
		return fmt.Sprintf("os.Getenv(%q)", name)
	}
	return "process.env." + name
}

// envExample is the virtual .env.example shared by a run of Suggest: names are
// appended, values never. The file is created with a warning and empty values.
type envExample struct {
	path    string
	onDisk  bool
	content string
}

const envHeader = "# Copy this file to .env and fill in real values there. Never commit keys.\n"

func loadEnvExample(root string) *envExample {
	e := &envExample{path: ".env.example"}
	body, err := os.ReadFile(filepath.Join(root, e.path))
	if err != nil {
		return e
	}
	e.onDisk = true
	e.content = string(body)
	return e
}

// withName returns the file before and after adding name. ok is false when the
// name is already listed, so a second fix does not touch it again.
func (e *envExample) withName(name string) (before, after string, ok bool) {
	before = e.content
	if envKeyPresent(before, name) {
		return "", "", false
	}
	after = before
	if after != "" && !strings.HasSuffix(after, "\n") {
		after += "\n"
	}
	if after == "" && !e.onDisk {
		after = envHeader
	}
	after += name + "=\n"
	e.content = after
	return before, after, true
}

func envKeyPresent(content, name string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "export ")
		if strings.HasPrefix(line, name+"=") {
			return true
		}
	}
	return false
}

// --- debug_strip -----------------------------------------------------------

func suggestDebugStrip(root string, f Finding) (Fix, error) {
	rel := locPath(f)
	if rel == "" {
		return Fix{}, fmt.Errorf("%w: debug finding has no file", errNoFix)
	}
	if isGenerated(rel) {
		return Fix{}, fmt.Errorf("%w: %s is build output; fix the source it came from", errNoFix, rel)
	}
	_, lines, nl, err := readLines(root, rel)
	if err != nil {
		return Fix{}, err
	}
	idx := f.Location.Line - 1
	if idx < 0 || idx >= len(lines) {
		return Fix{}, fmt.Errorf("%w: %s no longer has line %d", errNoFix, rel, f.Location.Line)
	}
	if !wholeLineConsoleLog(lines[idx]) {
		// A call inside an expression or spread over several lines needs a
		// rewrite with meaning behind it; removing a line would break the file.
		return Fix{}, fmt.Errorf("%w: %s:%d is not a whole-line console.log call", errNoFix, rel, f.Location.Line)
	}

	after := make([]string, 0, len(lines)-1)
	after = append(after, lines[:idx]...)
	after = append(after, lines[idx+1:]...)

	diff, files := buildPatch([]fileEdit{{
		path:   rel,
		before: joinLines(lines, nl),
		after:  joinLines(after, nl),
	}})
	return Fix{
		FindingID: f.ID,
		Title:     "Remove console.log from " + path.Base(rel),
		Kind:      KindDebugStrip,
		Path:      rel,
		Diff:      diff,
		Files:     files,
	}, nil
}

// wholeLineConsoleLog accepts only `console.log(...)` optionally ended with `;`
// where the parentheses close on the same line and nothing follows.
func wholeLineConsoleLog(line string) bool {
	trimmed := strings.TrimSpace(line)
	const call = "console.log("
	if !strings.HasPrefix(trimmed, call) {
		return false
	}
	body := strings.TrimPrefix(trimmed, call)
	body = strings.TrimSuffix(body, ";")
	if !strings.HasSuffix(body, ")") {
		return false // multi-line call, or an operator after the call
	}
	// Balance what is inside the call; the closing paren we just matched is the
	// one that must bring the depth back to zero.
	body = body[:len(body)-1]

	depth := 0
	var quote rune
	for _, r := range body {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'' || r == '`':
			quote = r
		case r == '(' || r == '[' || r == '{':
			depth++
		case r == ')' || r == ']' || r == '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && quote == 0
}

// --- files and diffs -------------------------------------------------------

func readLines(root, rel string) (full string, lines []string, trailingNL bool, err error) {
	full, err = fixFile(root, rel)
	if err != nil {
		return "", nil, false, err
	}
	body, err := os.ReadFile(full)
	if err != nil {
		return "", nil, false, fmt.Errorf("fix: read %s: %w", rel, err)
	}
	lines, trailingNL = splitLines(string(body))
	return string(body), lines, trailingNL, nil
}

// splitLines keeps a trailing newline out of the line list, so diffs and hunks
// count what an editor shows.
func splitLines(s string) ([]string, bool) {
	if s == "" {
		return nil, false
	}
	nl := strings.HasSuffix(s, "\n")
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n"), nl
}

func joinLines(lines []string, trailingNL bool) string {
	if len(lines) == 0 {
		return ""
	}
	s := strings.Join(lines, "\n")
	if trailingNL {
		s += "\n"
	}
	return s
}

// fileEdit is one file's before/after inside a patch.
type fileEdit struct {
	path   string
	before string
	after  string
	create bool
}

// Edit is one file's change in a patch built by BuildPatch: the current text
// and the text it becomes, or a file to create.
type Edit struct {
	Path   string // root-relative, forward slashes
	Before string // "" when Create
	After  string
	Create bool
}

// BuildPatch renders edits as the same git-style unified diff Suggest produces,
// and reports the files it touches in patch order. Apply and ApplyOnBranch read
// it back, so a caller that plants its own content (Tripwire) can show the
// reviewer exactly the bytes that will be written.
func BuildPatch(edits []Edit) (diff string, files []string) {
	fes := make([]fileEdit, len(edits))
	for i, e := range edits {
		fes[i] = fileEdit{path: e.Path, before: e.Before, after: e.After, create: e.Create}
	}
	return buildPatch(fes)
}

// buildPatch renders the edits as a git-style unified diff and reports the
// files it touches, in patch order.
func buildPatch(edits []fileEdit) (string, []string) {
	var (
		b     strings.Builder
		files []string
	)
	for _, e := range edits {
		if !e.create && e.before == e.after {
			continue
		}
		a, _ := splitLines(e.before)
		bLines, _ := splitLines(e.after)
		if e.create {
			a = nil
		}
		body := hunks(a, bLines)
		if body == "" {
			continue // nothing a reviewer could read
		}
		if e.create {
			b.WriteString("--- " + devNull + "\n")
			b.WriteString("+++ b/" + e.path + "\n")
		} else {
			b.WriteString("--- a/" + e.path + "\n")
			b.WriteString("+++ b/" + e.path + "\n")
		}
		b.WriteString(body)
		files = append(files, e.path)
	}
	return b.String(), files
}

// diffContext is how many unchanged lines each hunk shows, matching what a
// reviewer expects from git.
const diffContext = 3

type diffOp struct {
	kind byte // ' ', '-', '+'
	text string
}

// hunks renders the ops between two line lists as @@ blocks.
func hunks(a, b []string) string {
	ops := lineOps(a, b)

	oldAt := make([]int, len(ops)+1)
	newAt := make([]int, len(ops)+1)
	oldLine, newLine := 1, 1
	for i, op := range ops {
		oldAt[i], newAt[i] = oldLine, newLine
		if op.kind != '+' {
			oldLine++
		}
		if op.kind != '-' {
			newLine++
		}
	}
	oldAt[len(ops)], newAt[len(ops)] = oldLine, newLine

	// Group changes that are close enough that git would show one hunk.
	var groups [][2]int
	for i := 0; i < len(ops); {
		if ops[i].kind == ' ' {
			i++
			continue
		}
		start := i
		for i < len(ops) && ops[i].kind != ' ' {
			i++
		}
		end := i
		for i < len(ops) {
			j := i
			for j < len(ops) && ops[j].kind == ' ' {
				j++
			}
			if j == len(ops) || j-i > 2*diffContext {
				break
			}
			i = j
			for i < len(ops) && ops[i].kind != ' ' {
				i++
			}
			end = i
		}
		groups = append(groups, [2]int{start, end})
	}
	if len(groups) == 0 {
		return ""
	}

	var sb strings.Builder
	for _, g := range groups {
		start := g[0] - diffContext
		if start < 0 {
			start = 0
		}
		end := g[1] + diffContext
		if end > len(ops) {
			end = len(ops)
		}

		oldCount, newCount := 0, 0
		for _, op := range ops[start:end] {
			if op.kind != '+' {
				oldCount++
			}
			if op.kind != '-' {
				newCount++
			}
		}
		oldStart, newStart := oldAt[start], newAt[start]
		if oldCount == 0 {
			oldStart--
		}
		if newCount == 0 {
			newStart--
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for _, op := range ops[start:end] {
			sb.WriteByte(op.kind)
			sb.WriteString(op.text)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// lineOps diffs two line lists: common lines pass through, the rest become
// deletions then insertions as an LCS dictates.
func lineOps(a, b []string) []diffOp {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}

	ops := make([]diffOp, 0, len(a)+len(b))
	for _, l := range a[:pre] {
		ops = append(ops, diffOp{' ', l})
	}
	ops = append(ops, lcsOps(a[pre:len(a)-suf], b[pre:len(b)-suf])...)
	for _, l := range a[len(a)-suf:] {
		ops = append(ops, diffOp{' ', l})
	}
	return ops
}

// lcsCells caps the dynamic-programming table; past it the changed block is
// replaced wholesale, which is still a valid (if coarser) diff.
const lcsCells = 1 << 20

func lcsOps(a, b []string) []diffOp {
	switch {
	case len(a) == 0:
		return inserts(b)
	case len(b) == 0:
		return deletes(a)
	case len(a)*len(b) > lcsCells:
		return append(deletes(a), inserts(b)...)
	}

	// dp[i][j] = LCS length of a[i:] and b[j:].
	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
				continue
			}
			if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var ops []diffOp
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			ops = append(ops, diffOp{'-', a[i]})
			i++
		default:
			ops = append(ops, diffOp{'+', b[j]})
			j++
		}
	}
	ops = append(ops, deletes(a[i:])...)
	ops = append(ops, inserts(b[j:])...)
	return ops
}

func deletes(lines []string) []diffOp {
	ops := make([]diffOp, 0, len(lines))
	for _, l := range lines {
		ops = append(ops, diffOp{'-', l})
	}
	return ops
}

func inserts(lines []string) []diffOp {
	ops := make([]diffOp, 0, len(lines))
	for _, l := range lines {
		ops = append(ops, diffOp{'+', l})
	}
	return ops
}

// --- patch parsing and application ----------------------------------------

type patchHunk struct {
	oldStart, oldCount int
	newStart, newCount int
	body               []string // raw lines including the leading +, - or space
}

type patchFile struct {
	oldPath string
	newPath string
	hunks   []patchHunk
}

var hunkRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// parsePatch reads back exactly what buildPatch writes. It is strict on
// purpose: a diff we cannot account for is refused, not guessed at.
func parsePatch(diff string) ([]patchFile, error) {
	lines, _ := splitLines(diff)
	var (
		files []patchFile
		cur   *patchFile
	)
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		switch {
		case strings.HasPrefix(line, "--- "):
			if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "+++ ") {
				return nil, fmt.Errorf("malformed diff: %q has no +++ header", line)
			}
			files = append(files, patchFile{
				oldPath: diffPath(line[4:]),
				newPath: diffPath(lines[i+1][4:]),
			})
			cur = &files[len(files)-1]
			i++
		case strings.HasPrefix(line, "@@ "):
			if cur == nil {
				return nil, errors.New("malformed diff: hunk before any file header")
			}
			m := hunkRe.FindStringSubmatch(line)
			if m == nil {
				return nil, fmt.Errorf("malformed hunk header %q", line)
			}
			cur.hunks = append(cur.hunks, patchHunk{
				oldStart: atoi(m[1]),
				oldCount: atoiDefault(m[2], 1),
				newStart: atoi(m[3]),
				newCount: atoiDefault(m[4], 1),
			})
		case line == "":
			return nil, errors.New("malformed diff: unexpected blank line")
		case line[0] == ' ' || line[0] == '+' || line[0] == '-':
			if cur == nil || len(cur.hunks) == 0 {
				return nil, fmt.Errorf("malformed diff: body line %q outside a hunk", line)
			}
			h := &cur.hunks[len(cur.hunks)-1]
			h.body = append(h.body, line)
		default:
			return nil, fmt.Errorf("malformed diff: unexpected line %q", line)
		}
	}
	return files, nil
}

// diffPath strips the a/ or b/ prefix and keeps the root-relative name.
func diffPath(s string) string {
	s = strings.TrimSpace(s)
	if s == devNull {
		return devNull
	}
	s = strings.TrimPrefix(s, "a/")
	s = strings.TrimPrefix(s, "b/")
	return s
}

func atoi(s string) int { return atoiDefault(s, 0) }

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return def
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// newFileBody collects the added lines of a /dev/null file section.
func newFileBody(pf patchFile) (string, error) {
	if len(pf.hunks) != 1 {
		return "", fmt.Errorf("fix: new file %s must be one hunk", pf.newPath)
	}
	var lines []string
	for _, line := range pf.hunks[0].body {
		if line == "" || line[0] != '+' {
			return "", fmt.Errorf("fix: new file %s must only add lines", pf.newPath)
		}
		lines = append(lines, line[1:])
	}
	return joinLines(lines, true), nil
}

// applyHunks rebuilds the file from what is on disk plus the hunks, so an edit
// outside the patched lines survives untouched. A hunk that no longer matches
// stops the whole fix.
func applyHunks(src []string, pf patchFile) ([]string, error) {
	out := make([]string, 0, len(src)+8)
	cursor := 0
	for _, h := range pf.hunks {
		idx, err := hunkAt(src, h, cursor)
		if err != nil {
			return nil, err
		}
		if idx < cursor {
			return nil, fmt.Errorf("hunk at line %d overlaps one already applied", h.oldStart)
		}
		if idx > len(src) {
			return nil, fmt.Errorf("line %d is past the end of the file", h.oldStart)
		}
		out = append(out, src[cursor:idx]...)
		cursor = idx

		oldSeen, newSeen := 0, 0
		for _, raw := range h.body {
			if raw == "" {
				return nil, errors.New("malformed hunk body")
			}
			kind, text := raw[0], raw[1:]
			switch kind {
			case ' ':
				if cursor >= len(src) || src[cursor] != text {
					return nil, fmt.Errorf("line %d changed since the fix was suggested", cursor+1)
				}
				out = append(out, text)
				cursor++
				oldSeen++
				newSeen++
			case '-':
				if cursor >= len(src) || src[cursor] != text {
					return nil, fmt.Errorf("line %d changed since the fix was suggested", cursor+1)
				}
				cursor++
				oldSeen++
			case '+':
				out = append(out, text)
				newSeen++
			default:
				return nil, fmt.Errorf("malformed hunk line %q", raw)
			}
		}
		if oldSeen != h.oldCount || newSeen != h.newCount {
			return nil, fmt.Errorf("hunk at line %d does not match its header", h.oldStart)
		}
	}
	out = append(out, src[cursor:]...)
	return out, nil
}

// hunkAt places a hunk in the current file. It prefers the line the diff was
// written for, then falls back to a unique match further down: applying two
// fixes from one Suggest can shift later line numbers, but the text a hunk
// removes must still be exactly the text on disk.
func hunkAt(src []string, h patchHunk, cursor int) (int, error) {
	want, offset := hunkOldLines(h)
	if offset < 0 {
		return 0, errors.New("malformed hunk body")
	}
	declared := h.oldStart - 1
	if h.oldCount == 0 {
		declared = h.oldStart
	}
	if declared >= cursor && matchesAt(src, declared, want) {
		return declared, nil
	}
	if len(want) == 0 {
		return declared, nil // a pure insertion has no text to look for
	}

	var hits []int
	for p := cursor; p+len(want) <= len(src); p++ {
		if matchesAt(src, p, want) {
			hits = append(hits, p)
		}
	}
	switch len(hits) {
	case 0:
		return 0, fmt.Errorf("line %d changed since the fix was suggested", h.oldStart+offset)
	case 1:
		return hits[0], nil
	default:
		return 0, fmt.Errorf("cannot place the hunk at line %d: %d matches", h.oldStart, len(hits))
	}
}

// hunkOldLines returns the hunk's context and removed lines plus the index of
// the first removed line, for error messages that point at the real culprit.
func hunkOldLines(h patchHunk) ([]string, int) {
	var (
		lines  []string
		offset = -1
	)
	for _, raw := range h.body {
		if raw == "" {
			return nil, -1
		}
		if raw[0] == '+' {
			continue
		}
		if raw[0] == '-' && offset < 0 {
			offset = len(lines)
		}
		lines = append(lines, raw[1:])
	}
	if offset < 0 {
		offset = 0
	}
	return lines, offset
}

func matchesAt(src []string, pos int, want []string) bool {
	if pos < 0 || pos+len(want) > len(src) {
		return false
	}
	for i, line := range want {
		if src[pos+i] != line {
			return false
		}
	}
	return true
}
