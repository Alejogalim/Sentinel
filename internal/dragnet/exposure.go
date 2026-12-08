package dragnet

import (
	"encoding/base64"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// exposureFindings runs the exposure rules over one file. Provider key literals
// belong to the secret rules; these rules cover what a bundle or config hands
// out: public-prefixed secrets, provider calls made from the browser, debug
// switches, hidden routes, inline source maps and hidden Unicode. The caller
// skips server paths before calling; rel is used for file kind and context.
func exposureFindings(rel, text string, kind ContentKind, loc func(line int) Location) []Finding {
	if kind == KindDoc || text == "" {
		return nil
	}
	var out []Finding
	out = append(out, expPublicEnvFindings(rel, text, loc)...)
	out = append(out, expLLMBrowserFindings(text, loc)...)
	out = append(out, expHiddenRouteFindings(text, loc)...)
	out = append(out, expSourceMapFindings(text, loc)...)
	out = append(out, expIntrospectionFindings(text, loc)...)
	out = append(out, expHiddenUnicodeFindings(rel, text, loc)...)
	if expIsElectronFile(rel) && strings.Contains(text, "BrowserWindow") {
		out = append(out, expRuleFindings(text, expElectronRules, loc)...)
	}
	if conf, ok := expTauriFile(rel); ok {
		out = append(out, expRuleFindings(text, expTauriRules, loc)...)
		if conf {
			out = append(out, expRuleFindings(text, expTauriConfRules, loc)...)
			if strings.Contains(text, "allowlist") {
				out = append(out, expRuleFindings(text, expTauriV1Rules, loc)...)
			}
		}
	}
	return out
}

// expRule is one literal config switch and its finding text.
type expRule struct {
	id  string
	re  *regexp.Regexp
	sev Severity
	why string
	fix string
}

// Public-prefixed variables. The prefix is what makes a bundler ship the value.
var (
	expPublicEnvRe = regexp.MustCompile(`\b(?:VITE|NEXT_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY|EXPO_PUBLIC|VUE_APP|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|SERVICE_?ROLE|SERVICE_?KEY|OPENAI|ANTHROPIC|GEMINI|OPENROUTER|GROQ|STRIPE_?SK|CLIENT_SECRET|DATABASE|WEBHOOK|MASTER|ADMIN)[A-Z0-9_]*\b`)
	expPublicKeyRe = regexp.MustCompile(`\b(?:VITE|NEXT_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY|EXPO_PUBLIC|VUE_APP|PUBLIC)_[A-Z0-9_]*KEY\b`)
	expEnvAssignRe = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$`)
	// expPlaceholderRe matches template values, not keys. The "example" suffix
	// catches EXAMPLE-style values.
	expPlaceholderRe = regexp.MustCompile(`(?i)^(?:your|example|changeme|change[_-]me|replace|placeholder|insert|todo|\$|<|\{\{|process\.env|import\.meta)|example$`)
)

// expPublicEnvExcluded names public-by-design values that look like secrets.
var expPublicEnvExcluded = []string{"PUBLISHABLE", "ANON", "SITE_KEY", "PUBLIC_KEY", "CLIENT_ID", "DSN", "APP_ID", "MEASUREMENT", "PROJECT_ID"}

func expPublicEnvFindings(rel, text string, loc func(line int) Location) []Finding {
	if !expHasAny(text, "PUBLIC_", "VITE_", "REACT_APP_", "GATSBY_", "VUE_APP_") {
		return nil
	}
	envFile := expIsEnvFile(rel)
	seen := map[string]bool{}
	var out []Finding
	for _, m := range expPublicEnvRe.FindAllStringIndex(text, -1) {
		name := text[m[0]:m[1]]
		if seen[name] || expExcludedName(name) {
			continue
		}
		how := "referenced in client code"
		if envFile {
			start, end := expLineBounds(text, m[0])
			line := text[start:end]
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			a := expEnvAssignRe.FindStringSubmatch(line)
			if a == nil || a[1] != name || expIsPlaceholder(strings.Trim(a[2], "\"'")) {
				continue
			}
			how = "set to a real value in " + filepath.Base(rel)
		}
		seen[name] = true
		out = append(out, Finding{
			Severity: High,
			Category: CatSecret,
			Location: loc(expLine(text, m[0])),
			Evidence: redactEvidence(name + " " + how),
			Why:      "Vite, Next and similar builds copy every variable with this prefix into the client bundle, so its value is public.",
			Fix:      "Drop the public prefix, read the value only on the server, and rotate it if a release already shipped it.",
			Autofix:  false,
		})
	}
	return out
}

// Provider calls made from browser code. Server paths are skipped by the caller.
var (
	expDangerBrowserRe = regexp.MustCompile(`\bdangerouslyAllowBrowser\s*:\s*true\b`)
	expProviderHostRe  = regexp.MustCompile(`https?://(?:api\.(?:openai|anthropic|groq|mistral|cohere)\.com|generativelanguage\.googleapis\.com|openrouter\.ai/api)`)
	expAuthMarkerRe    = regexp.MustCompile(`(?i)\bauthorization\b|x-api-key|[?&]key=`)
	expLiteralKeyRe    = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|gsk_[A-Za-z0-9]{40,})`)
)

func expLLMBrowserFindings(text string, loc func(line int) Location) []Finding {
	if !expHasAny(text, "dangerouslyAllowBrowser", "://") {
		return nil
	}
	at, trigger := -1, ""
	if m := expDangerBrowserRe.FindStringIndex(text); m != nil {
		at, trigger = m[0], "dangerouslyAllowBrowser: true"
	} else if m := expProviderHostRe.FindStringIndex(text); m != nil && expAuthMarkerRe.MatchString(text) {
		at, trigger = m[0], text[m[0]:m[1]]+" call with auth"
	}
	if at < 0 {
		return nil
	}
	sev := High
	why := "Browser code calls the AI provider directly, so any key the page uses is readable by every visitor."
	if expHasLiteralKey(text) || expHasPublicKeyRef(text) {
		sev = Critical
		trigger += "; key in file"
		why = "The provider key is in the browser bundle, so every visitor can read it and spend your quota."
	}
	return []Finding{{
		Severity: sev,
		Category: CatSecret,
		Location: loc(expLine(text, at)),
		Evidence: redactEvidence(trigger),
		Why:      why,
		Fix:      "Call the provider from a server route that holds the key in server env; the browser calls only your route.",
		Autofix:  false,
	}}
}

func expHasLiteralKey(text string) bool {
	if !expHasAny(text, "sk-", "AIza", "gsk_") {
		return false
	}
	for _, m := range expLiteralKeyRe.FindAllString(text, -1) {
		if strings.ContainsAny(m, "0123456789") {
			return true
		}
	}
	return false
}

func expHasPublicKeyRef(text string) bool {
	if !strings.Contains(text, "KEY") {
		return false
	}
	for _, m := range expPublicKeyRe.FindAllString(text, -1) {
		if !expExcludedName(m) {
			return true
		}
	}
	return false
}

// Hidden routes. Only the first path segment counts, so /api routes stay with
// the endpoint rule; a segment must match exactly, not as a substring.
var (
	expRouteRe       = regexp.MustCompile(`["'\x60](/[A-Za-z0-9_./{}:%~-]{1,200})["'\x60]`)
	expRouteKeywords = []string{"/admin", "/internal", "/debug", "/staging", "/backoffice", "/actuator", "/swagger", "/api-docs", "/__"}
	expRouteWords    = map[string]bool{"admin": true, "internal": true, "debug": true, "staging": true, "backoffice": true, "actuator": true, "swagger": true, "api-docs": true}
	expRouteMedium   = map[string]bool{"admin": true, "internal": true, "debug": true, "actuator": true}
)

func expHiddenRouteFindings(text string, loc func(line int) Location) []Finding {
	if !expHasAny(text, expRouteKeywords...) {
		return nil
	}
	seen := map[string]bool{}
	var routes []string
	sev := Low
	first := -1
	for _, m := range expRouteRe.FindAllStringSubmatchIndex(text, -1) {
		route := text[m[2]:m[3]]
		segs := strings.Split(strings.ToLower(route[1:]), "/")
		head := segs[0]
		hidden := expRouteWords[head] || (strings.HasPrefix(head, "__") && len(head) > 2)
		if !hidden || seen[route] {
			continue
		}
		seen[route] = true
		if first < 0 {
			first = m[0]
		}
		routes = append(routes, route)
		for _, s := range segs {
			if expRouteMedium[s] {
				sev = Medium
			}
		}
	}
	if len(routes) == 0 {
		return nil
	}
	return []Finding{{
		Severity: sev,
		Category: CatEndpoints,
		Location: loc(expLine(text, first)),
		Evidence: redactEvidence(strings.Join(routes, " ")),
		Why:      "No link points at these routes, but the bundle names them, so anyone who reads it can find them.",
		Fix:      "Check that each route enforces the user's role on the server, and strip debug and staging routes from production builds.",
		Autofix:  false,
	}}
}

// Source maps. A data: map is decoded and validated; the eval devtool embeds
// module source as strings with a webpack sourceURL.
var (
	expInlineMapRe = regexp.MustCompile(`sourceMappingURL=data:application/json[^,\s]*;base64,([A-Za-z0-9+/=_-]+)`)
	expEvalMapRe   = regexp.MustCompile(`sourceURL=webpack(?:-internal)?://`)
)

func expSourceMapFindings(text string, loc func(line int) Location) []Finding {
	var out []Finding
	if strings.Contains(text, "sourceMappingURL=data:") {
		if m := expInlineMapRe.FindStringSubmatchIndex(text); m != nil {
			if raw, ok := expDecodeBase64(text[m[2]:m[3]]); ok {
				if valid, embedded, n := validSourceMapBody(raw); valid {
					sev, ev := Medium, fmt.Sprintf("inline source map lists %d original files", n)
					if embedded > 0 {
						sev, ev = High, fmt.Sprintf("inline source map embeds the original source of %d of %d files", embedded, n)
					}
					out = append(out, Finding{
						Severity: sev,
						Category: CatSourcemap,
						Rule:     "sourcemap.inline",
						Location: loc(expLine(text, m[0])),
						Evidence: redactEvidence(ev),
						Why:      "The source map travels inside the bundle and shows your original file layout" + expContentNote(embedded > 0) + ".",
						Fix:      "Turn off source maps in production builds, or upload them only to your error tracker.",
						Autofix:  false,
					})
				}
			}
		}
	}
	if strings.Contains(text, "sourceURL=webpack") {
		if m := expEvalMapRe.FindStringIndex(text); m != nil {
			n := len(expEvalMapRe.FindAllStringIndex(text, -1))
			out = append(out, Finding{
				Severity: High,
				Category: CatSourcemap,
				Location: loc(expLine(text, m[0])),
				Evidence: redactEvidence(fmt.Sprintf("webpack eval source maps in %d modules", n)),
				Why:      "Eval source maps carry each module's original source as strings inside the bundle.",
				Fix:      "Build production with a non-eval devtool, or with none.",
				Autofix:  false,
			})
		}
	}
	return out
}

func expContentNote(content bool) string {
	if content {
		return ", and includes the original source"
	}
	return ""
}

func expDecodeBase64(s string) ([]byte, bool) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	return b, err == nil
}

// GraphQL introspection queries shipped in the bundle.
var expIntrospectRe = regexp.MustCompile(`\b__schema\s*\{|\bIntrospectionQuery\b`)

func expIntrospectionFindings(text string, loc func(line int) Location) []Finding {
	if !expHasAny(text, "__schema", "IntrospectionQuery") {
		return nil
	}
	m := expIntrospectRe.FindStringIndex(text)
	if m == nil {
		return nil
	}
	return []Finding{{
		Severity: Low,
		Category: CatEndpoints,
		Location: loc(expLine(text, m[0])),
		Evidence: redactEvidence(text[m[0]:m[1]]),
		Why:      "The bundle carries a GraphQL introspection query, so anyone can pull the full API schema with one request.",
		Fix:      "Turn introspection off in production, or accept that the schema is public.",
		Autofix:  false,
	}}
}

// Hidden Unicode in shipped code: bidi overrides and tag characters are High,
// zero-width characters Medium. A BOM at the start and a zero-width joiner
// between non-ASCII runes (emoji, Indic scripts) are legitimate.
func expHiddenUnicodeFindings(rel, text string, loc func(line int) Location) []Finding {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".json", ".po":
		return nil
	}
	if expIsLocalePath(rel) {
		return nil
	}
	var (
		line, bidiN, zeroN = 1, 0, 0
		bidiR, zeroR       rune
		bidiLine, zeroLine int
		prev               rune
	)
	for i, r := range text {
		if r == '\n' {
			line++
		}
		if r >= 0x80 {
			switch {
			case expBidiOrTag(r):
				if bidiN == 0 {
					bidiR, bidiLine = r, line
				}
				bidiN++
			case expZeroWidth(r) && !expZeroWidthOK(text, i, r, prev):
				if zeroN == 0 {
					zeroR, zeroLine = r, line
				}
				zeroN++
			}
		}
		prev = r
	}
	var out []Finding
	if bidiN > 0 {
		out = append(out, Finding{
			Severity: High,
			Category: CatDebug,
			Rule:     "unicode.bidi",
			Location: loc(bidiLine),
			Evidence: redactEvidence(fmt.Sprintf("U+%04X at line %d (%d in file)", bidiR, bidiLine, bidiN)),
			Why:      "Bidi and tag characters can make code read differently from how it runs, and hidden text can steer an AI reviewer.",
			Fix:      "Strip the invisible characters; they have no place in shipped code.",
			Autofix:  false,
		})
	}
	if zeroN > 0 {
		out = append(out, Finding{
			Severity: Medium,
			Category: CatDebug,
			Rule:     "unicode.zero-width",
			Location: loc(zeroLine),
			Evidence: redactEvidence(fmt.Sprintf("U+%04X at line %d (%d in file)", zeroR, zeroLine, zeroN)),
			Why:      "Zero-width characters are invisible in review and can hide text or change identifiers.",
			Fix:      "Strip them from the source.",
			Autofix:  false,
		})
	}
	return out
}

func expBidiOrTag(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F)
}

func expZeroWidth(r rune) bool {
	return r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF
}

// expZeroWidthOK reports whether the zero-width rune at byte offset i is a BOM
// at the start of the file or a joiner between two non-ASCII runes.
func expZeroWidthOK(text string, i int, r, prev rune) bool {
	if r == 0xFEFF && i == 0 {
		return true
	}
	if r == 0x200D && prev >= 0x80 {
		next, _ := utf8.DecodeRuneInString(text[i+utf8.RuneLen(r):])
		return next >= 0x80
	}
	return false
}

func expIsLocalePath(rel string) bool {
	for _, seg := range strings.Split(strings.ToLower(filepath.ToSlash(rel)), "/") {
		switch seg {
		case "locale", "locales", "i18n", "l10n", "translations", "lang", "languages":
			return true
		}
	}
	return false
}

// Electron and Tauri configuration. Config literals are reported once each.
var expElectronRules = []expRule{
	{"electron.node-integration", regexp.MustCompile(`\bnodeIntegration\s*:\s*true\b`), High,
		"Node APIs reach every page, so one injected script can run commands on the user's machine.",
		"Set nodeIntegration to false and expose the few calls the UI needs through a preload script."},
	{"electron.context-isolation", regexp.MustCompile(`\bcontextIsolation\s*:\s*false\b`), High,
		"Page scripts share globals with the preload, so a hostile page can reach privileged calls.",
		"Set contextIsolation to true and bridge with contextBridge."},
	{"electron.web-security", regexp.MustCompile(`\bwebSecurity\s*:\s*false\b`), High,
		"Same-origin checks are off, so remote content can read local files and other sites' data.",
		"Remove webSecurity: false and load only the app's own origin."},
	{"electron.sandbox", regexp.MustCompile(`\bsandbox\s*:\s*false\b`), Medium,
		"The renderer runs outside the OS sandbox, so a renderer bug reaches the whole user session.",
		"Set sandbox to true unless a preload truly needs Node."},
	{"electron.insecure-content", regexp.MustCompile(`\ballowRunningInsecureContent\s*:\s*true\b`), Medium,
		"Plain-HTTP scripts can run inside the secure app window.",
		"Remove the flag and load every script over HTTPS."},
	{"electron.remote-module", regexp.MustCompile(`\benableRemoteModule\s*:\s*true\b`), Medium,
		"Renderers can reach main-process objects through the remote module.",
		"Keep it off and move those calls behind IPC handlers in the main process."},
	{"electron.webview-tag", regexp.MustCompile(`\bwebviewTag\s*:\s*true\b`), Low,
		"The webview tag lets the page embed other pages with their own privileges.",
		"Turn it off unless the app needs embedded web content."},
}

var expTauriRules = []expRule{
	{"tauri.capability-wildcard", regexp.MustCompile(`"windows"\s*:\s*\[\s*"\*"\s*\]`), Medium,
		"Every window gets this capability, including any page that loads into one.",
		"List the window labels that need each capability instead of \"*\"."},
	{"tauri.shell-unscoped", regexp.MustCompile(`[\[,]\s*"shell:allow-(?:execute|spawn)"\s*[,\]]`), High,
		"Shell execution with no scope lets the app run any command the user can run.",
		"Give the permission a scope object that names the exact commands it may run."},
	{"tauri.fs-scope-wide", regexp.MustCompile(`"path"\s*:\s*"(?:\*\*|\$HOME/\*\*)"`), High,
		"The file scope covers the whole disk or home folder, so any page can read or write it.",
		"Narrow the path to the folders the app really uses."},
	{"tauri.remote-ipc-wildcard", regexp.MustCompile(`(?s)"remote"\s*:\s*\{[^{}]*"urls"\s*:\s*\[\s*"\*"\s*\]`), High,
		"Remote pages get the app's IPC commands on every site.",
		"List the exact origins that may use IPC."},
}

var expTauriConfRules = []expRule{
	{"tauri.csp-null", regexp.MustCompile(`"csp"\s*:\s*null`), Medium,
		"With no CSP, injected script runs freely in the app window.",
		"Set a strict Content-Security-Policy in the app security config."},
}

var expTauriV1Rules = []expRule{
	{"tauri.v1-all-apis", regexp.MustCompile(`"all"\s*:\s*true`), High,
		"Every built-in API is enabled, including shell and file access.",
		"Turn on only the APIs the UI uses."},
}

func expRuleFindings(text string, rules []expRule, loc func(line int) Location) []Finding {
	var out []Finding
	for _, r := range rules {
		m := r.re.FindStringIndex(text)
		if m == nil {
			continue
		}
		out = append(out, Finding{
			Severity: r.sev,
			Category: CatDebug,
			Rule:     r.id,
			Location: loc(expLine(text, m[0])),
			Evidence: redactEvidence(text[m[0]:m[1]]),
			Why:      r.why,
			Fix:      r.fix,
			Autofix:  false,
		})
	}
	return out
}

// Electron rules apply only to script files that build a BrowserWindow.
var expElectronEXT = map[string]bool{".js": true, ".ts": true, ".jsx": true, ".tsx": true, ".mjs": true, ".cjs": true}

func expIsElectronFile(rel string) bool {
	return expElectronEXT[strings.ToLower(filepath.Ext(rel))]
}

// expTauriFile reports whether rel is a Tauri config. conf is true for
// tauri.conf.json, false for a capability file.
func expTauriFile(rel string) (conf, ok bool) {
	if filepath.Base(rel) == "tauri.conf.json" {
		return true, true
	}
	if strings.Contains(filepath.ToSlash(rel), "src-tauri/capabilities/") && strings.EqualFold(filepath.Ext(rel), ".json") {
		return false, true
	}
	return false, false
}

func expIsEnvFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env")
}

func expExcludedName(name string) bool {
	for _, w := range expPublicEnvExcluded {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// expIsPlaceholder reports a value with no secret in it: empty, a template
// reference, or a filler such as "your-key-here" or "xxxx".
func expIsPlaceholder(v string) bool {
	return v == "" || strings.Trim(v, "xX*-_.") == "" || expPlaceholderRe.MatchString(v)
}

func expHasAny(text string, keys ...string) bool {
	for _, k := range keys {
		if strings.Contains(text, k) {
			return true
		}
	}
	return false
}

// expLine is the 1-based line of byte offset at.
func expLine(text string, at int) int {
	return strings.Count(text[:at], "\n") + 1
}

// expLineBounds returns the byte range of the line that holds offset at.
func expLineBounds(text string, at int) (int, int) {
	start := strings.LastIndexByte(text[:at], '\n') + 1
	end := strings.IndexByte(text[at:], '\n')
	if end < 0 {
		return start, len(text)
	}
	return start, at + end
}
