package dragnet

import (
	"encoding/base64"
	"sort"
	"strings"
	"testing"
)

func TestExposureRules(t *testing.T) {
	loc := func(line int) Location { return Location{File: "f", Line: line} }
	secret := "real" + strings.Repeat("Ab3", 6)
	openai := "sk-" + strings.Repeat("aB3dE", 6)
	inlineOK := base64.StdEncoding.EncodeToString([]byte(`{"version":3,"sources":["src/secret.ts"],"sourcesContent":["export const k = 1"],"mappings":"AAAA"}`))
	inlineNoContent := base64.StdEncoding.EncodeToString([]byte(`{"version":3,"sources":["src/a.ts"],"sourcesContent":[null],"mappings":"AAAA"}`))
	inlineNotMap := base64.StdEncoding.EncodeToString([]byte(`{"name":"pkg"}`))

	cases := []struct {
		name string
		rel  string
		kind ContentKind
		text string
		want []string // "severity/category", one per expected finding
		leak string   // raw value that must never appear in evidence
	}{
		// Public-prefixed secrets.
		{"public secret in env file", ".env.local", KindCode, "NEXT_PUBLIC_OPENAI_API_KEY=" + secret + "\n", []string{"high/secret"}, secret},
		{"public secret read in code", "src/config.ts", KindCode, "const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY", []string{"high/secret"}, ""},
		{"stripe publishable key is public by design", ".env", KindCode, "VITE_STRIPE_PUBLISHABLE_KEY=pk_" + secret, nil, ""},
		{"supabase anon key is public by design", ".env.local", KindCode, "NEXT_PUBLIC_SUPABASE_ANON_KEY=" + secret, nil, ""},
		{"sentry dsn is public by design", ".env", KindCode, "NEXT_PUBLIC_SENTRY_DSN=https://" + secret + "@o1.ingest.sentry.io/2", nil, ""},
		{"placeholder value in example file", ".env.example", KindCode, "NEXT_PUBLIC_OPENAI_API_KEY=your-api-key-here", nil, ""},
		{"template reference is not a value", ".env", KindCode, "VITE_OPENAI_SECRET=${OPENAI_API_KEY}", nil, ""},
		{"empty public variable", ".env", KindCode, "NEXT_PUBLIC_ADMIN_SECRET=", nil, ""},
		{"commented out assignment", ".env", KindCode, "# NEXT_PUBLIC_ADMIN_SECRET=" + secret, nil, secret},
		{"doc kind is skipped", "README.md", KindDoc, "NEXT_PUBLIC_OPENAI_API_KEY=" + secret, nil, ""},

		// Provider calls from browser code.
		{"browser llm client flag", "src/chat.tsx", KindCode, `const c = new OpenAI({ dangerouslyAllowBrowser: true })`, []string{"high/secret"}, ""},
		{"literal provider key in browser bundle", "src/chat.ts", KindCode,
			`fetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: "Bearer ` + openai + `" } })`,
			[]string{"critical/secret"}, openai},
		{"provider host without auth is not a key", "src/models.ts", KindCode, `fetch("https://api.openai.com/v1/models")`, nil, ""},

		// Electron.
		{"electron window with unsafe flags", "main.js", KindCode,
			`const w = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } })`,
			[]string{"high/debug_artifact", "high/debug_artifact"}, ""},
		{"electron window with safe defaults", "main.js", KindCode,
			`const w = new BrowserWindow({ webPreferences: { contextIsolation: true, sandbox: true } })`, nil, ""},
		{"unsafe flags outside electron", "config.js", KindCode, `export const opts = { nodeIntegration: true }`, nil, ""},
		{"electron flags in non script file", "main.go", KindCode, `w := BrowserWindow{nodeIntegration: true}`, nil, ""},

		// Tauri.
		{"tauri csp disabled", "src-tauri/tauri.conf.json", KindCode, `{"app":{"security":{"csp":null}}}`, []string{"medium/debug_artifact"}, ""},
		{"tauri v1 allowlist everything", "src-tauri/tauri.conf.json", KindCode, `{"tauri":{"allowlist":{"all":true}}}`, []string{"high/debug_artifact"}, ""},
		{"tauri v1 allowlist all false", "src-tauri/tauri.conf.json", KindCode, `{"tauri":{"allowlist":{"all":false}}}`, nil, ""},
		{"capability bare shell execute", "src-tauri/capabilities/default.json", KindCode,
			`{"permissions":["core:default","shell:allow-execute"]}`, []string{"high/debug_artifact"}, ""},
		{"capability scoped shell is not bare", "src-tauri/capabilities/default.json", KindCode,
			`{"permissions":[{"identifier":"shell:allow-execute","allow":[{"name":"ls"}]}]}`, nil, ""},
		{"capability home folder scope", "src-tauri/capabilities/fs.json", KindCode, `{"allow":[{"path":"$HOME/**"}]}`, []string{"high/debug_artifact"}, ""},
		{"capability app folder scope is fine", "src-tauri/capabilities/fs.json", KindCode, `{"allow":[{"path":"$APPDATA/notes/**"}]}`, nil, ""},
		{"capability on all windows", "src-tauri/capabilities/default.json", KindCode, `{"windows":["*"],"permissions":["core:default"]}`, []string{"medium/debug_artifact"}, ""},
		{"capability on named window", "src-tauri/capabilities/default.json", KindCode, `{"windows":["main"]}`, nil, ""},
		{"remote ipc on any origin", "src-tauri/capabilities/remote.json", KindCode, `{"remote":{"urls":["*"]}}`, []string{"high/debug_artifact"}, ""},
		{"remote ipc on pinned origin", "src-tauri/capabilities/remote.json", KindCode, `{"remote":{"urls":["https://app.example.com/*"]}}`, nil, ""},

		// Hidden routes.
		{"hidden admin route", "src/router.ts", KindCode, `const r = ["/admin/users", "/api/v1/items"]`, []string{"medium/endpoint_map"}, ""},
		{"internal double underscore route", "src/router.ts", KindCode, `const r = "/__internal_jobs"`, []string{"low/endpoint_map"}, ""},
		{"admin nested under api is not hidden", "src/router.ts", KindCode, `const r = "/api/admin/users"`, nil, ""},
		{"similar word is not a segment", "src/router.ts", KindCode, `const r = "/administrators"`, nil, ""},

		// Source maps.
		{"inline map with original source", "dist/app.js", KindCode, "//# sourceMappingURL=data:application/json;charset=utf-8;base64," + inlineOK, []string{"high/sourcemap"}, ""},
		{"inline map without original source", "dist/app.js", KindCode, "//# sourceMappingURL=data:application/json;base64," + inlineNoContent, []string{"medium/sourcemap"}, ""},
		{"inline data that is not a source map", "dist/app.js", KindCode, "//# sourceMappingURL=data:application/json;base64," + inlineNotMap, nil, ""},
		{"external map link is not inline", "dist/app.js", KindCode, "//# sourceMappingURL=app.js.map", nil, ""},
		{"eval webpack source urls", "dist/app.js", KindCode, `eval("x")//# sourceURL=webpack-internal:///./src/a.js`, []string{"high/sourcemap"}, ""},

		// GraphQL introspection.
		{"introspection query shipped", "src/gql.ts", KindCode, `const q = "{ __schema { types { name } } }"`, []string{"low/endpoint_map"}, ""},
		{"schema identifier is not introspection", "src/gql.ts", KindCode, `const schemaName = "__schema_v2"`, nil, ""},

		// Hidden Unicode.
		{"bidi override in code", "src/app.ts", KindCode, "const role = \"user\"\u202e; // hidden", []string{"high/debug_artifact"}, ""},
		{"unicode tag characters", "src/app.ts", KindCode, "const a = 1\U000E0041", []string{"high/debug_artifact"}, ""},
		{"zero width space", "src/app.ts", KindCode, "const a\u200b = 1", []string{"medium/debug_artifact"}, ""},
		{"bom at file start", "src/app.ts", KindCode, "\uFEFFconst a = 1", nil, ""},
		{"zwj between emoji", "src/app.ts", KindCode, "const s = \"\U0001F468\u200d\U0001F469\"", nil, ""},
		{"bidi in locale file", "src/locales/fr.ts", KindCode, "export const t = \"a\u202eb\"", nil, ""},
		{"zero width in json", "data/app.json", KindCode, "{\"a\u200b\":1}", nil, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := exposureFindings(tc.rel, tc.text, tc.kind, loc)
			var keys []string
			for _, f := range got {
				keys = append(keys, string(f.Severity)+"/"+string(f.Category))
				if f.Autofix {
					t.Errorf("autofix must be false, got true for %q", f.Evidence)
				}
				if tc.leak != "" && strings.Contains(f.Evidence, tc.leak) {
					t.Errorf("evidence leaks raw value: %q", f.Evidence)
				}
			}
			want := append([]string(nil), tc.want...)
			sort.Strings(keys)
			sort.Strings(want)
			if strings.Join(keys, ",") != strings.Join(want, ",") {
				t.Errorf("findings = %v, want %v", keys, want)
			}
		})
	}
}
