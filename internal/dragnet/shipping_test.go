package dragnet

import "testing"

func TestClassifyPath(t *testing.T) {
	cases := []struct {
		rel  string
		want PathClass
	}{
		// Client: a browser-side api/ helper is still client code.
		{"src/api/client.ts", ClassClient},
		{"src/api/server.ts", ClassClient},
		{"src/config.ts", ClassClient},
		{"src/locales/en.json", ClassClient},
		{"app/quote-form.tsx", ClassClient},
		{"src/components/Price.tsx", ClassClient},
		// Server: framework and root-level server conventions.
		{"api/main.go", ClassServer},
		{"cmd/sentinel/main.go", ClassServer},
		{"app/api/x/route.ts", ClassServer},
		{"src/app/api/x/route.ts", ClassServer},
		{"pages/api/quote.ts", ClassServer},
		{"src/routes/api/quote/+server.ts", ClassServer},
		{"src/routes/+page.server.ts", ClassServer},
		{"src/lib/server/pricing.ts", ClassServer},
		{"server/api/quote.ts", ClassServer},
		{"server/utils/prompt.ts", ClassServer},
		{"middleware.ts", ClassServer},
		{"netlify/functions/quote.ts", ClassServer},
		{"supabase/functions/quote/index.ts", ClassServer},
		{"functions/src/index.ts", ClassServer},
		{"backend/db.ts", ClassServer},
		{"lib/ui/Button.tsx", ClassClient},
		// Tooling.
		{"scripts/build.ts", ClassTooling},
		{"bin/release.js", ClassTooling},
		// Test, story, mock, fixture and type declaration.
		{"src/components/Price.stories.tsx", ClassTest},
		{"src/__mocks__/pricing.ts", ClassTest},
		{"src/lib/billing.test.ts", ClassTest},
		{"src/lib/billing.spec.ts", ClassTest},
		{"src/types/global.d.ts", ClassTest},
		{"tests/e2e/cart.ts", ClassTest},
		{"fixtures/quote.json", ClassTest},
		{"internal/dragnet/rules_test.go", ClassTest},
		// Docs and config.
		{"docs/guide.md", ClassDocs},
		{"README.md", ClassDocs},
		{"vite.config.ts", ClassConfig},
		{"tailwind.config.js", ClassConfig},
		{".eslintrc.cjs", ClassConfig},
		// Vendored third-party code.
		{"public/js/jquery.min.js", ClassVendored},
		{"static/bootstrap.bundle.min.js", ClassVendored},
		{"node_modules/left-pad/index.js", ClassVendored},
		{"vendor/github.com/x/y.go", ClassVendored},
		// Generated and build output.
		{"src/__generated__/schema.ts", ClassGenerated},
		{"src/routes/schema.generated.ts", ClassGenerated},
		{"dist/app.js", ClassGenerated},
		{"src/app.min.js", ClassGenerated},
		{".next/server/app.js", ClassGenerated},
	}
	for _, tc := range cases {
		t.Run(tc.rel, func(t *testing.T) {
			got := classifyPath(tc.rel)
			if got != tc.want {
				t.Errorf("classifyPath(%q) = %s, want %s", tc.rel, got, tc.want)
			}
			if got.ShipsToClient() != (tc.want == ClassClient) {
				t.Errorf("%s.ShipsToClient() = %v", got, got.ShipsToClient())
			}
		})
	}
}
