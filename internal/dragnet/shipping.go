package dragnet

import (
	"path"
	"regexp"
	"strings"
)

// PathClass is where a file's code runs. Logic, prompts and endpoints in an
// authored ClassClient file reach every copier; the other classes do not.
type PathClass int

const (
	ClassClient PathClass = iota
	ClassServer
	ClassTooling
	ClassTest
	ClassDocs
	ClassConfig
	ClassGenerated
	ClassVendored
)

// ShipsToClient reports whether the file is authored code a copier reads in
// the browser or desktop app.
func (c PathClass) ShipsToClient() bool { return c == ClassClient }

// String names the class for logs and evidence.
func (c PathClass) String() string {
	switch c {
	case ClassClient:
		return "client"
	case ClassServer:
		return "server"
	case ClassTooling:
		return "tooling"
	case ClassTest:
		return "test"
	case ClassDocs:
		return "docs"
	case ClassConfig:
		return "config"
	case ClassGenerated:
		return "generated"
	case ClassVendored:
		return "vendored"
	}
	return "unknown"
}

var (
	// vendoredMinRe matches well-known third-party minified bundles.
	vendoredMinRe = regexp.MustCompile(`(?i)^(jquery|angular|bootstrap|plotly|swagger-ui)([.-].*)?\.min\.js$`)
	// routeFileRe matches a Next.js app-router route handler.
	routeFileRe = regexp.MustCompile(`^route\.(ts|tsx|js|jsx|mjs|mts)$`)
	// middlewareRe matches a Next.js middleware, which runs on the server.
	middlewareRe = regexp.MustCompile(`^middleware\.(ts|js|mjs|mts)$`)

	serverLangExts = map[string]bool{".go": true, ".py": true, ".rb": true, ".php": true, ".java": true, ".kt": true, ".rs": true, ".cs": true, ".ex": true, ".exs": true}
	vendorDirs     = map[string]bool{"vendor": true, "node_modules": true, "third_party": true}
	// generatedDirs are unambiguous build or generated output at any depth.
	generatedDirs = map[string]bool{".next": true, ".svelte-kit": true, ".nuxt": true, ".output": true, "__generated__": true}
	// generatedRootDirs are build output only at the repo root, as isBuildOutput.
	generatedRootDirs = map[string]bool{"dist": true, "build": true, "out": true, "coverage": true}
	testDirs          = map[string]bool{"test": true, "tests": true, "__tests__": true, "__mocks__": true, "mocks": true, "fixture": true, "fixtures": true, "testdata": true, "e2e": true, "examples": true, "stories": true}
	serverDirs        = map[string]bool{"server": true, "backend": true}
)

// classifyPath says where the code at rel (slash-separated, relative to the
// scanned root) runs. It looks only at the path; it does not read the file.
func classifyPath(rel string) PathClass {
	rel = path.Clean(strings.ReplaceAll(rel, `\`, "/"))
	segs := strings.Split(rel, "/")
	dirs := segs[:len(segs)-1]
	base := segs[len(segs)-1]
	lower := strings.ToLower(base)
	ext := path.Ext(lower)

	switch {
	case anyDir(dirs, vendorDirs), vendoredMinRe.MatchString(base):
		return ClassVendored
	case anyDir(dirs, generatedDirs), len(dirs) > 0 && generatedRootDirs[dirs[0]],
		strings.Contains(lower, ".generated."), strings.Contains(lower, ".min."):
		return ClassGenerated
	case ext == ".md", ext == ".mdx", strings.HasPrefix(lower, "readme"), hasDir(dirs, "docs"):
		return ClassDocs
	case anyDir(dirs, testDirs), isTestBase(lower, ext):
		return ClassTest
	case strings.Contains(lower, ".config."), prefixAny(lower, ".eslintrc", ".prettierrc", ".babelrc", ".stylelintrc"):
		return ClassConfig
	case isToolingPath(rel), len(dirs) > 0 && dirs[0] == "scripts":
		return ClassTooling
	case serverLangExts[ext],
		routeFileRe.MatchString(base) && hasDir(dirs, "app"),
		middlewareRe.MatchString(base),
		strings.HasPrefix(lower, "+server."),
		strings.Contains(lower, ".server."),
		hasPair(dirs, "lib", "server"),
		hasPair(dirs, "pages", "api"),
		hasPair(dirs, "app", "api"),
		hasPair(dirs, "netlify", "functions"),
		hasPair(dirs, "supabase", "functions"),
		len(dirs) > 0 && (dirs[0] == "functions" || dirs[0] == "api" || dirs[0] == "cmd" || dirs[0] == "internal"),
		anyDir(dirs, serverDirs):
		return ClassServer
	}
	return ClassClient
}

// isTestBase reports whether a lowercased file name is a test, story, type
// declaration or test helper.
func isTestBase(lower, ext string) bool {
	return strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec.") ||
		strings.Contains(lower, ".stories.") || strings.HasSuffix(lower, ".d.ts") ||
		strings.HasSuffix(lower, "_test.go") || prefixAny(lower, "setuptests.") ||
		(ext == ".py" && (strings.HasPrefix(lower, "test_") || strings.HasSuffix(lower, "_test.py")))
}

func anyDir(dirs []string, set map[string]bool) bool {
	for _, d := range dirs {
		if set[d] {
			return true
		}
	}
	return false
}

func hasDir(dirs []string, name string) bool {
	for _, d := range dirs {
		if d == name {
			return true
		}
	}
	return false
}

// hasPair reports whether two directories sit next to each other, in order.
func hasPair(dirs []string, a, b string) bool {
	for i := 0; i+1 < len(dirs); i++ {
		if dirs[i] == a && dirs[i+1] == b {
			return true
		}
	}
	return false
}

func prefixAny(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
