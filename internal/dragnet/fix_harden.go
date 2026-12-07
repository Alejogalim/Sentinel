package dragnet

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// KindBuildHarden is the production build hardened in its config: no source maps,
// and console and debugger dropped from the bundle.
const KindBuildHarden = "build_harden"

// IsNoFix reports whether err means "nothing to fix here" (no autofix, or it is
// already applied) rather than a failure.
func IsNoFix(err error) bool { return errors.Is(err, errNoFix) }

var (
	viteSourcemapOnRe = regexp.MustCompile(`^(\s*sourcemap\s*:\s*)true\b`)
	viteEsbuildRe     = regexp.MustCompile(`(?m)^\s*esbuild\s*:`)
	viteBuildOpenRe   = regexp.MustCompile(`^(\s*)build\s*:\s*\{`)
	vitePluginsRe     = regexp.MustCompile(`^(\s*)plugins\s*:`)
)

// esbuildHarden is the one line HardenBuild inserts. The drop list applies to
// `vite build` only, so the dev server keeps its console.
const esbuildHarden = "esbuild: { drop: process.argv.includes('build') ? ['console', 'debugger'] : [], legalComments: 'none' },"

// HardenBuild turns the root's Vite config into a hardened production build:
// `sourcemap: true` becomes false, and an esbuild line that drops console and
// debugger goes in before the build block. It is idempotent: once both are in
// place the answer is errNoFix (see IsNoFix), which is how verify_fix knows it is closed.
func HardenBuild(root string) (Fix, error) {
	abs, err := fixRoot(root)
	if err != nil {
		return Fix{}, err
	}
	// The root's own config, whatever it says. findViteConfig only accepts a
	// config that still turns maps on, so after the first fix it would answer
	// "nothing to do" and the esbuild half would never be checked.
	rel, err := rootViteConfig(abs)
	if err != nil {
		return Fix{}, err
	}
	text, lines, nl, err := readLines(abs, rel)
	if err != nil {
		return Fix{}, err
	}

	out := make([]string, 0, len(lines)+1)
	changed := false
	for _, line := range lines {
		if viteSourcemapOnRe.MatchString(line) {
			line = viteSourcemapOnRe.ReplaceAllString(line, "${1}false")
			changed = true
		}
		out = append(out, line)
	}

	if !viteEsbuildRe.MatchString(text) {
		at, indent := anchorLine(out, viteBuildOpenRe)
		if at < 0 {
			at, indent = anchorLine(out, vitePluginsRe)
		}
		if at < 0 {
			return Fix{}, fmt.Errorf("%w: %s has no build or plugins block to anchor the esbuild setting", errNoFix, rel)
		}
		hardened := make([]string, 0, len(out)+1)
		hardened = append(hardened, out[:at]...)
		hardened = append(hardened, indent+esbuildHarden)
		hardened = append(hardened, out[at:]...)
		out = hardened
		changed = true
	}

	if !changed {
		return Fix{}, fmt.Errorf("%w: %s is already hardened", errNoFix, rel)
	}
	diff, files := buildPatch([]fileEdit{{path: rel, before: text, after: joinLines(out, nl)}})
	return Fix{
		FindingID: "HARDEN",
		Title:     "Harden the production build",
		Kind:      KindBuildHarden,
		Path:      rel,
		Diff:      diff,
		Files:     files,
	}, nil
}

// anchorLine finds the first line the pattern matches and returns its index and
// the indent captured from it, or -1 when no line matches.
func anchorLine(lines []string, re *regexp.Regexp) (int, string) {
	for i, line := range lines {
		if m := re.FindStringSubmatch(line); m != nil {
			return i, m[1]
		}
	}
	return -1, ""
}

// rootViteConfig names the Vite config sitting at the root of the scanned folder.
func rootViteConfig(abs string) (string, error) {
	for _, name := range viteConfigNames {
		st, err := os.Stat(filepath.Join(abs, name))
		if err == nil && st.Mode().IsRegular() {
			return name, nil
		}
	}
	return "", fmt.Errorf("%w: the folder has no vite config at its root", errNoFix)
}

// Config sourcemap settings that suggestSourcemap does not read. Each one is a
// single value on one line, which is all a substitution can safely change.
var (
	nextSourcemapRe  = regexp.MustCompile(`(productionBrowserSourceMaps\s*:\s*)true\b`)
	webpackDevtoolRe = regexp.MustCompile("(\\bdevtool\\s*:\\s*)(?:'[^']*'|\"[^\"]*\"|`[^`]*`|[^,\\s}]+)")
)

// suggestConfigSourcemap turns off production source maps in a Next or webpack
// config, on the line the finding names. Anything else is errNoFix.
func suggestConfigSourcemap(root string, f Finding) (Fix, error) {
	rel := locPath(f)
	if rel == "" {
		return Fix{}, fmt.Errorf("%w: sourcemap finding has no file", errNoFix)
	}
	if isGenerated(rel) {
		return Fix{}, fmt.Errorf("%w: %s is build output; fix the source it came from", errNoFix, rel)
	}
	var re *regexp.Regexp
	base := path.Base(rel)
	switch {
	case strings.HasPrefix(base, "next.config."):
		re = nextSourcemapRe
	case strings.HasPrefix(base, "webpack.config."):
		re = webpackDevtoolRe
	default:
		return Fix{}, fmt.Errorf("%w: %s is not a next or webpack config", errNoFix, rel)
	}

	text, lines, nl, err := readLines(root, rel)
	if err != nil {
		return Fix{}, err
	}
	idx := f.Location.Line - 1
	if idx < 0 || idx >= len(lines) {
		return Fix{}, fmt.Errorf("%w: %s no longer has line %d", errNoFix, rel, f.Location.Line)
	}
	line := re.ReplaceAllString(lines[idx], "${1}false")
	if line == lines[idx] {
		return Fix{}, fmt.Errorf("%w: %s:%d has no source map setting to turn off", errNoFix, rel, f.Location.Line)
	}
	after := append([]string(nil), lines...)
	after[idx] = line

	diff, files := buildPatch([]fileEdit{{path: rel, before: text, after: joinLines(after, nl)}})
	return Fix{
		FindingID: f.ID,
		Title:     "Stop shipping source maps",
		Kind:      KindSourcemap,
		Path:      rel,
		Diff:      diff,
		Files:     files,
	}, nil
}
