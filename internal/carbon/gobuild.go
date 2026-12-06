package carbon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// GoOpts selects what to build and how often.
type GoOpts struct {
	Pkg    string // package path, e.g. ./cmd/sentinel-perimeter
	Target string // result label; defaults to the last element of Pkg
	Out    string // keep binaries here; empty means a temp dir, removed after measuring
	Runs   int    // 1 is enough: Go builds are deterministic
}

// goVariants are measured for every run, in this order.
var goVariants = []string{"plain", "hardened"}

// plainLDFlags makes "plain" a normal release build: no symbol table, no DWARF.
const plainLDFlags = "-s -w"

// RunGo builds the package plain (`go build -trimpath -ldflags="-s -w"`) and
// hardened (`garble -literals -tiny build -trimpath`), measures what a reverse
// engineer recovers from each binary, and returns the logs. It does not write
// them; call WriteLogs for that.
//
// Names and string literals are counted only if a deps-only baseline build (the
// same non-module imports, plain, stripped) does not already contain them, so
// the numbers describe the module's own code rather than its dependencies.
func RunGo(ctx context.Context, repoRoot string, o GoOpts) ([]RunLog, error) {
	if err := validatePkg(o.Pkg); err != nil {
		return nil, err
	}
	if o.Runs <= 0 {
		o.Runs = 1
	}
	if o.Target == "" {
		o.Target = targetName(o.Pkg)
	}

	outDir := o.Out
	cleanup := func() {}
	if outDir == "" {
		tmp, err := os.MkdirTemp("", "carbon-go-*")
		if err != nil {
			return nil, fmt.Errorf("carbon: temp dir: %w", err)
		}
		outDir, cleanup = tmp, func() { os.RemoveAll(tmp) }
	} else {
		if !filepath.IsAbs(outDir) {
			outDir = filepath.Join(repoRoot, outDir)
		}
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return nil, fmt.Errorf("carbon: output dir %s: %w", outDir, err)
		}
	}
	defer cleanup()

	names, strs, deps, err := sourceInventory(ctx, repoRoot, o.Pkg)
	if err != nil {
		return nil, err
	}
	baseline, err := buildBaseline(ctx, repoRoot, deps)
	if err != nil {
		return nil, err
	}
	names, strs, excluded := excludeBaseline(names, strs, baseline)

	versions := map[string]string{
		"go":     toolVersion(ctx, repoRoot, "go", "version"),
		"garble": toolVersion(ctx, repoRoot, "garble", "version"),
	}

	// Warm the cache untimed so BuildSeconds reflects the build, not a cold cache.
	// Errors surface in the measured builds below.
	warm := filepath.Join(outDir, ".warm")
	_ = runBuild(ctx, repoRoot, "go build", []string{"build", "-trimpath", "-ldflags=" + plainLDFlags, "-o", warm, "--", o.Pkg})
	os.Remove(warm)

	var logs []RunLog
	var failures []string
	for n := 1; n <= o.Runs; n++ {
		for _, variant := range goVariants {
			l := RunLog{
				V:       2,
				Kind:    "go",
				Target:  o.Target,
				Variant: variant,
				N:       n,
				Started: time.Now().UTC(),
			}
			bin := filepath.Join(outDir, fmt.Sprintf("%s-%s-%d", safeName(o.Target), variant, n))
			var toolName string
			var args []string
			// go build takes "--" before the package; garble does not, so the
			// hardened invocation passes the validated path directly.
			if variant == "hardened" {
				toolName = "garble"
				args = []string{"-literals", "-tiny", "build", "-trimpath", "-o", bin, o.Pkg}
			} else {
				toolName = "go build"
				args = []string{"build", "-trimpath", "-ldflags=" + plainLDFlags, "-o", bin, "--", o.Pkg}
			}
			l.Tool = Tool{Name: toolName, Version: versions[key(toolName)], Args: loggedArgs(toolName, o.Pkg)}

			buildStart := time.Now()
			if err := runBuild(ctx, repoRoot, toolName, args); err != nil {
				l.Finished = time.Now().UTC()
				l.Error = err.Error()
				failures = append(failures, fmt.Sprintf("%s/%s: %v", variant, o.Target, err))
				logs = append(logs, l)
				continue
			}
			buildSeconds := time.Since(buildStart).Seconds()

			m, err := measureBinary(ctx, bin, names, strs)
			l.Finished = time.Now().UTC()
			if err != nil {
				l.Error = err.Error()
				failures = append(failures, fmt.Sprintf("%s/%s: %v", variant, o.Target, err))
				logs = append(logs, l)
				continue
			}
			m.BuildSeconds = buildSeconds
			m.BaselineExcluded = excluded
			l.Go = &m
			logs = append(logs, l)
		}
	}

	if len(failures) == len(logs) && len(logs) > 0 {
		return logs, fmt.Errorf("carbon: no %s variant built: %s", o.Target, strings.Join(failures, "; "))
	}
	return logs, nil
}

// loggedArgs is the tool invocation as stored in a log: the output path is
// normalised to <out> so logs from different runs are comparable.
func loggedArgs(tool, pkg string) []string {
	if tool == "garble" {
		return []string{"-literals", "-tiny", "build", "-trimpath", "-o", "<out>", pkg}
	}
	return []string{"build", "-trimpath", "-ldflags=" + plainLDFlags, "-o", "<out>", "--", pkg}
}

func key(tool string) string {
	if tool == "garble" {
		return "garble"
	}
	return "go"
}

func targetName(pkg string) string {
	p := strings.TrimSuffix(strings.TrimSpace(pkg), "/")
	if p == "" {
		return "package"
	}
	return path.Base(p)
}

// validatePkg keeps user input out of argument position: a relative path with
// no leading dash, no parent traversal, and only characters a package path needs.
func validatePkg(pkg string) error {
	if !strings.HasPrefix(pkg, "./") {
		return fmt.Errorf("carbon: package %q must start with ./", pkg)
	}
	if strings.Contains(pkg, "..") {
		return fmt.Errorf("carbon: package %q must not contain ..", pkg)
	}
	for _, r := range pkg {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '/', r == '-', r == '_':
		default:
			return fmt.Errorf("carbon: package %q has invalid character %q", pkg, r)
		}
	}
	return nil
}

func runBuild(ctx context.Context, dir, tool string, args []string) error {
	name := "go"
	if tool == "garble" {
		name = "garble"
	}
	_, err := runCmd(ctx, dir, name, args...)
	return err
}

func toolVersion(ctx context.Context, dir, name string, args ...string) string {
	out, err := runCmd(ctx, dir, name, args...)
	if err != nil {
		return ""
	}
	first := strings.TrimSpace(strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0])
	fields := strings.Fields(first)
	if len(fields) >= 3 && fields[0] == "go" && fields[1] == "version" {
		return fields[2] // go1.27.4
	}
	if len(fields) >= 2 {
		return fields[len(fields)-1] // v0.18.0
	}
	return first
}

func runCmd(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return out, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
	}
	return out, nil
}

// measureBinary records size, symbol count, and how many of the module's own
// names and string literals survive in the binary.
func measureBinary(ctx context.Context, bin string, names, strs []string) (GoMetrics, error) {
	info, err := os.Stat(bin)
	if err != nil {
		return GoMetrics{}, err
	}
	m := GoMetrics{
		SizeBytes:     info.Size(),
		SourceNames:   len(names),
		SourceStrings: len(strs),
		Symbols:       countSymbols(ctx, bin),
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		return m, err
	}
	s := string(data)
	for _, name := range names {
		if strings.Index(s, name) >= 0 {
			m.NamesRecovered++
		}
	}
	for _, str := range strs {
		if strings.Index(s, str) >= 0 {
			m.StringsRecovered++
		}
	}
	return m, nil
}

// countSymbols is `go tool nm <bin> | wc -l`; a stripped binary yields 0.
func countSymbols(ctx context.Context, bin string) int {
	out, err := runCmd(ctx, "", "go", "tool", "nm", bin)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// sourceInventory collects, from the module's own packages reachable by pkg,
// the top-level func/method/type names (>= 6 chars) and the distinct string
// literals (>= 6 chars, no struct tags, no pure format strings), plus the
// non-module import paths the package depends on (the baseline's imports).
func sourceInventory(ctx context.Context, repoRoot, pkg string) (names, strs, deps []string, err error) {
	mod := modulePath(ctx, repoRoot)
	out, err := runCmd(ctx, repoRoot, "go", "list", "-deps", "-json", "--", pkg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("carbon: list deps of %s: %w", pkg, err)
	}
	var files []string
	depSet := make(map[string]struct{})
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p listedPackage
		if derr := dec.Decode(&p); derr == io.EOF {
			break
		} else if derr != nil {
			return nil, nil, nil, fmt.Errorf("carbon: decode go list: %w", derr)
		}
		if p.Module == nil || p.Module.Path != mod {
			if importableDep(p.ImportPath) {
				depSet[p.ImportPath] = struct{}{}
			}
			continue
		}
		for _, f := range p.GoFiles {
			files = append(files, filepath.Join(p.Dir, f))
		}
		for _, f := range p.CgoFiles {
			files = append(files, filepath.Join(p.Dir, f))
		}
	}
	sort.Strings(files)

	nameSet := make(map[string]struct{})
	strSet := make(map[string]struct{})
	fset := token.NewFileSet()
	for _, file := range files {
		f, perr := parser.ParseFile(fset, file, nil, 0)
		if perr != nil {
			continue
		}
		collectNames(f, nameSet)
		collectStrings(f, strSet)
	}
	return sortedKeys(nameSet), sortedKeys(strSet), sortedKeys(depSet), nil
}

// importableDep reports whether a dependency path can be blank-imported from
// the module: Go forbids importing another tree's internal packages and the
// vendor/ prefix, and their code arrives transitively through public parents.
func importableDep(importPath string) bool {
	if importPath == "" || importPath == "C" || strings.HasPrefix(importPath, "vendor/") {
		return false
	}
	for _, elem := range strings.Split(importPath, "/") {
		if elem == "internal" {
			return false
		}
	}
	return true
}

type listedPackage struct {
	Dir        string
	ImportPath string
	GoFiles    []string
	CgoFiles   []string
	Module     *struct{ Path string }
}

func modulePath(ctx context.Context, repoRoot string) string {
	if out, err := runCmd(ctx, repoRoot, "go", "list", "-m", "-f", "{{.Path}}"); err == nil {
		if p := strings.TrimSpace(string(out)); p != "" {
			return p
		}
	}
	return "github.com/Alejogalim/sentinel"
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// buildBaseline builds a throwaway main package that blank-imports the same
// non-module dependencies, plain and stripped, and returns its bytes. Anything
// the module and the baseline share came from a dependency, not the module.
func buildBaseline(ctx context.Context, repoRoot string, deps []string) (string, error) {
	if len(deps) == 0 {
		return "", nil
	}
	dir, err := os.MkdirTemp(repoRoot, ".carbon-baseline-*")
	if err != nil {
		return "", fmt.Errorf("carbon: baseline dir: %w", err)
	}
	defer os.RemoveAll(dir)

	var src strings.Builder
	src.WriteString("package main\n\nimport (\n")
	for _, d := range deps {
		fmt.Fprintf(&src, "\t_ %q\n", d)
	}
	src.WriteString(")\n\nfunc main() {}\n")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src.String()), 0o644); err != nil {
		return "", fmt.Errorf("carbon: baseline source: %w", err)
	}

	bin := filepath.Join(dir, "baseline")
	if _, err := runCmd(ctx, dir, "go", "build", "-trimpath", "-ldflags="+plainLDFlags, "-o", bin, "."); err != nil {
		return "", fmt.Errorf("carbon: baseline build: %w", err)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		return "", fmt.Errorf("carbon: baseline read: %w", err)
	}
	return string(data), nil
}

// excludeBaseline drops names and literals that a deps-only build already
// contains; the removed count is reported as BaselineExcluded.
func excludeBaseline(names, strs []string, baseline string) ([]string, []string, int) {
	if baseline == "" {
		return names, strs, 0
	}
	excluded := 0
	keptNames := make([]string, 0, len(names))
	for _, n := range names {
		if strings.Index(baseline, n) >= 0 {
			excluded++
			continue
		}
		keptNames = append(keptNames, n)
	}
	keptStrs := make([]string, 0, len(strs))
	for _, s := range strs {
		if strings.Index(baseline, s) >= 0 {
			excluded++
			continue
		}
		keptStrs = append(keptStrs, s)
	}
	return keptNames, keptStrs, excluded
}

// collectNames adds top-level function, method and type names of len >= 6.
func collectNames(f *ast.File, set map[string]struct{}) {
	add := func(name string) {
		if utf8.RuneCountInString(name) < 6 || name == "main" || name == "init" {
			return
		}
		set[name] = struct{}{}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			add(d.Name.Name)
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					add(ts.Name.Name)
				}
			}
		}
	}
}

// collectStrings adds distinct string literals of len >= 6, skipping struct
// tags and strings that carry no words at all (pure format specs/whitespace).
func collectStrings(f *ast.File, set map[string]struct{}) {
	tags := make(map[token.Pos]struct{})
	ast.Inspect(f, func(n ast.Node) bool {
		st, ok := n.(*ast.StructType)
		if !ok || st.Fields == nil {
			return true
		}
		for _, field := range st.Fields.List {
			if field.Tag != nil {
				tags[field.Tag.Pos()] = struct{}{}
			}
		}
		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if _, isTag := tags[lit.Pos()]; isTag {
			return true
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil || len(s) < 6 || formatOnly(s) {
			return true
		}
		set[s] = struct{}{}
		return true
	})
}

var formatVerb = regexp.MustCompile(`%[-+# 0]*[0-9*]*(?:\.[0-9*]+)?[a-zA-Z%]`)

// formatOnly reports strings with no letters or digits besides format verbs or
// punctuation, e.g. "%s: %d\n" — nothing a reverse engineer could learn from.
func formatOnly(s string) bool {
	rest := formatVerb.ReplaceAllString(s, "")
	for _, r := range rest {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
	}
	return true
}
