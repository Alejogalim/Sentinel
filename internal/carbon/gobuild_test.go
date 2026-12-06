package carbon

import (
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const fixtureSource = `package fixture

import "fmt"

type WidgetSpec struct {
	Name string ` + "`json:\"name,omitempty\"`" + `
}

const widgetLabel = "widget label text"

func BuildWidget(n int) string { return fmt.Sprintf("%s: %d", widgetLabel, n) }

func (w *WidgetSpec) RenderWidget() string { return widgetLabel }

func init() {}

func Run() {}
`

func TestSourceExtraction(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "fixture.go")
	if err := os.WriteFile(file, []byte(fixtureSource), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}

	names := make(map[string]struct{})
	collectNames(f, names)
	for _, want := range []string{"WidgetSpec", "BuildWidget", "RenderWidget"} {
		if _, ok := names[want]; !ok {
			t.Errorf("missing name %q in %v", want, names)
		}
	}
	for _, unwanted := range []string{"main", "init", "Run"} {
		if _, ok := names[unwanted]; ok {
			t.Errorf("unexpected name %q (too short or lifecycle)", unwanted)
		}
	}

	strs := make(map[string]struct{})
	collectStrings(f, strs)
	if _, ok := strs["widget label text"]; !ok {
		t.Errorf("missing expected literal, got %v", strs)
	}
	for _, unwanted := range []string{
		`json:"name,omitempty"`, // struct tag
		"%s: %d",                // pure format spec
	} {
		if _, ok := strs[unwanted]; ok {
			t.Errorf("unexpected literal %q", unwanted)
		}
	}
}

func TestResultsDir(t *testing.T) {
	t.Setenv("SENTINEL_CARBON_RESULTS", "")
	if got, want := ResultsDir("/repo"), filepath.Join("/repo", "docs", "results", "carbon"); got != want {
		t.Errorf("default ResultsDir = %q, want %q", got, want)
	}
	t.Setenv("SENTINEL_CARBON_RESULTS", "/tmp/carbon-out")
	if got := ResultsDir("/repo"); got != "/tmp/carbon-out" {
		t.Errorf("override ResultsDir = %q, want /tmp/carbon-out", got)
	}
}

func TestWriteLogs(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 12, 2, 15, 4, 5, 0, time.UTC)
	log := RunLog{
		V:        2,
		Kind:     "go",
		Target:   "sentinel-perimeter",
		Variant:  "plain",
		N:        1,
		Started:  start,
		Finished: start.Add(2 * time.Second),
		Tool:     Tool{Name: "go build", Version: "go1.27.4", Args: []string{"build", "-trimpath"}},
		Go:       &GoMetrics{SizeBytes: 1234, Symbols: 10},
	}

	for i := range 2 {
		if err := WriteLogs(dir, []RunLog{log}); err != nil {
			t.Fatalf("WriteLogs #%d: %v", i, err)
		}
	}

	first := filepath.Join(dir, "20261202T150405Z-go-sentinel-perimeter-plain-1.json")
	second := filepath.Join(dir, "20261202T150405Z-go-sentinel-perimeter-plain-1-2.json")
	for _, name := range []string{first, second} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatalf("expected %s: %v", name, err)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Errorf("%s mode = %o, want 644", filepath.Base(name), perm)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var back RunLog
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatalf("%s is not valid JSON: %v", filepath.Base(name), err)
		}
		if back.Target != "sentinel-perimeter" || back.Variant != "plain" || back.Go == nil || back.Go.SizeBytes != 1234 {
			t.Errorf("%s round-trip mismatch: %+v", filepath.Base(name), back)
		}
	}

	// A third write must not touch the first two.
	if err := WriteLogs(dir, []RunLog{log}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d files, want 3: %v", len(entries), entries)
	}
}

// TestRunGoBuilds exercises the real plain+hardened pipeline on a throwaway
// module. It needs garble on PATH and is skipped with -short.
func TestRunGoBuilds(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary; skipped in -short")
	}
	if _, err := exec.LookPath("garble"); err != nil {
		t.Skip("garble not on PATH")
	}

	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/carbonfixture\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import "fmt"

type WidgetSpec struct{ Count int }

const widgetLabel = "widget label text"

func BuildWidget(n int) string { return fmt.Sprintf("%s: %d", widgetLabel, n) }

func main() { fmt.Print(BuildWidget(2)) }
`
	if err := os.MkdirAll(filepath.Join(repo, "fixture"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "fixture", "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	logs, err := RunGo(context.Background(), repo, GoOpts{Pkg: "./fixture", Target: "carbonfixture", Runs: 1})
	if err != nil {
		t.Fatalf("RunGo: %v", err)
	}
	if len(logs) != 2 {
		t.Fatalf("got %d logs, want 2", len(logs))
	}
	byVariant := map[string]RunLog{}
	for _, l := range logs {
		byVariant[l.Variant] = l
		if l.Error != "" {
			t.Fatalf("%s run failed: %s", l.Variant, l.Error)
		}
		if l.Kind != "go" || l.V != 2 || l.N != 1 || l.Go == nil {
			t.Fatalf("bad log: %+v", l)
		}
		if l.Go.SizeBytes == 0 || l.Go.SourceNames < 2 || l.Go.SourceStrings == 0 {
			t.Errorf("%s metrics incomplete: %+v", l.Variant, *l.Go)
		}
		if l.Go.BuildSeconds <= 0 {
			t.Errorf("%s buildSeconds = %v", l.Variant, l.Go.BuildSeconds)
		}
		if l.Go.Symbols != 0 {
			t.Errorf("%s: release builds are stripped, symbols = %d, want 0", l.Variant, l.Go.Symbols)
		}
		t.Logf("%s: size=%d symbols=%d names=%d/%d strings=%d/%d excluded=%d build=%.2fs tool=%s %s",
			l.Variant, l.Go.SizeBytes, l.Go.Symbols, l.Go.NamesRecovered, l.Go.SourceNames,
			l.Go.StringsRecovered, l.Go.SourceStrings, l.Go.BaselineExcluded, l.Go.BuildSeconds, l.Tool.Name, l.Tool.Version)
	}
	plain, hardened := byVariant["plain"], byVariant["hardened"]
	if plain.Tool.Name != "go build" || hardened.Tool.Name != "garble" {
		t.Errorf("tools = %q/%q", plain.Tool.Name, hardened.Tool.Name)
	}
	if plain.Go.NamesRecovered == 0 {
		t.Error("plain build recovered no source names")
	}
	if hardened.Go.NamesRecovered > plain.Go.NamesRecovered {
		t.Errorf("garble recovered more names than plain: %d > %d", hardened.Go.NamesRecovered, plain.Go.NamesRecovered)
	}

	// Out keeps the binaries instead of deleting them; RunGo must not panic
	// through a nil cleanup when a directory is supplied.
	outDir := filepath.Join(t.TempDir(), "kept")
	kept, err := RunGo(context.Background(), repo, GoOpts{Pkg: "./fixture", Target: "carbonfixture", Out: outDir, Runs: 1})
	if err != nil {
		t.Fatalf("RunGo with Out: %v", err)
	}
	if len(kept) != 2 {
		t.Fatalf("RunGo with Out returned %d logs", len(kept))
	}
	for _, name := range []string{"carbonfixture-plain-1", "carbonfixture-hardened-1"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("Out binary %s missing: %v", name, err)
		}
	}
}

func TestExcludeBaseline(t *testing.T) {
	names := []string{"WidgetSpec", "DependencyHook"}
	strs := []string{"module only literal", "dep literal"}
	baseline := "DependencyHook ... dep literal ..."
	keptNames, keptStrs, excluded := excludeBaseline(names, strs, baseline)
	if len(keptNames) != 1 || keptNames[0] != "WidgetSpec" {
		t.Errorf("kept names = %v", keptNames)
	}
	if len(keptStrs) != 1 || keptStrs[0] != "module only literal" {
		t.Errorf("kept strings = %v", keptStrs)
	}
	if excluded != 2 {
		t.Errorf("excluded = %d, want 2", excluded)
	}
	if _, _, n := excludeBaseline(names, strs, ""); n != 0 {
		t.Errorf("empty baseline excluded %d", n)
	}
}

func TestValidatePkg(t *testing.T) {
	for _, good := range []string{"./cmd/sentinel-perimeter", "./internal/carbon", "./a/b_c-d.go"} {
		if err := validatePkg(good); err != nil {
			t.Errorf("validatePkg(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"cmd/sentinel-perimeter", "-flag", "./../etc/passwd", "./a;b", "./a b", ""} {
		if err := validatePkg(bad); err == nil {
			t.Errorf("validatePkg(%q) = nil, want error", bad)
		}
	}
}

// TestRunGoRealMeasurements builds Sentinel's own binaries and stores the logs.
// Run explicitly: SENTINEL_CARBON_REAL=1 go test ./internal/carbon -run TestRunGoRealMeasurements -v
func TestRunGoRealMeasurements(t *testing.T) {
	if os.Getenv("SENTINEL_CARBON_REAL") != "1" {
		t.Skip("set SENTINEL_CARBON_REAL=1 to measure the real binaries")
	}
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := ResultsDir(repo)
	for _, target := range []struct{ pkg, name string }{
		{"./cmd/sentinel-perimeter", "sentinel-perimeter"},
		{"./cmd/sentinel-nucleus", "sentinel-nucleus"},
	} {
		logs, err := RunGo(context.Background(), repo, GoOpts{Pkg: target.pkg, Target: target.name, Runs: 1})
		if err != nil {
			t.Fatalf("%s: %v", target.name, err)
		}
		if err := WriteLogs(dir, logs); err != nil {
			t.Fatalf("%s: write logs: %v", target.name, err)
		}
		for _, l := range logs {
			if l.Error != "" {
				t.Errorf("%s/%s: %s", target.name, l.Variant, l.Error)
				continue
			}
			t.Logf("%s/%s: size=%d symbols=%d names=%d/%d strings=%d/%d build=%.2fs",
				l.Target, l.Variant, l.Go.SizeBytes, l.Go.Symbols, l.Go.NamesRecovered,
				l.Go.SourceNames, l.Go.StringsRecovered, l.Go.SourceStrings, l.Go.BuildSeconds)
		}
	}
}
