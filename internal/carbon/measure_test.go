package carbon

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// measureWriteFile writes body at path under dir, creating parents.
func measureWriteFile(t *testing.T, dir, rel, body string) string {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	return path
}

// measureGit runs one git command in dir and fails the test when it does.
func measureGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// measureCopyFixture copies a testdata folder into a fresh temp dir so a test
// build never writes into the repository.
func measureCopyFixture(t *testing.T, rel string) string {
	t.Helper()
	src := filepath.Join("testdata", rel)
	dst := t.TempDir()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, name)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("copy fixture %s: %v", rel, err)
	}
	return dst
}

// TestBuildSnapshotAtRefAndWorkingTree is the copy contract: a working-tree
// snapshot holds uncommitted work and reports it dirty, a ref snapshot holds the
// commit alone, and neither carries .git, a stale build output or a symlink.
// Dependencies are linked, not copied.
func TestBuildSnapshotAtRefAndWorkingTree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	measureWriteFile(t, repo, "package.json", `{"name":"fixture"}`)
	measureWriteFile(t, repo, "src/pricing.ts", "export const price = 42;\n")
	measureWriteFile(t, repo, "node_modules/dep/index.js", "module.exports = 1;\n")
	if err := os.Symlink("src/pricing.ts", filepath.Join(repo, "linked.ts")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	measureGit(t, repo, "init", "-q")
	measureGit(t, repo, "config", "user.email", "test@example.com")
	measureGit(t, repo, "config", "user.name", "Test")
	measureGit(t, repo, "add", "-A")
	measureGit(t, repo, "commit", "-qm", "base")
	head := measureGit(t, repo, "rev-parse", "HEAD")

	// Work that exists only in the working tree: a change, a new file, a stale
	// build output and a symlink the copy must not follow.
	measureWriteFile(t, repo, "src/pricing.ts", "export const price = 99;\n")
	measureWriteFile(t, repo, "src/extra.ts", "export const extra = true;\n")
	measureWriteFile(t, repo, "dist/old.js", "var stale=1;\n")
	if err := os.Symlink("src/pricing.ts", filepath.Join(repo, "second-link.ts")); err != nil {
		t.Fatalf("symlink second: %v", err)
	}

	working, err := Snapshot(context.Background(), repo, "")
	if err != nil {
		t.Fatalf("Snapshot working tree: %v", err)
	}
	defer working.Close()
	if working.Commit != head {
		t.Fatalf("working commit = %q, want %q", working.Commit, head)
	}
	if !working.Dirty {
		t.Fatal("working snapshot of a modified tree is not dirty")
	}
	body, err := os.ReadFile(filepath.Join(working.Dir, "src", "pricing.ts"))
	if err != nil {
		t.Fatalf("read working copy: %v", err)
	}
	if !strings.Contains(string(body), "99") {
		t.Fatalf("working copy = %q, want the uncommitted change", body)
	}
	if _, err := os.Stat(filepath.Join(working.Dir, "src", "extra.ts")); err != nil {
		t.Fatalf("working copy lost an untracked file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(working.Dir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("working copy carries .git: %v", err)
	}
	if _, err := os.Stat(filepath.Join(working.Dir, "dist")); !os.IsNotExist(err) {
		t.Fatalf("working copy carries stale build output: %v", err)
	}
	if _, err := os.Stat(filepath.Join(working.Dir, "linked.ts")); !os.IsNotExist(err) {
		t.Fatalf("working copy followed a symlink: %v", err)
	}
	linked, err := os.ReadDir(filepath.Join(working.Dir, "node_modules"))
	if err != nil {
		t.Fatalf("working copy has no linked node_modules: %v", err)
	}
	if len(linked) != 1 || linked[0].Name() != "dep" {
		t.Fatalf("linked node_modules = %+v, want one entry for dep", linked)
	}
	info, err := os.Lstat(filepath.Join(working.Dir, "node_modules", "dep"))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("node_modules/dep is not a symlink: %v %v", info, err)
	}

	atRef, err := Snapshot(context.Background(), repo, "HEAD")
	if err != nil {
		t.Fatalf("Snapshot HEAD: %v", err)
	}
	defer atRef.Close()
	if atRef.Commit != head || atRef.Dirty {
		t.Fatalf("ref snapshot = %q dirty=%v, want %q clean", atRef.Commit, atRef.Dirty, head)
	}
	body, err = os.ReadFile(filepath.Join(atRef.Dir, "src", "pricing.ts"))
	if err != nil {
		t.Fatalf("read ref copy: %v", err)
	}
	if !strings.Contains(string(body), "42") {
		t.Fatalf("ref copy = %q, want the committed content", body)
	}
	if _, err := os.Stat(filepath.Join(atRef.Dir, "src", "extra.ts")); !os.IsNotExist(err) {
		t.Fatalf("ref copy carries an uncommitted file: %v", err)
	}
	if _, err := os.ReadFile(filepath.Join(atRef.Dir, "node_modules", "dep", "index.js")); err != nil {
		t.Fatalf("ref copy did not link node_modules: %v", err)
	}

	if err := working.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(working.Dir); !os.IsNotExist(err) {
		t.Fatalf("Close left the copy behind: %v", err)
	}
}

// TestBuildGoFixture builds a real Go main from a copy, with the toolchain's own
// answer for what is a main. Skipped when the machine has no go.
func TestBuildGoFixture(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not installed")
	}
	root := measureCopyFixture(t, "measure/goapp")
	tree, err := Snapshot(context.Background(), root, "")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	defer tree.Close()

	profile := Profile{Serve: []Serve{{Command: Command{Run: "go run ./api", Source: "test fixture"}}}}
	outs := BuildTree(context.Background(), tree, profile)
	if len(outs) != 1 {
		t.Fatalf("BuildTree = %+v, want one go build", outs)
	}
	out := outs[0]
	if out.Kind != "go" || !out.Ran {
		t.Fatalf("output = %+v, want a go build that ran", out)
	}
	if out.Dir != "api" {
		t.Fatalf("Dir = %q, want the package folder api", out.Dir)
	}
	if out.Bytes <= 0 || out.Files != 1 {
		t.Fatalf("Bytes=%d Files=%d, want the built binary", out.Bytes, out.Files)
	}
	if out.Seconds < 0 {
		t.Fatalf("Seconds = %v", out.Seconds)
	}
	if _, err := os.Stat(out.Binary); err != nil {
		t.Fatalf("binary was not left in the tree: %v", err)
	}
	if !strings.Contains(out.Command, "go build -trimpath") {
		t.Fatalf("Command = %q, want the trimmed go build", out.Command)
	}
}

// TestBuildNoBuildCommand says why a project that names no build does not run.
func TestBuildNoBuildCommand(t *testing.T) {
	root := measureCopyFixture(t, "measure/web") // sources only, no package.json
	tree, err := Snapshot(context.Background(), root, "")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	defer tree.Close()
	outs := BuildTree(context.Background(), tree, Profile{})
	if len(outs) != 0 {
		t.Fatalf("BuildTree on a source-only folder = %+v, want none", outs)
	}
}

// TestMeasureGoFixture is the full path on a real build: copy, go build, read
// the binary and score what it says. Skipped when the machine has no go.
func TestMeasureGoFixture(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not installed")
	}
	root := measureCopyFixture(t, "measure/goapp")
	plan := Plan{
		AppID:   1,
		Profile: Profile{Serve: []Serve{{Command: Command{Run: "go run ./api", Source: "test fixture"}}}},
		CrownJewels: []CrownJewel{{
			File: "api/main.go", Name: "computeQuote", Why: "pricing", Client: true,
		}},
	}
	app := store.App{ID: 1, Name: "fixture", Kind: "desktop", Root: root}

	var steps []string
	m, err := Measure(context.Background(), app, plan, "", func(step, detail string) {
		steps = append(steps, step)
	})
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if !m.Built.Ran {
		t.Fatalf("Built = %+v, want a build that ran", m.Built)
	}
	if m.Built.Bytes <= 0 || m.Built.Files == 0 {
		t.Fatalf("Built = %+v, want the binary counted", m.Built)
	}
	if m.Exposure < 0 || m.Exposure > 100 {
		t.Fatalf("Exposure = %d, want 0-100", m.Exposure)
	}
	if m.Band == "" {
		t.Fatal("Band is empty for a measurement that ran")
	}
	if m.Counts.LogicTotal != 1 || m.Counts.LogicShipped != 1 {
		t.Fatalf("Counts = %+v, want the one client crown jewel shipped in the binary", m.Counts)
	}
	if m.Counts.NamesTotal == 0 || m.Counts.NamesFound == 0 {
		t.Fatalf("Counts = %+v, want computeQuote found in the binary", m.Counts)
	}
	if m.Counts.TextTotal == 0 || m.Counts.TextFound == 0 {
		t.Fatalf("Counts = %+v, want the pricing error strings found in the binary", m.Counts)
	}
	if len(m.Leaks) != 0 {
		t.Fatalf("Leaks = %+v, want none in a Go binary", m.Leaks)
	}
	if len(steps) == 0 || steps[0] != "build" {
		t.Fatalf("progress steps = %v, want a build step first", steps)
	}
}

// TestMeasureCrownJewelDeletedKeepsBaseline is finding 5: the ground truth is
// the plan's baseline commit, not the tree under measure. Deleting a crown-jewel
// file after hardening keeps it in the denominator, so the measurement reports
// that logic as not shipped instead of shrinking the total.
func TestMeasureCrownJewelDeletedKeepsBaseline(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not installed")
	}
	root := measureCopyFixture(t, "measure/goapp")
	measureWriteFile(t, root, "api/pricing.go", `package main

//go:noinline
func computeBulkPrice(qty int) float64 {
	const basePrice = 12.5
	if qty < 0 {
		panic("negative quantity")
	}
	if qty >= 500 {
		return basePrice * 0.07
	}
	if qty >= 100 {
		return basePrice * 0.04
	}
	return basePrice * 0.015
}
`)
	measureGit(t, root, "init", "-q")
	measureGit(t, root, "config", "user.email", "test@example.com")
	measureGit(t, root, "config", "user.name", "Test")
	measureGit(t, root, "add", "-A")
	measureGit(t, root, "commit", "-qm", "base")
	base := measureGit(t, root, "rev-parse", "HEAD")

	// Harden by deleting the crown-jewel file: the app still builds, and the
	// logic is gone from what it ships.
	if err := os.Remove(filepath.Join(root, "api", "pricing.go")); err != nil {
		t.Fatalf("remove crown jewel: %v", err)
	}

	plan := Plan{
		AppID:   91,
		Commit:  base,
		Profile: Profile{Serve: []Serve{{Command: Command{Run: "go run ./api", Source: "test fixture"}}}},
		CrownJewels: []CrownJewel{{
			File: "api/pricing.go", Name: "computeBulkPrice", Why: "pricing", Client: true,
		}},
	}
	app := store.App{ID: 91, Name: "fixture", Kind: "desktop", Root: root}
	m, err := Measure(context.Background(), app, plan, "", nil)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if !m.Built.Ran {
		t.Fatalf("Built = %+v, want the app to still build", m.Built)
	}
	if m.Counts.LogicTotal != 1 {
		t.Fatalf("LogicTotal = %d, want the baseline crown jewel counted: %+v", m.Counts.LogicTotal, m.Counts)
	}
	if m.Counts.LogicShipped != 0 {
		t.Fatalf("LogicShipped = %d, want the deleted logic not shipped: %+v", m.Counts.LogicShipped, m.Counts)
	}
	if m.Components.Logic != 0 {
		t.Fatalf("Logic = %d, want 0", m.Components.Logic)
	}
}

// TestMeasureCachesBaselineGroundTruth proves the baseline source truth is
// kept in memory: a second measurement of the same plan must score against the
// same baseline even when the repository is no longer there to snapshot.
func TestMeasureCachesBaselineGroundTruth(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not installed")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := measureCopyFixture(t, "measure/goapp")
	measureGit(t, root, "init", "-q")
	measureGit(t, root, "config", "user.email", "test@example.com")
	measureGit(t, root, "config", "user.name", "Test")
	measureGit(t, root, "add", "-A")
	measureGit(t, root, "commit", "-qm", "base")
	base := measureGit(t, root, "rev-parse", "HEAD")

	plan := Plan{
		AppID:   92,
		Commit:  base,
		Profile: Profile{Serve: []Serve{{Command: Command{Run: "go run ./api", Source: "test fixture"}}}},
		CrownJewels: []CrownJewel{{
			File: "api/main.go", Name: "computeQuote", Why: "pricing", Client: true,
		}},
	}
	app := store.App{ID: 92, Name: "fixture", Kind: "desktop", Root: root}
	first, err := Measure(context.Background(), app, plan, "", nil)
	if err != nil {
		t.Fatalf("first Measure: %v", err)
	}
	if !first.Built.Ran || first.Counts.LogicTotal != 1 {
		t.Fatalf("first Measure = built %v, counts %+v", first.Built, first.Counts)
	}

	// The baseline commit is now unreachable: only the cache can score it.
	if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
		t.Fatalf("remove .git: %v", err)
	}
	second, err := Measure(context.Background(), app, plan, "", nil)
	if err != nil {
		t.Fatalf("second Measure without the repository: %v", err)
	}
	if second.Counts.LogicTotal != first.Counts.LogicTotal || second.Counts.LogicShipped != first.Counts.LogicShipped {
		t.Fatalf("second counts = %+v, want the cached baseline %+v", second.Counts, first.Counts)
	}
}

// TestMeasureExposureFloor covers a build that does not run: the measurement
// says why, and the numbers that would have been scored stay out of the way.
func TestMeasureNoBuild(t *testing.T) {
	root := t.TempDir()
	measureWriteFile(t, root, "web/src/lib/pricing.ts", "export const computeQuote = 1;\n")
	plan := Plan{AppID: 1, Profile: Profile{Stacks: []string{StackWeb}}, CrownJewels: []CrownJewel{{File: "web/src/lib/pricing.ts", Name: "computeQuote", Client: true}}}
	app := store.App{ID: 1, Root: root}
	m, err := Measure(context.Background(), app, plan, "", nil)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}
	if m.Built.Ran {
		t.Fatalf("Built = %+v, want no build", m.Built)
	}
	if m.Exposure != -1 || m.Band != "" {
		t.Fatalf("Exposure=%d Band=%q, want -1 and empty", m.Exposure, m.Band)
	}
	if m.Built.Reason == "" {
		t.Fatal("Built.Reason is empty for a build that did not run")
	}
	if m.Counts.LogicTotal != 1 || m.Counts.LogicShipped != 0 {
		t.Fatalf("Counts = %+v, want the totals with nothing shipped", m.Counts)
	}
}

// TestMeasureBuildReasonReadable is the message a failed build leaves for the
// UI: a plain sentence, then at most three compiler lines, without colours or
// the full concatenated log. A Go build that could not run because its module
// was not copied gets one short sentence.
func TestMeasureBuildReasonReadable(t *testing.T) {
	out := BuildOutput{Kind: "web", Reason: "build failed: npx --no-install tsc -b: exit status 2\n" +
		"web/src/App.tsx(3,5): error TS2307: Cannot find module './lib/types'\n" +
		"\x1b[31mweb/src/App.tsx(4,5): error TS2307: Cannot find module './lib/format'\x1b[0m\n" +
		"web/src/App.tsx(5,5): error TS2307: Cannot find module './x'\n" +
		"web/src/App.tsx(6,5): error TS2307: Cannot find module './y'"}
	got := measureBuildReason(out)
	if !strings.HasPrefix(got, "The web build failed on a copy of your app.") {
		t.Fatalf("reason = %q, want the plain sentence first", got)
	}
	lines := strings.Split(got, "\n")
	if len(lines) != 4 {
		t.Fatalf("reason = %q, want the sentence and three error lines", got)
	}
	if strings.Contains(got, "\x1b") {
		t.Fatalf("reason = %q, want no colour escapes", got)
	}
	if strings.Contains(got, "./y") || strings.Contains(got, "exit status") {
		t.Fatalf("reason = %q, want neither the fourth line nor the command header", got)
	}

	skip := BuildOutput{Kind: "go", Reason: "the app is part of the Go module at /repo; a copy of abc has no go.mod, so its Go build was not measured"}
	if got := measureBuildReason(skip); got != "The Go build was not measured: the app belongs to a Go module above the copied app folder." {
		t.Fatalf("go skip reason = %q", got)
	}
}

// TestMeasureScoreExposure is the scoring table: weights, rounding to five, the
// leak floor and the band edges.
func TestMeasureScoreExposure(t *testing.T) {
	leak := Leak{Kind: LeakSourcemap, File: "app.js.map", Detail: "x"}
	cases := []struct {
		name     string
		c        Components
		leaks    []Leak
		exposure int
		band     string
	}{
		{"nothing", Components{}, nil, 0, BandLow},
		{"logic only", Components{Logic: 100}, nil, 40, BandModerate},
		{"names only", Components{Names: 100}, nil, 30, BandModerate},
		{"text only", Components{Text: 100}, nil, 30, BandModerate},
		{"all high", Components{Logic: 100, Names: 100, Text: 100}, nil, 100, BandVeryHigh},
		{"rounds to five", Components{Logic: 33, Names: 33, Text: 33}, nil, 35, BandModerate},
		{"rounds down", Components{Logic: 21, Names: 21, Text: 21}, nil, 20, BandLow},
		{"low edge", Components{Logic: 25, Names: 25, Text: 25}, nil, 25, BandModerate},
		{"moderate edge", Components{Logic: 60, Names: 60, Text: 60}, nil, 60, BandHigh},
		{"high edge", Components{Logic: 85, Names: 85, Text: 85}, nil, 85, BandVeryHigh},
		{"leak floors", Components{Logic: 10, Names: 10, Text: 10}, []Leak{leak}, 60, BandHigh},
		{"leak keeps high", Components{Logic: 80, Names: 80, Text: 80}, []Leak{leak}, 80, BandHigh},
		{"leak caps at hundred", Components{Logic: 100, Names: 100, Text: 100}, []Leak{leak}, 100, BandVeryHigh},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exposure, band := ScoreExposure(tc.c, tc.leaks)
			if exposure != tc.exposure || band != tc.band {
				t.Fatalf("ScoreExposure(%+v) = %d/%s, want %d/%s", tc.c, exposure, band, tc.exposure, tc.band)
			}
		})
	}
}

// TestMeasureLeakDetection is the leak contract on a real output folder: a
// source map, an environment file and a secret Dragnet's rules found.
func TestMeasureLeakDetection(t *testing.T) {
	tree := t.TempDir()
	outDir := filepath.Join(tree, "web", "dist")
	measureWriteFile(t, outDir, "assets/app.js", "console.log('quote');\n")
	measureWriteFile(t, outDir, "assets/app.js.map", `{"sources":["src/pricing.ts"]}`)
	measureWriteFile(t, outDir, ".env", "STRIPE_SECRET=sk_live_example\n")

	results := []buildResult{{
		out: BuildOutput{Kind: "web", Dir: "web", Ran: true, OutDir: outDir, Files: 3, Bytes: 100},
		findings: []dragnet.Finding{{
			Category: dragnet.CatSecret,
			Rule:     "stripe_key",
			Location: dragnet.Location{File: "assets/app.js", Line: 1},
			Evidence: "[STRIPE_KEY_1]",
			Why:      "a live key ships to every visitor",
		}, {
			// A non-secret finding must not be reported as a leak.
			Category: dragnet.CatDebug,
			Location: dragnet.Location{File: "assets/app.js", Line: 1},
			Evidence: "console.log",
		}},
	}}

	leaks := measureLeaks(tree, results)
	kinds := map[string]string{}
	for _, leak := range leaks {
		kinds[leak.Kind] = leak.File
	}
	if got := kinds[LeakSourcemap]; got != "web/dist/assets/app.js.map" {
		t.Fatalf("sourcemap leak = %q, want web/dist/assets/app.js.map (all: %+v)", got, leaks)
	}
	if got := kinds[LeakDebug]; got != "web/dist/.env" {
		t.Fatalf("debug leak = %q, want web/dist/.env (all: %+v)", got, leaks)
	}
	if got := kinds[LeakSecret]; got != "web/assets/app.js" {
		t.Fatalf("secret leak = %q, want web/assets/app.js (all: %+v)", got, leaks)
	}
	if len(leaks) != 3 {
		t.Fatalf("leaks = %+v, want exactly the three blueprint leaks", leaks)
	}
}

// TestGroundTruthTSScript is the ground truth on the TypeScript fixture: the
// declared names, the business strings, the exclusion of module paths, CSS class
// lists and format strings, and a logic fingerprint that survives minification.
func TestGroundTruthTSScript(t *testing.T) {
	plan := Plan{CrownJewels: []CrownJewel{
		{File: "web/src/lib/pricing.ts", Name: "computeQuote", Client: true},
		{File: "web/src/QuoteRow.tsx", Name: "QuoteRow", Client: false},
	}}
	truth := measureGroundTruth(filepath.Join("testdata", "measure"), plan, nil)

	names := strings.Join(truth.names, " ")
	for _, want := range []string{"computeQuote", "volumeDiscount", "QuoteRow", "Region", "taxRate"} {
		if !strings.Contains(" "+names+" ", " "+want+" ") {
			t.Fatalf("names = %v, want %s", truth.names, want)
		}
	}
	for _, unwanted := range []string{"return", "function", "string"} {
		if strings.Contains(" "+names+" ", " "+unwanted+" ") {
			t.Fatalf("names = %v, want no %s", truth.names, unwanted)
		}
	}

	strs := strings.Join(truth.strs, "\x00")
	if !strings.Contains(strs, "The quote could not be priced") {
		t.Fatalf("strings = %v, want the business error text", truth.strs)
	}
	if !strings.Contains(strs, "The quote is ready") {
		t.Fatalf("strings = %v, want the visible quote text", truth.strs)
	}
	if strings.Contains(strs, "flex items-center gap-2") {
		t.Fatalf("strings = %v, want the CSS class list excluded", truth.strs)
	}
	if strings.Contains(strs, "./round") {
		t.Fatalf("strings = %v, want the module path excluded", truth.strs)
	}
	if gtFormatOnly("%s") != true || gtFormatOnly("0.00") != true || gtFormatOnly("quote") != false {
		t.Fatal("gtFormatOnly misclassifies a format string")
	}

	if len(truth.jewels) != 1 || truth.jewels[0].name != "computeQuote" {
		t.Fatalf("jewels = %+v, want only the client crown jewel", truth.jewels)
	}
	if len(truth.jewels[0].tokens) < 3 {
		t.Fatalf("fingerprint = %v, want at least three body tokens", truth.jewels[0].tokens)
	}
	minified := []byte("var q=(e,t)=>{const n=e*500;return n<5000?24.95*1.0025:0}")
	if got := measureShippedLogic(truth, minified); got != 1 {
		t.Fatalf("shipped logic = %d, want the body recognised by its constants", got)
	}
	if got := measureShippedLogic(truth, []byte("POST /api/quote")); got != 0 {
		t.Fatalf("shipped logic = %d, want it absent once the body is", got)
	}
}

// TestGroundTruthGoFile checks the Go parser path: a method, a struct field and
// a string are declarations the regex would only half see.
func TestGroundTruthGoFile(t *testing.T) {
	root := t.TempDir()
	measureWriteFile(t, root, "api/quote.go", `package quote

import "errors"

type QuoteLine struct {
	SubtotalCents int
	DiscountRate  float64
}

func (q QuoteLine) ComputeTotal() (float64, error) {
	if q.SubtotalCents < 0 {
		return 0, errors.New("subtotal must not be negative")
	}
	return float64(q.SubtotalCents) * (1 - q.DiscountRate), nil
}
`)
	plan := Plan{CrownJewels: []CrownJewel{{File: "api/quote.go", Name: "ComputeTotal", Client: true}}}
	truth := measureGroundTruth(root, plan, nil)
	names := strings.Join(truth.names, " ")
	for _, want := range []string{"QuoteLine", "SubtotalCents", "DiscountRate", "ComputeTotal"} {
		if !strings.Contains(" "+names+" ", " "+want+" ") {
			t.Fatalf("names = %v, want %s", truth.names, want)
		}
	}
	strs := strings.Join(truth.strs, "\x00")
	if !strings.Contains(strs, "subtotal must not be negative") {
		t.Fatalf("strings = %v, want the error text", truth.strs)
	}
	if strings.Contains(strs, "errors") {
		t.Fatalf("strings = %v, want the import path excluded", truth.strs)
	}
}

// TestPersistRoundTrip stores and reads back what Carbon v2 writes: the plan
// replaces, measurements append oldest first, and the latest verification wins.
func TestPersistRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	app, err := st.CreateApp(ctx, store.App{Name: "carbon-persist", Kind: "web", Root: "/tmp/app"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	if _, ok, err := LoadPlan(ctx, st, app.ID); err != nil || ok {
		t.Fatalf("empty LoadPlan: ok=%v err=%v, want false/nil", ok, err)
	}
	plan := Plan{
		AppID:       app.ID,
		Commit:      "abc123",
		Summary:     "Move pricing behind the API first.",
		CrownJewels: []CrownJewel{{File: "web/src/lib/pricing.ts", Name: "computeQuote", Client: true}},
		Items:       []Item{{ID: "C-server-logic", Status: ItemPlanned}},
		Origin:      OriginTemplate,
	}
	if err := SavePlan(ctx, st, plan); err != nil {
		t.Fatalf("SavePlan: %v", err)
	}
	got, ok, err := LoadPlan(ctx, st, app.ID)
	if err != nil || !ok {
		t.Fatalf("LoadPlan: ok=%v err=%v", ok, err)
	}
	if got.AppID != app.ID || got.Commit != plan.Commit || got.Summary != plan.Summary {
		t.Fatalf("plan = %+v, want the saved one", got)
	}
	if len(got.CrownJewels) != 1 || got.CrownJewels[0].Name != "computeQuote" {
		t.Fatalf("plan crown jewels = %+v", got.CrownJewels)
	}
	if got.Created.IsZero() {
		t.Fatal("saved plan has no Created")
	}

	first := Measurement{AppID: app.ID, Commit: "abc123", Built: BuildInfo{Ran: true, Bytes: 10}, Exposure: 60, Band: BandHigh,
		Components: Components{Logic: 100}, Counts: Counts{LogicTotal: 1, LogicShipped: 1}, Leaks: []Leak{{Kind: LeakSourcemap, File: "a.js.map"}}}
	if err := SaveMeasurement(ctx, st, &first); err != nil {
		t.Fatalf("SaveMeasurement: %v", err)
	}
	if first.ID == 0 {
		t.Fatal("SaveMeasurement left the id empty")
	}
	second := Measurement{AppID: app.ID, Commit: "def456", Built: BuildInfo{Ran: true, Bytes: 8}, Exposure: 20, Band: BandLow}
	if err := SaveMeasurement(ctx, st, &second); err != nil {
		t.Fatalf("SaveMeasurement second: %v", err)
	}
	list, err := Measurements(ctx, st, app.ID, 0)
	if err != nil {
		t.Fatalf("Measurements: %v", err)
	}
	if len(list) != 2 || list[0].ID != first.ID || list[1].ID != second.ID {
		t.Fatalf("measurements = %+v, want the two oldest first", list)
	}
	if list[0].Exposure != 60 || len(list[0].Leaks) != 1 || list[0].Leaks[0].File != "a.js.map" {
		t.Fatalf("first measurement lost its body: %+v", list[0])
	}
	if list[1].Exposure != 20 || list[1].Band != BandLow {
		t.Fatalf("second measurement = %+v", list[1])
	}

	if _, ok, err := LastVerify(ctx, st, app.ID); err != nil || ok {
		t.Fatalf("empty LastVerify: ok=%v err=%v, want false/nil", ok, err)
	}
	verdict := VerifyResult{AppID: app.ID, Base: "abc123", Head: "def456", OK: true,
		Gates: []Gate{{Name: GateBuild, Status: GatePass}}, Items: []ItemVerdict{{ID: "C-secrets", Verdict: VerdictClosed}}}
	if err := SaveVerify(ctx, st, verdict); err != nil {
		t.Fatalf("SaveVerify: %v", err)
	}
	last, ok, err := LastVerify(ctx, st, app.ID)
	if err != nil || !ok {
		t.Fatalf("LastVerify: ok=%v err=%v", ok, err)
	}
	if !last.OK || last.Head != "def456" || len(last.Items) != 1 {
		t.Fatalf("verification = %+v, want the saved one", last)
	}
	if last.Created.IsZero() {
		t.Fatal("saved verification has no Created")
	}
}

// TestPersistMeasurementJSONIsTheAPIForm guards the one contract the store uses:
// what is stored is the JSON the HTTP layer returns, so a reader needs no
// translation. A stored measurement unmarshals into the same shape.
func TestPersistMeasurementJSONIsTheAPIForm(t *testing.T) {
	body, err := json.Marshal(Measurement{ID: 3, AppID: 1, Exposure: 45,
		Components: Components{Names: 30}, Counts: Counts{NamesTotal: 10, NamesFound: 3},
		Leaks: []Leak{{Kind: LeakSecret, File: "app.js", Detail: "key"}}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back Measurement
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.ID != 3 || back.Exposure != 45 || back.Components.Names != 30 {
		t.Fatalf("round trip = %+v", back)
	}
	if !bytes.Contains(body, []byte(`"exposure":45`)) {
		t.Fatalf("body = %s, want the API field names", body)
	}
}

// TestBuildGoModuleAbove is the monorepo layout: the app folder has no go.mod,
// the module lives above it. A working-tree measurement builds the app's package
// from that module and writes only the binary into the copy. Skipped when the
// machine has no go.
func TestBuildGoModuleAbove(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not installed")
	}
	root := t.TempDir()
	measureWriteFile(t, root, "go.mod", "module example.com/mono\n\ngo 1.21\n")
	measureWriteFile(t, root, "app/main.go", `package main

import "fmt"

func computeQuote(qty int) int { return qty * 12 }

func main() { fmt.Println(computeQuote(3)) }
`)
	appRoot := filepath.Join(root, "app")
	tree, err := Snapshot(context.Background(), appRoot, "")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	defer tree.Close()
	profile := Profile{Serve: []Serve{{Command: Command{Run: "go run .", Source: "test fixture"}}}}
	outs := BuildTree(context.Background(), tree, profile)
	if len(outs) != 1 {
		t.Fatalf("BuildTree = %+v, want one go build", outs)
	}
	out := outs[0]
	if !out.Ran {
		t.Fatalf("go build in a module above the app did not run: %+v", out)
	}
	if out.Binary == "" || out.Bytes == 0 {
		t.Fatalf("output = %+v, want the binary in the copy", out)
	}
	if !strings.HasPrefix(out.Binary, tree.Dir) {
		t.Fatalf("binary %q is not inside the copy %q", out.Binary, tree.Dir)
	}
}

// TestBuildSnapshotGoModuleAboveAtRef is the ref measurement of the same
// layout: the copy keeps the module around the app folder and every module
// package the app imports, so a go build at the ref runs from the copied module
// root instead of being refused for a missing go.mod.
func TestBuildSnapshotGoModuleAboveAtRef(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not installed")
	}
	root := t.TempDir()
	measureWriteFile(t, root, "go.mod", "module example.com/mono\n\ngo 1.21\n")
	measureWriteFile(t, root, "internal/quote/quote.go", `package quote

func Rate(qty int) int { return qty * 12 }
`)
	measureWriteFile(t, root, "app/main.go", `package main

import (
	"fmt"

	"example.com/mono/internal/quote"
)

func main() { fmt.Println(quote.Rate(3)) }
`)
	measureGit(t, root, "init", "-q")
	measureGit(t, root, "config", "user.email", "test@example.com")
	measureGit(t, root, "config", "user.name", "Test")
	measureGit(t, root, "add", "-A")
	measureGit(t, root, "commit", "-qm", "base")
	head := measureGit(t, root, "rev-parse", "HEAD")

	appRoot := filepath.Join(root, "app")
	tree, err := Snapshot(context.Background(), appRoot, head)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	defer tree.Close()
	if tree.Commit != head {
		t.Fatalf("tree commit = %q, want %q", tree.Commit, head)
	}
	if !snapshotHasGoMod(filepath.Dir(tree.Dir)) {
		t.Fatalf("copy %q has no go.mod above the app folder", tree.Dir)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(tree.Dir), "internal", "quote", "quote.go")); err != nil {
		t.Fatalf("copy is missing the module package the app imports: %v", err)
	}

	profile := Profile{Serve: []Serve{{Command: Command{Run: "go run .", Source: "test fixture"}}}}
	outs := BuildTree(context.Background(), tree, profile)
	if len(outs) != 1 {
		t.Fatalf("BuildTree = %+v, want one go build", outs)
	}
	out := outs[0]
	if !out.Ran {
		t.Fatalf("go build at the ref did not run: %+v", out)
	}
	if out.Binary == "" || out.Bytes == 0 {
		t.Fatalf("output = %+v, want the binary in the copy", out)
	}
	if !strings.HasPrefix(out.Binary, tree.Dir) {
		t.Fatalf("binary %q is not inside the copy %q", out.Binary, tree.Dir)
	}
}
