package carbon

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// verifyTestWrite writes one fixture file.
func verifyTestWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// verifyTestGit runs one git command in dir.
func verifyTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// verifyTestGate finds one gate by name.
func verifyTestGate(t *testing.T, res VerifyResult, name string) Gate {
	t.Helper()
	for _, gate := range res.Gates {
		if gate.Name == name {
			return gate
		}
	}
	t.Fatalf("no %s gate in %+v", name, res.Gates)
	return Gate{}
}

// verifyTestGoModule writes a one-package Go module whose test result is
// controlled by the body passed in.
func verifyTestGoModule(t *testing.T, testBody string) string {
	t.Helper()
	dir := t.TempDir()
	verifyTestWrite(t, filepath.Join(dir, "go.mod"), "module fixture\n\ngo 1.21\n")
	verifyTestWrite(t, filepath.Join(dir, "calc.go"), "package fixture\n\nfunc Add(a, b int) int { return a + b }\n")
	verifyTestWrite(t, filepath.Join(dir, "calc_test.go"), testBody)
	return dir
}

func TestRunTests(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no Go toolchain")
	}
	pass := "package fixture\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"add is broken\")\n\t}\n}\n"
	fail := pass + "\nfunc TestPlannedFailure(t *testing.T) {\n\tt.Fatal(\"planned failure\")\n}\n"
	profile := Profile{Test: []Command{{Run: "go test ./...", Source: "go.mod"}}}

	dir := verifyTestGoModule(t, fail)
	gate := RunTests(context.Background(), &Tree{Dir: dir}, profile)
	if gate.Status != GateFail {
		t.Fatalf("status = %s, want fail (%s)", gate.Status, gate.Detail)
	}
	if gate.Passed != 1 || gate.Total != 2 {
		t.Fatalf("counts = %d/%d, want 1/2 (%s)", gate.Passed, gate.Total, gate.Detail)
	}
	report := testrunDetailed(context.Background(), &Tree{Dir: dir}, profile)
	if report.Tests == nil {
		t.Fatal("no per-test results from -json")
	}
	if !report.Tests["fixture TestAdd"] {
		t.Fatalf("TestAdd not reported as passing: %v", report.Tests)
	}
	if report.Tests["fixture TestPlannedFailure"] {
		t.Fatalf("TestPlannedFailure reported as passing: %v", report.Tests)
	}
	if len(gate.Errors) == 0 {
		t.Fatal("a failing suite reported no error line")
	}

	passDir := verifyTestGoModule(t, pass)
	gate = RunTests(context.Background(), &Tree{Dir: passDir}, profile)
	if gate.Status != GatePass {
		t.Fatalf("passing fixture status = %s (%s)", gate.Status, gate.Detail)
	}
	if gate.Passed != 1 || gate.Total != 1 {
		t.Fatalf("passing counts = %d/%d, want 1/1", gate.Passed, gate.Total)
	}

	gate = RunTests(context.Background(), &Tree{Dir: passDir}, Profile{})
	if gate.Status != GateSkipped || gate.Detail != "no tests found" {
		t.Fatalf("empty profile = %s %q, want skipped no tests found", gate.Status, gate.Detail)
	}

	// The JS reporters' summary lines, which are the only count a non-Go
	// runner gives.
	for _, tc := range []struct {
		line                  string
		passed, failed, total int
	}{
		{"Tests  1 failed | 2 passed (3)", 2, 1, 3},
		{"Tests  3 passed (3)", 3, 0, 3},
		{"Tests:       2 failed, 10 passed, 12 total", 10, 2, 12},
		{"Tests:       1 failed, 2 skipped, 4 passed, 7 total", 4, 1, 7},
	} {
		p, f, n := testrunParseCounts("  " + tc.line + "\n")
		if p != tc.passed || f != tc.failed || n != tc.total {
			t.Fatalf("counts %q = %d/%d/%d, want %d/%d/%d", tc.line, p, f, n, tc.passed, tc.failed, tc.total)
		}
	}
}

func TestSmoke(t *testing.T) {
	if _, err := smokeChromium(); err != nil {
		t.Skip("no chromium: ", err)
	}
	baseDir, err := filepath.Abs("testdata/verify/smoke/base")
	if err != nil {
		t.Fatal(err)
	}
	headDir, err := filepath.Abs("testdata/verify/smoke/head")
	if err != nil {
		t.Fatal(err)
	}
	tree := func(dir string) *Tree { return &Tree{Dir: dir} }
	outs := func(dir string) []BuildOutput {
		return []BuildOutput{{Kind: "web", Dir: ".", Ran: true, OutDir: dir}}
	}

	gate := Smoke(context.Background(), tree(baseDir), tree(headDir), outs(baseDir), outs(headDir), Profile{})
	if gate.Status != GatePass {
		t.Fatalf("identical fixtures = %s (%s) %v", gate.Status, gate.Detail, gate.Errors)
	}
	if gate.Detail != "2 of 2 screens behaved the same" {
		t.Fatalf("detail = %q", gate.Detail)
	}
	if smokeJaccard("quote 128 sheets at 42.50", "quote 128 sheets at 42.50") != 1 {
		t.Fatal("identical text is not 100% similar")
	}
	if smokeJaccard("a b c d", "a b x y") >= 0.85 {
		t.Fatal("changed text reads as unchanged")
	}

	broken := t.TempDir()
	for _, name := range []string{"index.html", "quotes.html"} {
		body, err := os.ReadFile(filepath.Join(baseDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "index.html" {
			body = []byte(strings.Replace(string(body), "<h1>", `<script>throw new Error("boom from the hardened build")</script><h1>`, 1))
		}
		verifyTestWrite(t, filepath.Join(broken, name), string(body))
	}
	gate = Smoke(context.Background(), tree(baseDir), tree(broken), outs(baseDir), outs(broken), Profile{})
	if gate.Status != GateFail {
		t.Fatalf("throwing head = %s (%s), want fail", gate.Status, gate.Detail)
	}
	joined := strings.Join(gate.Errors, "\n")
	if !strings.Contains(joined, "boom from the hardened build") {
		t.Fatalf("the thrown error is not in the gate errors: %q", gate.Errors)
	}
}

func TestVerify(t *testing.T) {
	for _, tool := range []string{"git", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	dir := t.TempDir()
	verifyTestWrite(t, filepath.Join(dir, "go.mod"), "module fixture\n\ngo 1.21\n")
	verifyTestWrite(t, filepath.Join(dir, "cmd", "app", "main.go"), `package main

import "fmt"

func main() { fmt.Println(quote(2)) }

func quote(n int) int { return n * 21 }
`)
	passTest := `package main

import "testing"

func TestQuote(t *testing.T) {
	if quote(2) != 42 {
		t.Fatalf("quote(2) = %d", quote(2))
	}
}
`
	verifyTestWrite(t, filepath.Join(dir, "cmd", "app", "main_test.go"), passTest)
	verifyTestGit(t, dir, "init", "-q")
	verifyTestGit(t, dir, "config", "user.email", "carbon@example.test")
	verifyTestGit(t, dir, "config", "user.name", "Carbon Test")
	verifyTestGit(t, dir, "add", "-A")
	verifyTestGit(t, dir, "commit", "-q", "-m", "fixture baseline")

	app := store.App{ID: 1, Root: dir}
	plan := Plan{
		AppID:  1,
		Commit: verifyTestGit(t, dir, "rev-parse", "HEAD"),
		Profile: Profile{
			Build: []Command{{Run: "go build ./..."}},
			Test:  []Command{{Run: "go test ./..."}},
		},
		Items: []Item{{ID: TechAPIAuthz, Title: "Object-level auth", Files: []string{"cmd/app/main.go"}}},
	}
	ctx := context.Background()

	// Break a test the baseline passed: every item is broke_app.
	verifyTestWrite(t, filepath.Join(dir, "cmd", "app", "main_test.go"), `package main

import "testing"

func TestQuote(t *testing.T) {
	t.Fatal("the hardened change broke quote")
}
`)
	res, err := Verify(ctx, app, plan, nil, nil)
	if err != nil {
		t.Fatalf("verify broken: %v", err)
	}
	if gate := verifyTestGate(t, res, GateTests); gate.Status != GateFail {
		t.Fatalf("tests gate = %s (%s), want fail", gate.Status, gate.Detail)
	}
	if len(res.Items) != 1 || res.Items[0].Verdict != VerdictBrokeApp {
		t.Fatalf("broken verdicts = %+v, want broke_app", res.Items)
	}
	if res.OK {
		t.Fatal("a broken app was reported OK")
	}
	if !strings.Contains(res.Items[0].Detail, "tests") {
		t.Fatalf("broke_app detail does not name the gate: %q", res.Items[0].Detail)
	}

	// Restore the test without touching the planned file: still open in
	// principle, but the smoke gate is skipped here (nothing is served), so
	// the change cannot be verified.
	verifyTestWrite(t, filepath.Join(dir, "cmd", "app", "main_test.go"), passTest)
	res, err = Verify(ctx, app, plan, nil, nil)
	if err != nil {
		t.Fatalf("verify unchanged: %v", err)
	}
	if gate := verifyTestGate(t, res, GateTests); gate.Status != GatePass {
		t.Fatalf("tests gate = %s (%s), want pass", gate.Status, gate.Detail)
	}
	if len(res.Items) != 1 || res.Items[0].Verdict != VerdictCannotVerify {
		t.Fatalf("unchanged verdicts = %+v, want cannot_verify", res.Items)
	}
	if !strings.Contains(res.Items[0].Detail, "smoke") {
		t.Fatalf("cannot_verify detail does not name the skipped gate: %q", res.Items[0].Detail)
	}
	if !res.OK {
		t.Fatalf("unchanged tree not OK: %+v", res.Gates)
	}

	// Change the planned file: still cannot_verify, because the smoke gate did
	// not run and an auth check cannot be proven from the build anyway.
	verifyTestWrite(t, filepath.Join(dir, "cmd", "app", "main.go"), `package main

import "fmt"

func main() { fmt.Println(quote(2)) }

// quote prices a line at the house rate.
func quote(n int) int { return n * 21 }
`)
	res, err = Verify(ctx, app, plan, []string{TechAPIAuthz}, nil)
	if err != nil {
		t.Fatalf("verify changed: %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Verdict != VerdictCannotVerify {
		t.Fatalf("changed verdicts = %+v, want cannot_verify (gates %+v)", res.Items, res.Gates)
	}
	if !res.OK {
		t.Fatalf("changed tree not OK: %+v", res.Gates)
	}

	// A plan with no baseline commit can only judge the working tree; the item
	// is never closed because there is nothing to compare it with.
	noBase := plan
	noBase.Commit = ""
	res, err = Verify(ctx, app, noBase, nil, nil)
	if err != nil {
		t.Fatalf("verify without a baseline: %v", err)
	}
	if gate := verifyTestGate(t, res, GateBuild); gate.Status != GatePass {
		t.Fatalf("no-baseline build gate = %s (%s), want pass", gate.Status, gate.Detail)
	}
	if gate := verifyTestGate(t, res, GateTests); gate.Status != GatePass {
		t.Fatalf("no-baseline tests gate = %s (%s), want pass", gate.Status, gate.Detail)
	}
	if len(res.Items) != 1 || res.Items[0].Verdict != VerdictCannotVerify {
		t.Fatalf("no-baseline verdicts = %+v, want cannot_verify", res.Items)
	}

	// An id the plan does not have cannot be verified.
	res, err = Verify(ctx, app, plan, []string{"C-not-in-plan"}, nil)
	if err != nil {
		t.Fatalf("verify unknown id: %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Verdict != VerdictCannotVerify {
		t.Fatalf("unknown id verdicts = %+v", res.Items)
	}
}

func TestVerifyPackageGate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stream []string
		want   bool
	}{
		{"electron", []string{StackWeb, StackElectron}, true},
		{"tauri", []string{StackWeb, StackTauri}, true},
		{"web", []string{StackWeb}, false},
	} {
		gate, ok := verifyPackageGate(Profile{Stacks: tc.stream})
		if ok != tc.want {
			t.Fatalf("%s: gate present = %v, want %v", tc.name, ok, tc.want)
		}
		if ok && (gate.Name != GatePackage || gate.Status != GateNotChecked) {
			t.Fatalf("%s: gate = %+v", tc.name, gate)
		}
	}
}

// verifyTestUnprovable is every technique whose control Sentinel cannot read
// from the build; a file diff alone must never close one.
var verifyTestUnprovable = []string{
	TechAPIAuthz, TechAPIShape, TechRateLimit, TechElectronFuses, TechTauriCore,
	TechDotnetAOT, TechJVMR8, TechFlutterObf, TechPyArmor, TechRustStrip,
}

// TestVerifyGates covers the rules that decide when an item may close: build,
// tests and smoke must all vouch for the change, tests may be absent, and a
// diff alone never proves a control Sentinel cannot read from the artifact.
func TestVerifyGates(t *testing.T) {
	baseDir, headDir := t.TempDir(), t.TempDir()
	changed := filepath.Join("src", "auth.go")
	same := filepath.Join("src", "same.go")
	verifyTestWrite(t, filepath.Join(baseDir, changed), "package app\n\nfunc check() bool { return true }\n")
	verifyTestWrite(t, filepath.Join(headDir, changed), "package app\n\nfunc check() bool { return false }\n")
	verifyTestWrite(t, filepath.Join(baseDir, same), "package app\n\nfunc same() bool { return true }\n")
	verifyTestWrite(t, filepath.Join(headDir, same), "package app\n\nfunc same() bool { return true }\n")

	base := &Tree{Dir: baseDir}
	head := &Tree{Dir: headDir}
	out := []BuildOutput{{Kind: "web", Dir: ".", Ran: true, OutDir: headDir}}
	app := store.App{ID: 1, Root: headDir}
	plan := Plan{}
	verdict := func(id string, files []string, gates []Gate) ItemVerdict {
		t.Helper()
		return verifyItem(context.Background(), app, plan, Item{ID: id, Files: files}, gates, base, head, out, nil, nil)
	}
	passGates := func() []Gate {
		return []Gate{
			{Name: GateBuild, Status: GatePass},
			{Name: GateTests, Status: GateSkipped, Detail: "no tests found"},
			{Name: GateSmoke, Status: GatePass},
		}
	}

	// An auth check cannot be proven from the build, so an edited file is not
	// a closed item: a person reviews the commit.
	for _, id := range verifyTestUnprovable {
		got := verdict(id, []string{changed}, passGates())
		if got.Verdict != VerdictCannotVerify {
			t.Fatalf("%s changed = %s (%s), want cannot_verify", id, got.Verdict, got.Detail)
		}
		if !strings.Contains(got.Detail, "can't prove this control from the build") ||
			!strings.Contains(got.Detail, "review the commit") {
			t.Fatalf("%s detail = %q", id, got.Detail)
		}
	}

	// Unchanged files stay open.
	if got := verdict(TechAPIAuthz, []string{same}, passGates()); got.Verdict != VerdictStillOpen {
		t.Fatalf("unchanged = %s (%s), want still_open", got.Verdict, got.Detail)
	}

	// A smoke gate skipped for any reason other than "no tests" leaves the
	// item unproven, even when every file is unchanged.
	smokeSkipped := passGates()
	smokeSkipped[2] = Gate{Name: GateSmoke, Status: GateSkipped, Detail: "no chromium found (install chromium or set SENTINEL_CHROMIUM)"}
	if got := verdict(TechAPIAuthz, []string{same}, smokeSkipped); got.Verdict != VerdictCannotVerify {
		t.Fatalf("skipped smoke = %s (%s), want cannot_verify", got.Verdict, got.Detail)
	} else if !strings.Contains(got.Detail, "smoke") {
		t.Fatalf("skipped smoke detail does not name the gate: %q", got.Detail)
	}

	// A build gate skipped because the baseline build did not run proves
	// nothing either.
	buildSkipped := passGates()
	buildSkipped[0] = Gate{Name: GateBuild, Status: GateSkipped, Detail: "the baseline build did not run: no build command found"}
	if got := verdict(TechAPIAuthz, []string{same}, buildSkipped); got.Verdict != VerdictCannotVerify {
		t.Fatalf("skipped build = %s (%s), want cannot_verify", got.Verdict, got.Detail)
	}

	// Tests skipped because the runner is missing is not "no tests": the
	// change is unproven.
	runnerMissing := passGates()
	runnerMissing[1] = Gate{Name: GateTests, Status: GateSkipped, Detail: "the test runner is not installed: pnpm"}
	if got := verdict(TechAPIAuthz, []string{same}, runnerMissing); got.Verdict != VerdictCannotVerify {
		t.Fatalf("missing runner = %s (%s), want cannot_verify", got.Verdict, got.Detail)
	}
}

// TestVerifyTestsGate proves a failing head suite is never reported as a pass,
// whether the failure is a regression or a test the baseline did not have.
func TestVerifyTestsGate(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no Go toolchain")
	}
	profile := Profile{Test: []Command{{Run: "go test ./..."}}}
	pass := "package fixture\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"add is broken\")\n\t}\n}\n"
	base := testrunDetailed(context.Background(), &Tree{Dir: verifyTestGoModule(t, pass)}, profile)
	if base.Gate.Status != GatePass {
		t.Fatalf("baseline = %s (%s), want pass", base.Gate.Status, base.Gate.Detail)
	}

	// A new failing test that did not exist at the baseline still fails the
	// gate: keeping the suite green is the agent's job.
	newFail := pass + "\nfunc TestPlannedFailure(t *testing.T) {\n\tt.Fatal(\"planned failure\")\n}\n"
	head := testrunDetailed(context.Background(), &Tree{Dir: verifyTestGoModule(t, newFail)}, profile)
	if gate := verifyTestsGate(&base, head); gate.Status != GateFail {
		t.Fatalf("new failing test = %s (%s), want fail", gate.Status, gate.Detail)
	}

	// A baseline-passing test that now fails is named in the detail and the
	// error lines.
	regressed := "package fixture\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tt.Fatal(\"the change broke add\")\n}\n"
	head = testrunDetailed(context.Background(), &Tree{Dir: verifyTestGoModule(t, regressed)}, profile)
	gate := verifyTestsGate(&base, head)
	if gate.Status != GateFail {
		t.Fatalf("regression = %s (%s), want fail", gate.Status, gate.Detail)
	}
	if !strings.Contains(gate.Detail, "tests that passed before now fail") {
		t.Fatalf("regression detail = %q", gate.Detail)
	}
	if joined := strings.Join(gate.Errors, "\n"); !strings.Contains(joined, "fixture TestAdd") {
		t.Fatalf("regression test is not in the errors: %q", gate.Errors)
	}
}

// TestSmokeFixedPortSequential proves the baseline and hardened builds can
// share one fixed port by running one after the other, and that a port another
// process owns is a skip with the sentence a person can act on.
func TestSmokeFixedPortSequential(t *testing.T) {
	for _, tool := range []string{"go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	if _, err := smokeChromium(); err != nil {
		t.Skip("no chromium: ", err)
	}
	port, err := smokeFreePort()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	verifyTestWrite(t, filepath.Join(dir, "go.mod"), "module smokeport\n\ngo 1.21\n")
	verifyTestWrite(t, filepath.Join(dir, "main.go"), fmt.Sprintf(`package main

import (
	"fmt"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body><h1>fixed port fixture</h1></body></html>")
	})
	if err := http.ListenAndServe("127.0.0.1:%d", nil); err != nil {
		panic(err)
	}
}
`, port))
	bin := filepath.Join(dir, "server")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, out)
	}
	tree := &Tree{Dir: dir}
	out := []BuildOutput{{Kind: "go", Dir: ".", Ran: true, Binary: bin}}
	profile := Profile{Serve: []Serve{{Dir: ".", Port: port}}}

	gate := Smoke(context.Background(), tree, tree, out, out, profile)
	if gate.Status != GatePass {
		t.Fatalf("fixed-port smoke = %s (%s) %v", gate.Status, gate.Detail, gate.Errors)
	}
	if gate.Detail != "1 of 1 screens behaved the same" {
		t.Fatalf("detail = %q", gate.Detail)
	}

	// Both sides were stopped; the port is free again.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("port %d is still held after the smoke gate: %v", port, err)
	}
	_ = ln.Close()

	busy, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	gate = Smoke(context.Background(), tree, tree, out, out, profile)
	if gate.Status != GateSkipped {
		t.Fatalf("busy port = %s (%s), want skipped", gate.Status, gate.Detail)
	}
	if want := fmt.Sprintf("port %d is in use; stop the running app and check again", port); gate.Detail != want {
		t.Fatalf("busy port detail = %q, want %q", gate.Detail, want)
	}
}

// TestRunTestsSandboxNote proves the sandbox decision is made by the probe:
// when bwrap cannot start, the suite runs unsandboxed and the gate says so.
func TestRunTestsSandboxNote(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("no bwrap: the unsandboxed path is the only one here")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no Go toolchain")
	}
	bin := t.TempDir()
	broken := filepath.Join(bin, "bwrap")
	verifyTestWrite(t, broken, "#!/bin/sh\nexit 1\n")
	if err := os.Chmod(broken, 0o755); err != nil {
		t.Fatal(err)
	}
	testrunBwrapOnce = sync.Once{}
	testrunBwrapPath = ""
	t.Cleanup(func() {
		testrunBwrapOnce = sync.Once{}
		testrunBwrapPath = ""
	})
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	pass := "package fixture\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"add is broken\")\n\t}\n}\n"
	dir := verifyTestGoModule(t, pass)
	gate := RunTests(context.Background(), &Tree{Dir: dir}, Profile{Test: []Command{{Run: "go test ./..."}}})
	if gate.Status != GatePass {
		t.Fatalf("status = %s (%s), want pass", gate.Status, gate.Detail)
	}
	const note = " (ran without a sandbox: bwrap is not available)"
	if !strings.HasSuffix(gate.Detail, note) {
		t.Fatalf("detail = %q, want the unsandboxed note", gate.Detail)
	}
}
