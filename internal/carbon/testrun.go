package carbon

// Gate B: run the project's own test commands on a throwaway tree.
//
// The commands come from the profile, which read them from the project's
// manifests; nothing here invents one. Go runs with -json so the gate can name
// the tests that passed and failed, which is what lets Verify compare the
// hardened tree with the baseline test by test. Every other runner is parsed
// best-effort for its summary line and otherwise judged by its exit code.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// testrunTimeout bounds the whole gate; a suite that needs longer than
	// this is not a suite a person waits for after a change.
	testrunTimeout = 8 * time.Minute
	// testrunMaxOut caps the output kept for parsing. A large -json stream is
	// megabytes; the cap only drops the tail, which still holds the summary.
	testrunMaxOut = 32 << 20
	// testrunMaxErr caps the actionable lines a gate carries.
	testrunMaxErr = 10
)

// testrunReport is a gate plus the per-test result behind it. Tests is nil when
// the runner gave no per-test lines, which is when Verify falls back to counts.
type testrunReport struct {
	Gate  Gate
	Tests map[string]bool
}

// RunTests runs every test command in p on t. A tree with no command, or a
// profile that names none, is skipped as "no tests found": never a pass.
func RunTests(ctx context.Context, t *Tree, p Profile) Gate {
	return testrunDetailed(ctx, t, p).Gate
}

// testrunDetailed is RunTests with the per-test results Verify compares.
func testrunDetailed(ctx context.Context, t *Tree, p Profile) testrunReport {
	gate := Gate{Name: GateTests}
	skip := func(format string, args ...any) testrunReport {
		gate.Status = GateSkipped
		gate.Detail = fmt.Sprintf(format, args...)
		return testrunReport{Gate: gate}
	}
	if t == nil {
		return skip("no tests found")
	}
	if len(p.Test) == 0 {
		return skip("no tests found")
	}
	if _, err := os.Stat(t.Dir); err != nil {
		return skip("the tree cannot be read: %v", err)
	}

	ctx, cancel := context.WithTimeout(ctx, testrunTimeout)
	defer cancel()

	start := time.Now()
	var (
		passed, total int
		countsKnown   bool
		tests         map[string]bool
		perTest       bool
		failed        bool
		timedOut      bool
		unsandboxed   bool
		missing       string
		errs          []string
		commands      []string
	)
	addErr := func(line string) {
		line = strings.TrimSpace(line)
		if line == "" || len(errs) >= testrunMaxErr {
			return
		}
		for _, have := range errs {
			if have == line {
				return
			}
		}
		errs = append(errs, line)
	}

commands:
	for _, c := range p.Test {
		if strings.TrimSpace(c.Run) == "" {
			continue
		}
		dir := t.Dir
		if c.Dir != "" && c.Dir != "." {
			dir = filepath.Join(t.Dir, c.Dir)
		}
		argv, jsonMode := testrunArgv(c.Run)
		commands = append(commands, c.Run)

		out, err, sandboxed := testrunRunCommand(ctx, t.Dir, dir, argv)
		if !sandboxed {
			unsandboxed = true
		}
		if ctx.Err() == context.DeadlineExceeded {
			timedOut = true
			failed = true
			addErr(fmt.Sprintf("%s: timed out after %s", c.Run, testrunTimeout))
			break commands
		}
		if err != nil {
			var exit *exec.ExitError
			if errors.Is(err, exec.ErrNotFound) {
				missing = argv[0]
				break commands
			}
			if !errors.As(err, &exit) {
				addErr(fmt.Sprintf("%s: %v", c.Run, err))
			}
			failed = true
		}

		if jsonMode {
			got := testrunParseGo(out)
			if got.known {
				countsKnown = true
				passed += got.passed
				total += got.total
				perTest = true
				if tests == nil {
					tests = make(map[string]bool, len(got.tests))
				}
				for name, ok := range got.tests {
					tests[name] = ok
				}
				if got.failed > 0 {
					failed = true
				}
				for _, line := range got.errors {
					addErr(line)
				}
			}
			continue
		}

		gotPassed, gotFailed, gotTotal := testrunParseCounts(string(out))
		if gotTotal > 0 {
			countsKnown = true
			passed += gotPassed
			total += gotTotal
			if gotFailed > 0 {
				failed = true
			}
		}
		if err != nil || gotFailed > 0 {
			for _, line := range testrunParseErrors(string(out)) {
				addErr(line)
			}
		}
	}

	if len(commands) == 0 {
		return skip("no tests found")
	}
	if missing != "" {
		return skip("the test runner is not installed: %s", missing)
	}

	gate.Command = strings.Join(commands, " && ")
	gate.Seconds = time.Since(start).Seconds()
	gate.Passed = passed
	gate.Total = total
	switch {
	case timedOut:
		gate.Status = GateFail
		gate.Detail = fmt.Sprintf("tests timed out after %s", testrunTimeout)
	case failed:
		gate.Status = GateFail
		if countsKnown && total > 0 {
			gate.Detail = fmt.Sprintf("%d of %d tests passed", passed, total)
		} else {
			gate.Detail = "the test command failed"
		}
	default:
		gate.Status = GatePass
		if countsKnown && total > 0 {
			gate.Detail = fmt.Sprintf("%d of %d tests passed", passed, total)
		} else {
			gate.Detail = "the test command passed (the runner printed no counts)"
		}
	}
	gate.Errors = errs
	if unsandboxed {
		gate.Detail += " (ran without a sandbox: bwrap is not available)"
	}
	if !perTest {
		tests = nil
	}
	return testrunReport{Gate: gate, Tests: tests}
}

// testrunArgv turns a manifest command into an argv. A Go test command gets
// -json appended once, so the gate can count tests by name; anything else runs
// through a shell, which is how the script was written.
func testrunArgv(run string) ([]string, bool) {
	fields := strings.Fields(run)
	if len(fields) >= 2 && fields[0] == "go" && fields[1] == "test" {
		for _, f := range fields {
			if f == "-json" {
				return fields, true
			}
		}
		return append(fields, "-json"), true
	}
	return []string{"sh", "-c", run}, false
}

// testrunRunCommand runs one command inside the tree. It leads its own process
// group so a runner that leaves workers behind cannot outlive the gate, and it
// runs under bwrap when the machine can start one: no network, the root
// read-only, only the tree and a scratch folder writable. Whether bwrap works
// is decided once per process (testrunBwrap); a sandboxed run that fails is a
// test failure, never an excuse to retry without the sandbox.
func testrunRunCommand(ctx context.Context, treeDir, dir string, argv []string) ([]byte, error, bool) {
	work, err := os.MkdirTemp("", "sentinel-carbon-tests-*")
	if err != nil {
		return nil, err, testrunBwrap() != ""
	}
	defer os.RemoveAll(work)
	tmp := filepath.Join(work, "tmp")
	// The Go build cache is shared between runs and bound into the sandbox, so
	// a suite does not recompile the world on every gate.
	cache := filepath.Join(os.TempDir(), "sentinel-carbon-gocache")
	npmCache := filepath.Join(work, "npm-cache")
	for _, d := range []string{tmp, cache, npmCache} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err, testrunBwrap() != ""
		}
	}
	env := append(os.Environ(),
		"CI=1",
		"TMPDIR="+tmp,
		"GOCACHE="+cache,
		"npm_config_cache="+npmCache,
	)
	prefix := testrunSandbox(work, treeDir, dir, cache)

	full := append(append([]string{}, prefix...), argv...)
	cmd := exec.CommandContext(ctx, full[0], full[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	out := &testrunBuffer{max: testrunMaxOut}
	cmd.Stdout, cmd.Stderr = out, out
	runErr := cmd.Run()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return out.buf, runErr, prefix != nil
}

// testrunBwrapProbe is the sandbox command that decides, once, whether bwrap
// can confine a run on this machine. It mirrors the flags the real sandbox
// uses, so a partial install (a bwrap that cannot unshare the network, say) is
// not mistaken for a working one.
var testrunBwrapProbe = []string{"--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "true"}

var (
	testrunBwrapOnce sync.Once
	testrunBwrapPath string
)

// testrunBwrap returns the bwrap path when a probe proves it can start a
// sandbox, or "" when it is missing or cannot start. A probe failure is a
// property of the machine, not of the command being run, so it is cached: a
// suite of twenty commands does not retry a broken sandbox twenty times.
func testrunBwrap() string {
	testrunBwrapOnce.Do(func() {
		path, err := exec.LookPath("bwrap")
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, path, testrunBwrapProbe...).Run(); err != nil {
			return
		}
		testrunBwrapPath = path
	})
	return testrunBwrapPath
}

// testrunSandbox is the bwrap command line that confines a test run: no
// network, the filesystem read-only except the scratch folder and the copy
// being tested, which the runner may write to because it is thrown away. It is
// nil when bwrap is not installed or its probe failed.
func testrunSandbox(work, treeDir, dir, cache string) []string {
	bwrap := testrunBwrap()
	if bwrap == "" {
		return nil
	}
	args := []string{bwrap, "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
		"--bind", work, work}
	if treeDir != "" && strings.HasPrefix(treeDir, "/") {
		args = append(args, "--bind", treeDir, treeDir)
	}
	if cache != "" && strings.HasPrefix(cache, "/") {
		args = append(args, "--bind", cache, cache)
	}
	return append(args, "--chdir", dir, "--")
}

// testrunBuffer keeps the first max bytes written to it.
type testrunBuffer struct {
	max int
	buf []byte
}

func (b *testrunBuffer) Write(p []byte) (int, error) {
	if room := b.max - len(b.buf); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		b.buf = append(b.buf, p[:room]...)
	}
	return len(p), nil
}

// String is the captured output, for an error line.
func (b *testrunBuffer) String() string { return string(b.buf) }

// testrunGoResult is what one -json stream said.
type testrunGoResult struct {
	passed, failed, total int
	tests                 map[string]bool
	errors                []string
	known                 bool
}

// testrunParseGo counts test-level pass/fail events in a Go -json stream. A
// package that failed to build reports its compiler lines, which is the only
// actionable text in that case.
func testrunParseGo(out []byte) testrunGoResult {
	res := testrunGoResult{tests: map[string]bool{}}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var ev struct {
			Action  string
			Package string
			Test    string
			Output  string
		}
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		switch ev.Action {
		case "pass", "fail":
			if ev.Test == "" {
				continue
			}
			res.known = true
			name := ev.Test
			if ev.Package != "" {
				name = ev.Package + " " + ev.Test
			}
			ok := ev.Action == "pass"
			res.tests[name] = ok
			if ok {
				res.passed++
			} else {
				res.failed++
				res.errors = append(res.errors, "FAIL "+name)
			}
		case "output":
			if ev.Test != "" || !testrunGoErrorLine(ev.Output) {
				continue
			}
			res.errors = append(res.errors, strings.TrimSpace(ev.Output))
		}
	}
	res.total = res.passed + res.failed
	if len(res.errors) > testrunMaxErr {
		res.errors = res.errors[:testrunMaxErr]
	}
	return res
}

// testrunGoErrorLine reports a package-level output line that explains a
// failure: compiler diagnostics and the test binary's own failure lines.
var testrunGoErrorLineRe = regexp.MustCompile(`(?i)(?:\.go:\d+:|^# |FAIL\b|panic:|cannot |undefined:|build failed)`)

func testrunGoErrorLine(line string) bool {
	return testrunGoErrorLineRe.MatchString(strings.TrimSpace(line))
}

// testrunCountsLine is a summary line of the common JS reporters: vitest and
// jest both start it with "Tests" (jest with a colon).
var (
	testrunCountsLine = regexp.MustCompile(`^Tests[\s:]`)
	testrunCount      = regexp.MustCompile(`(\d+)\s+(passed|failed|skipped|pending|todo|total)`)
	testrunParenTotal = regexp.MustCompile(`\((\d+)\)\s*$`)
)

// testrunParseCounts reads the passed/failed/total numbers a JS runner printed.
// It returns zeros when no summary line is present, which makes the gate fall
// back to the exit code.
func testrunParseCounts(out string) (passed, failed, total int) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !testrunCountsLine.MatchString(line) {
			continue
		}
		p, f, t := 0, 0, 0
		for _, m := range testrunCount.FindAllStringSubmatch(line, -1) {
			n := 0
			fmt.Sscanf(m[1], "%d", &n)
			switch m[2] {
			case "passed":
				p += n
			case "failed":
				f += n
			case "total":
				t += n
			}
		}
		if t == 0 {
			if m := testrunParenTotal.FindStringSubmatch(line); m != nil {
				fmt.Sscanf(m[1], "%d", &t)
			}
		}
		if t == 0 {
			t = p + f
		}
		passed, failed, total = p, f, t
	}
	return passed, failed, total
}

// testrunErrorLine keeps the lines of a JS runner's output that name a failure.
var testrunErrorLine = regexp.MustCompile(`(?i)(?:✗|×|FAIL\s|●|AssertionError|Error:|expect\(received\))`)

// testrunParseErrors picks the actionable failure lines out of a JS runner's
// output, bounded and deduplicated.
func testrunParseErrors(out string) []string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !testrunErrorLine.MatchString(line) {
			continue
		}
		line = testrunOneLine(line, 200)
		dup := false
		for _, have := range lines {
			if have == line {
				dup = true
				break
			}
		}
		if !dup {
			lines = append(lines, line)
		}
		if len(lines) >= testrunMaxErr {
			break
		}
	}
	return lines
}

// testrunOneLine collapses whitespace and caps one error line.
func testrunOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max-1] + "…"
	}
	return s
}
