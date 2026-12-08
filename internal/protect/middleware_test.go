package protect

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/maze"
)

// middlewareTestSource is the companion test the generated file is compiled
// with inside the temp module. It exercises exactly what the plan promises: the
// index lists decoys, a decoy body is served with the right headers, an unknown
// path under the prefix is a 404, and a bad signature is a 404 too.
const middlewareTestSource = `package trapcheck

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func serve(t *testing.T) http.Handler {
	t.Helper()
	return sentinelTrap()
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestIndexListsDecoys(t *testing.T) {
	rec := get(t, serve(t), sentinelTrapPrefix+"/")
	if rec.Code != http.StatusOK {
		t.Fatalf("index status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Fatalf("index X-Robots-Tag = %q", got)
	}
	body := rec.Body.String()
	for _, want := range []string{"<a href=", "Export index"} {
		if !strings.Contains(body, want) {
			t.Fatalf("index body does not carry %q:\n%s", want, body)
		}
	}
}

func TestDecoyBodyAndHeaders(t *testing.T) {
	rec := get(t, serve(t), trapDecoyRoute)
	if rec.Code != http.StatusOK {
		t.Fatalf("decoy status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); !strings.Contains(got, trapDecoyMark) {
		t.Fatalf("decoy body does not carry its canary:\n%s", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := rec.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Fatalf("X-Robots-Tag = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
}

func TestOffRouteIs404(t *testing.T) {
	for _, path := range []string{sentinelTrapPrefix + "/not-a-decoy", "/elsewhere", "/"} {
		if rec := get(t, serve(t), path); rec.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	sentinelTrap().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, sentinelTrapPrefix+"/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST status = %d, want 404", rec.Code)
	}
}

func TestBadSignatureFailsClosed(t *testing.T) {
	sig := filepath.Join(".sentinel", "trap.json.sig")
	original, err := os.ReadFile(sig)
	if err != nil {
		t.Fatalf("read signature: %v", err)
	}
	if err := os.WriteFile(sig, []byte("bm90IGEgc2lnbmF0dXJl"), 0o644); err != nil {
		t.Fatalf("write signature: %v", err)
	}
	defer os.WriteFile(sig, original, 0o644)
	if rec := get(t, serve(t), trapDecoyRoute); rec.Code != http.StatusNotFound {
		t.Fatalf("tampered content status = %d, want 404", rec.Code)
	}
}

// TestStalePrefixFailsClosed covers a trap file published for a different path:
// the middleware serves only the prefix it was generated with, so content for
// another one is a 404 rather than a decoy on an unregistered route.
func TestStalePrefixFailsClosed(t *testing.T) {
	path := filepath.Join(".sentinel", "trap.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read content: %v", err)
	}
	edited := strings.Replace(string(original), "\"prefix\": \""+sentinelTrapPrefix+"\"", "\"prefix\": \"/other-path\"", 1)
	if edited == string(original) {
		t.Fatal("the fixture does not carry the prefix the test edits")
	}
	if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
		t.Fatalf("write content: %v", err)
	}
	defer os.WriteFile(path, original, 0o644)
	if rec := get(t, serve(t), trapDecoyRoute); rec.Code != http.StatusNotFound {
		t.Fatalf("stale content status = %d, want 404", rec.Code)
	}
}

func TestMissingContentIs404(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SENTINEL_TRAP_FILE", filepath.Join(dir, "absent.json"))
	if rec := get(t, serve(t), trapDecoyRoute); rec.Code != http.StatusNotFound {
		t.Fatalf("missing content status = %d, want 404", rec.Code)
	}
}

// TestTrapPathEnv wins over the working directory, so a deployment can keep the
// content outside the app folder.
func TestTrapPathEnv(t *testing.T) {
	t.Setenv("SENTINEL_TRAP_FILE", "/tmp/elsewhere.json")
	if got := sentinelTrapPath(); got != "/tmp/elsewhere.json" {
		t.Fatalf("sentinelTrapPath = %q", got)
	}
}
`

// TestGeneratedGoMiddleware runs the generated file for real: it writes the
// middleware plus a companion test into a temp module, plants a signed trap file
// and runs `go test` there. A template that stops compiling, or a handler that
// stops failing closed, fails here.
func TestGeneratedGoMiddleware(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the generated-module build in -short mode")
	}
	pub, priv := newKey(t)
	const prefix = "/legacy-export"
	src := goMiddleware("trapcheck", prefix, pub)
	if !strings.Contains(src, "package trapcheck") {
		t.Fatalf("the generated file does not carry its package clause:\n%s", firstLines(src, 3))
	}

	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("go.mod", "module trapcheck\n\ngo 1.22\n")
	write("sentinel_trap.go", src)

	// The trap content the module's test serves: one decoy the test looks for.
	tf := TrapFile{
		V: 1, App: "Tradequote", Prefix: prefix, Rotation: "2026-12-08",
		Decoys: []maze.Decoy{{
			Route: prefix + "/ledger-alias", Kind: maze.DecoyEndpoint,
			Body: `{"alias":"ledger-v7","canary":"trapDecoyMark"}`, Canary: "trapDecoyMark",
		}},
	}
	if _, err := WriteTrap(dir, tf, priv); err != nil {
		t.Fatalf("WriteTrap: %v", err)
	}

	// The companion test needs to know the route and the mark it expects.
	companion := strings.NewReplacer(
		"trapDecoyRoute", strconvQuote(prefix+"/ledger-alias"),
		"trapDecoyMark", strconvQuote("trapDecoyMark"),
	).Replace(middlewareTestSource)
	write("middleware_test.go", companion)

	cmd := exec.Command("go", "test", "-count=1", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GO111MODULE=on")
	done := make(chan struct{})
	var out []byte
	var runErr error
	go func() {
		out, runErr = cmd.CombinedOutput()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(90 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("go test in the temp module did not finish in 90s")
	}
	if runErr != nil {
		t.Fatalf("the generated middleware does not pass its own test: %v\n%s", runErr, out)
	}
}

// TestGeneratedGoMiddlewareBuildsSeparately also runs `go build`, so a template
// that only compiles as part of a test harness is caught.
func TestGeneratedGoMiddlewareBuildsSeparately(t *testing.T) {
	pub, _ := newKey(t)
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":           "module trapcheck\n\ngo 1.22\n",
		"sentinel_trap.go": goMiddleware("trapcheck", "/archive-v1", pub),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	cmd := exec.Command("go", "build", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GO111MODULE=on")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build on the generated middleware: %v\n%s", err, out)
	}
}

// TestGeneratedExpressMiddlewareText checks both Express variants' text: the
// prefix and the public key are embedded, each exports sentinelTrap the way its
// module system expects, and the verification failure path answers 404 rather
// than serving anything.
func TestGeneratedExpressMiddlewareText(t *testing.T) {
	pub, _ := newKey(t)
	const prefix = "/legacy-export"
	key := base64.StdEncoding.EncodeToString(pub)

	shared := []string{
		`const TRAP_PREFIX = "/legacy-export"`,
		`const TRAP_PUBLIC_KEY = "` + key + `"`,
		"function sentinelTrap(req, res, next)",
		"verify(null, raw, key, sig)",
		"X-Robots-Tag",
		"no-store",
		"sentinel-trap hit ",
		"SENTINEL_TRAP_FILE",
		".sentinel/trap.json",
	}
	for name, src := range map[string]string{
		ExpressMiddleware: expressMiddleware(prefix, pub, false),
		ExpressCJS:        expressMiddleware(prefix, pub, true),
	} {
		for _, want := range shared {
			if !strings.Contains(src, want) {
				t.Fatalf("%s does not contain %q", name, want)
			}
		}
		// Fail closed: every path out of the loader that is not a verified file
		// ends in a 404, never in a body.
		if strings.Count(src, "res.status(404)") < 3 {
			t.Fatalf("%s has %d fail-closed sends, want at least 3", name, strings.Count(src, "res.status(404)"))
		}
	}

	esm := expressMiddleware(prefix, pub, false)
	for _, want := range []string{"import { readFile, stat } from 'node:fs/promises'", "import { verify, createPublicKey } from 'node:crypto'", "export { sentinelTrap }"} {
		if !strings.Contains(esm, want) {
			t.Fatalf("the ESM variant does not contain %q", want)
		}
	}
	if strings.Contains(esm, "module.exports") || strings.Contains(esm, "require(") {
		t.Fatal("the ESM variant carries CommonJS syntax")
	}

	cjs := expressMiddleware(prefix, pub, true)
	for _, want := range []string{"const { readFile, stat } = require('node:fs/promises')", "const { verify, createPublicKey } = require('node:crypto')", "module.exports = { sentinelTrap }"} {
		if !strings.Contains(cjs, want) {
			t.Fatalf("the CommonJS variant does not contain %q", want)
		}
	}
	if strings.Contains(cjs, "export {") || strings.Contains(cjs, "import {") {
		t.Fatal("the CommonJS variant carries ES module syntax")
	}
}

// TestGeneratedExpressMiddlewareParses runs `node --check` on both variants when
// node is on PATH, so a template that stops being valid JavaScript is caught.
// Skipped otherwise: the frontend build is not a test dependency of the Go
// package.
func TestGeneratedExpressMiddlewareParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not on PATH")
	}
	pub, _ := newKey(t)
	for name, src := range map[string]string{
		ExpressMiddleware: expressMiddleware("/legacy-export", pub, false),
		ExpressCJS:        expressMiddleware("/legacy-export", pub, true),
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		cmd := exec.Command(node, "--check", path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("node --check %s: %v\n%s", name, err, out)
		}
	}
}

// TestGoMiddlewareFormats pins that the emitted Go is gofmt'd: a file written into
// someone's tree has to look like Go they wrote.
func TestGoMiddlewareFormats(t *testing.T) {
	pub, _ := newKey(t)
	src := goMiddleware("main", "/legacy-export", pub)
	if strings.Contains(src, tagMark) {
		t.Fatal("the generated file still carries a struct-tag marker")
	}
	if strings.Contains(src, "\t \t") {
		t.Fatal("the generated file is not formatted")
	}
	if !strings.Contains(src, "`json:\"route\"`") {
		t.Fatalf("the generated file has no struct tags:\n%s", firstLines(src, 30))
	}
}

// firstLines is a test helper for error messages.
func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// strconvQuote quotes s for the companion test's source.
func strconvQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// TestGeneratedMiddlewareIsASCII pins what a file written into someone's tree has
// to be: plain ASCII, so every reader, tool and terminal sees the same bytes.
func TestGeneratedMiddlewareIsASCII(t *testing.T) {
	pub, _ := newKey(t)
	for name, src := range map[string]string{
		GoMiddlewareName:  goMiddleware("main", "/legacy-export", pub),
		ExpressMiddleware: expressMiddleware("/legacy-export", pub, false),
		ExpressCJS:        expressMiddleware("/legacy-export", pub, true),
	} {
		for _, r := range src {
			if r > '~' || (r < ' ' && r != '\n' && r != '\t') {
				t.Fatalf("%s carries %q (U+%04X)", name, r, r)
			}
		}
	}
}

// TestGeneratedMiddlewareHasNoFormatWreckage catches the classic template bug: a
// verb count mismatch leaves "%!s(MISSING)" in a file the user then compiles.
func TestGeneratedMiddlewareHasNoFormatWreckage(t *testing.T) {
	pub, _ := newKey(t)
	for name, src := range map[string]string{
		GoMiddlewareName:  goMiddleware("main", "/legacy-export", pub),
		ExpressMiddleware: expressMiddleware("/legacy-export", pub, false),
		ExpressCJS:        expressMiddleware("/legacy-export", pub, true),
	} {
		if strings.Contains(src, "%!") || strings.Contains(src, "%[") {
			t.Fatalf("%s carries format wreckage:\n%s", name, firstLines(src, 12))
		}
		if strings.Contains(src, "%") {
			t.Fatalf("%s still carries a stray percent sign", name)
		}
	}
}
