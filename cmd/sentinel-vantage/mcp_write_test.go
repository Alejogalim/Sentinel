package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

// writeFixVite ships a source map: the scanner flags the config line and the fix
// turns the flag off.
const writeFixVite = "import { defineConfig } from 'vite'\nexport default defineConfig({\n  build: {\n    sourcemap: true,\n  },\n})\n"

// zeroHash is a diff hash no real diff has.
var zeroHash = strings.Repeat("0", 64)

// gitIn runs git in a fixture repo. Only temp repos are passed here.
func gitIn(t *testing.T, repo string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", repo, "-c", "user.email=t@t", "-c", "user.name=t"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// gitFixtureRepo is a committed temp repo with a vite config that ships maps. It
// is never the checkout this test runs from.
func gitFixtureRepo(t *testing.T) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@t")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@t")

	repo := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	checkout := filepath.Dir(filepath.Dir(wd)) // cmd/sentinel-vantage -> the repo root
	if repo == checkout || strings.HasPrefix(repo, checkout+string(filepath.Separator)) {
		t.Fatalf("fixture %s is inside the checkout %s", repo, checkout)
	}
	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"name":"fx","devDependencies":{"vite":"5"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "vite.config.ts"), []byte(writeFixVite), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "init", "-q")
	gitIn(t, repo, "add", "-A")
	gitIn(t, repo, "commit", "-qm", "init")
	return repo
}

// writeFixture is a store with one desktop app whose folder is a git repo, an
// MCP server with every tool, and a temp audit file.
type writeFixture struct {
	env   *mcpEnv
	srv   *mcp.Server
	app   store.App
	repo  string
	audit string
}

func newWriteFixture(t *testing.T) writeFixture {
	t.Helper()
	repo := gitFixtureRepo(t)
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("SENTINEL_MCP_AUDIT", audit)

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	app, err := st.CreateApp(context.Background(), store.App{Name: "fx", Kind: "desktop", Root: repo})
	if err != nil {
		t.Fatal(err)
	}
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{}), writeRoots: []string{repo}}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools(), Resources: env.resources()}
	return writeFixture{env: env, srv: srv, app: app, repo: repo, audit: audit}
}

// callTool runs one tools/call with JSON arguments built from a map.
func (f writeFixture) callTool(t *testing.T, name string, args map[string]any) mcpReply {
	t.Helper()
	b, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	return mcpCall(t, f.srv, 1, name, string(b))
}

// fixArgsFor is the appId and itemId every fix call names.
func (f writeFixture) fixArgsFor(item string) map[string]any {
	return map[string]any{"appId": f.app.ID, "itemId": item}
}

// scanAndFindFix scans the folder and returns the item id of its autofix finding.
func (f writeFixture) scanAndFindFix(t *testing.T) string {
	t.Helper()
	appArg := map[string]any{"appId": f.app.ID}
	if s := f.callTool(t, "scan", appArg); s.isError {
		t.Fatalf("scan failed: %s", s.raw)
	}
	list := f.callTool(t, "list_findings", appArg)
	for _, r := range list.structured["findings"].([]any) {
		row := r.(map[string]any)
		if row["autofix"] == true {
			return row["key"].(string)
		}
	}
	t.Fatalf("no autofix finding after a scan: %s", list.raw)
	return ""
}

func (f writeFixture) fileIs(t *testing.T, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(f.repo, "vite.config.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("vite.config.ts changed:\n%s", got)
	}
}

func TestMCPFixToolsAreListedAndApplyIsAWrite(t *testing.T) {
	f := newWriteFixture(t)
	var out strings.Builder
	if err := f.srv.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnly bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out.String()), &resp); err != nil {
		t.Fatal(err)
	}
	readOnly := map[string]bool{}
	for _, tool := range resp.Result.Tools {
		readOnly[tool.Name] = tool.Annotations.ReadOnly
	}
	for _, name := range []string{"preview_fix", "apply_fix", "verify_fix"} {
		if _, ok := readOnly[name]; !ok {
			t.Errorf("tool %s is not listed", name)
		}
	}
	if readOnly["apply_fix"] {
		t.Error("apply_fix is marked read-only")
	}
	if !readOnly["preview_fix"] {
		t.Error("preview_fix is not marked read-only")
	}
}

// TestMCPFixLoopOnFixture walks the whole loop on a real git repo: preview proves
// the fix on a copy, a dry run and a bad hash change nothing, a real apply lands
// on a fix branch, a repeat is refused, and verify closes it once the fix branch
// is checked out.
func TestMCPFixLoopOnFixture(t *testing.T) {
	f := newWriteFixture(t)
	item := f.scanAndFindFix(t)
	from := gitIn(t, f.repo, "rev-parse", "--abbrev-ref", "HEAD")

	pv := f.callTool(t, "preview_fix", f.fixArgsFor(item))
	if pv.isError {
		t.Fatalf("preview_fix failed: %s", pv.raw)
	}
	hash, _ := pv.structured["diffHash"].(string)
	if len(hash) != 64 {
		t.Fatalf("diffHash = %q, want a SHA-256 hex", hash)
	}
	check, _ := pv.structured["selfCheck"].(map[string]any)
	if check["closed"] != true {
		t.Fatalf("selfCheck = %v, want closed", check)
	}

	// Dry run is the default: the same call without dryRun changes nothing.
	dry := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": hash})
	if dry.isError || dry.structured["applied"] != false || dry.structured["dryRun"] != true {
		t.Fatalf("default apply = %s, want a dry run", dry.raw)
	}
	f.fileIs(t, writeFixVite)

	// A hash that is not the current diff is refused before anything is written.
	stale := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": zeroHash, "dryRun": false})
	if stale.errorCode != "stale_diff" {
		t.Fatalf("wrong hash: code %q, want stale_diff (%s)", stale.errorCode, stale.raw)
	}
	f.fileIs(t, writeFixVite)

	// The real apply commits on a fix branch and leaves the folder where it was.
	real := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": hash, "dryRun": false})
	if real.isError {
		t.Fatalf("apply_fix failed: %s", real.raw)
	}
	branch, _ := real.structured["branch"].(string)
	if !strings.HasPrefix(branch, "sentinel/fix-") {
		t.Fatalf("branch = %q, want sentinel/fix-...", branch)
	}
	if got := gitIn(t, f.repo, "show", branch+":vite.config.ts"); !strings.Contains(got, "sourcemap: false") {
		t.Fatalf("the fix branch does not turn source maps off:\n%s", got)
	}
	if now := gitIn(t, f.repo, "rev-parse", "--abbrev-ref", "HEAD"); now != from {
		t.Fatalf("folder is on %s after apply, want %s (apply leaves the user where they were)", now, from)
	}
	f.fileIs(t, writeFixVite)

	// The same diff again is refused; the next step is verify_fix.
	again := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": hash, "dryRun": false})
	if again.errorCode != "already_applied" {
		t.Fatalf("second apply: code %q, want already_applied (%s)", again.errorCode, again.raw)
	}

	// Before the fix branch is checked out, verify waits for it: no verdict is
	// recorded, so the fix is not counted as a failed check.
	early := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if early.isError || early.structured["verdict"] != "pending_checkout" {
		t.Fatalf("verify before checkout = %s, want pending_checkout", early.raw)
	}

	gitIn(t, f.repo, "checkout", "-q", branch)
	v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if v.isError || v.structured["verdict"] != "closed_source_only" || v.structured["status"] != "applied" {
		t.Fatalf("verify on the fix branch = %s, want closed_source_only and applied (no build was asked for)", v.raw)
	}
	t.Logf("MEASURE: mcp loop on fixture: preview self-check closed=%v, verify=%s", check["closed"], v.structured["verdict"])

	plan := f.callTool(t, "get_fix_plan", map[string]any{"appId": f.app.ID})
	for _, raw := range plan.structured["items"].([]any) {
		it := raw.(map[string]any)
		if it["itemId"] == item && it["status"] != "verified" {
			t.Errorf("plan status for the fixed item = %v, want verified", it["status"])
		}
	}

	// Every call above is in the audit file. No line holds a diff or a value.
	b, err := os.ReadFile(f.audit)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 5 {
		t.Fatalf("audit has %d lines, want at least 5", len(lines))
	}
	for _, line := range lines {
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("audit line is not JSON: %v: %s", err, line)
		}
	}
	if strings.Contains(string(b), "@@") || strings.Contains(string(b), "sourcemap") {
		t.Fatalf("audit holds diff text:\n%s", b)
	}
	if info, err := os.Stat(f.audit); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode = %v, want 0600 (%v)", info.Mode().Perm(), err)
	}
}

// A branch apply is not in the folder until the branch is checked out. verify
// says pending_checkout both times, records no verdict, and does not count the
// wait as a failed check. Once the branch is switched to, it closes.
func TestMCPVerifyAfterBranchApplyIsPending(t *testing.T) {
	f := newWriteFixture(t)
	item := f.scanAndFindFix(t)
	pv := f.callTool(t, "preview_fix", f.fixArgsFor(item))
	if pv.isError {
		t.Fatalf("preview_fix failed: %s", pv.raw)
	}
	hash, _ := pv.structured["diffHash"].(string)

	real := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": hash, "dryRun": false})
	if real.isError {
		t.Fatalf("apply_fix failed: %s", real.raw)
	}
	branch, _ := real.structured["branch"].(string)
	if !strings.HasPrefix(branch, "sentinel/fix-") {
		t.Fatalf("branch = %q, want sentinel/fix-...", branch)
	}
	wantNext := "git switch " + branch + " (or merge it), then verify_fix"
	if real.structured["next"] != wantNext {
		t.Fatalf("apply next = %v, want %q", real.structured["next"], wantNext)
	}

	for i := 0; i < 2; i++ {
		v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
		if v.isError || v.structured["verdict"] != "pending_checkout" || v.structured["branch"] != branch {
			t.Fatalf("verify %d before checkout = %s, want pending_checkout on %s", i+1, v.raw, branch)
		}
		if v.structured["status"] == "needs_human" {
			t.Fatalf("verify %d before checkout reached needs_human: %s", i+1, v.raw)
		}
	}
	rows, err := f.env.st.LedgerFor(context.Background(), f.app.ID, item)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[len(rows)-1].VerifyCount != 0 {
		t.Fatalf("ledger after pending verifies = %+v, want verify_count 0", rows)
	}

	gitIn(t, f.repo, "switch", "-q", branch)
	v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if v.isError || v.structured["verdict"] != "closed_source_only" || v.structured["status"] != "applied" {
		t.Fatalf("verify after git switch = %s, want closed_source_only and applied (no build was asked for)", v.raw)
	}
}

func TestMCPApplyWithoutAWriteRootIsReadOnly(t *testing.T) {
	f := newWriteFixture(t)
	item := f.scanAndFindFix(t)
	f.env.writeRoots = nil

	got := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": zeroHash, "dryRun": false})
	if got.errorCode != "read_only" {
		t.Fatalf("apply with no --write roots: code %q, want read_only (%s)", got.errorCode, got.raw)
	}
	f.fileIs(t, writeFixVite)
}

func TestMCPApplyOnAnAppWithNoFolderIsRefused(t *testing.T) {
	f := newWriteFixture(t)
	app, err := f.env.st.CreateApp(context.Background(), store.App{Name: "web", Kind: "web", URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	got := f.callTool(t, "apply_fix", map[string]any{"appId": app.ID, "itemId": "D-aaaaaaaaaaaa", "diffHash": zeroHash, "dryRun": false})
	if got.errorCode != "no_folder" {
		t.Fatalf("apply on a folder-less app: code %q, want no_folder (%s)", got.errorCode, got.raw)
	}
}

// Two failed checks send an item to a person: the apply is refused before any
// diff is rebuilt, so the item does not even need to exist in a scan.
func TestMCPNeedsHumanAfterTwoFailedVerifications(t *testing.T) {
	f := newWriteFixture(t)
	item := f.scanAndFindFix(t)
	for i := 0; i < 2; i++ {
		v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
		if v.isError || v.structured["verdict"] != "still_open" {
			t.Fatalf("verify %d = %s, want still_open", i+1, v.raw)
		}
	}
	got := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": zeroHash, "dryRun": false})
	if got.errorCode != "needs_human" {
		t.Fatalf("apply after two failed checks: code %q, want needs_human (%s)", got.errorCode, got.raw)
	}
	f.fileIs(t, writeFixVite)
}

func TestMCPVerifyRefusesAnItemNeverSeen(t *testing.T) {
	f := newWriteFixture(t)
	got := f.callTool(t, "verify_fix", f.fixArgsFor("D-aaaaaaaaaaaa"))
	if got.errorCode != "not_found" {
		t.Fatalf("verify of an unknown item: code %q, want not_found (%s)", got.errorCode, got.raw)
	}
}

func TestMCPRedTeamItemsAreNotAutofixedAndNeedALiveAddress(t *testing.T) {
	f := newWriteFixture(t)
	pv := f.callTool(t, "preview_fix", f.fixArgsFor("R-aaaaaaaaaaaa"))
	if pv.errorCode != "no_autofix" {
		t.Fatalf("preview of a Red Team item: code %q, want no_autofix", pv.errorCode)
	}
	v := f.callTool(t, "verify_fix", f.fixArgsFor("R-aaaaaaaaaaaa"))
	if v.errorCode != "no_url" {
		t.Fatalf("verify of a Red Team item on a folder app: code %q, want no_url (%s)", v.errorCode, v.raw)
	}
}

func TestMCPWritableResistsTraversalAndSymlinks(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "app")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	link := filepath.Join(root, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		roots []string
		dir   string
		want  bool
	}{
		{"inside a write root", []string{root}, inside, true},
		{"the write root itself", []string{root}, root, true},
		{"a sibling reached by ..", []string{inside}, filepath.Join(inside, "..", "app2"), false},
		{"the parent of a write root", []string{inside}, root, false},
		{"a symlink out of the root", []string{root}, link, false},
		{"no write roots", nil, inside, false},
		{"an empty write root is not the working directory", []string{""}, inside, false},
	}
	for _, c := range cases {
		env := &mcpEnv{writeRoots: c.roots}
		if got := env.writable(c.dir); got != c.want {
			t.Errorf("%s: writable = %v, want %v", c.name, got, c.want)
		}
	}
}
