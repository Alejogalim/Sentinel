package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// itemsTSEntry is the app entry Tripwire plants its module behind.
const itemsTSEntry = "import { boot } from './boot'\nboot()\n"

// itemsFixture is writeFixture over a repo the caller made, so a test can give it
// a source tree (Tripwire needs an entry file) and still get a store and an
// MCP server with every tool.
func itemsFixture(t *testing.T, repo string) writeFixture {
	t.Helper()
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

// TestMCPHardenBuildPreviewApplyVerify: a Vite config that ships maps is hardened
// on a fix branch, the self-check proves it on a copy, verify closes it once the
// branch is checked out, and a repeat says there is nothing left to do.
func TestMCPHardenBuildPreviewApplyVerify(t *testing.T) {
	f := newWriteFixture(t)
	pv := f.callTool(t, "harden_build", map[string]any{"appId": f.app.ID})
	if pv.isError {
		t.Fatalf("harden_build failed: %s", pv.raw)
	}
	if pv.structured["itemId"] != itemHardenBuild {
		t.Fatalf("itemId = %v, want H-build", pv.structured["itemId"])
	}
	hash, _ := pv.structured["diffHash"].(string)
	if len(hash) != 64 {
		t.Fatalf("diffHash = %q, want a SHA-256 hex", hash)
	}
	check, _ := pv.structured["selfCheck"].(map[string]any)
	if check["closed"] != true {
		t.Fatalf("selfCheck = %v, want closed", check)
	}
	t.Logf("MEASURE: harden_build self-check closed=%v", check["closed"])

	real := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": itemHardenBuild, "diffHash": hash, "dryRun": false})
	if real.isError {
		t.Fatalf("apply_fix on H-build failed: %s", real.raw)
	}
	branch, _ := real.structured["branch"].(string)
	if !strings.HasPrefix(branch, "sentinel/fix-") {
		t.Fatalf("branch = %q, want sentinel/fix-...", branch)
	}
	got := gitIn(t, f.repo, "show", branch+":vite.config.ts")
	if !strings.Contains(got, "sourcemap: false") || !strings.Contains(got, "esbuild: {") {
		t.Fatalf("the fix branch is not hardened:\n%s", got)
	}
	f.fileIs(t, writeFixVite)

	early := f.callTool(t, "verify_fix", f.fixArgsFor(itemHardenBuild))
	if early.isError || early.structured["verdict"] != "pending_checkout" {
		t.Fatalf("verify before checkout = %s, want pending_checkout", early.raw)
	}

	gitIn(t, f.repo, "checkout", "-q", branch)
	v := f.callTool(t, "verify_fix", f.fixArgsFor(itemHardenBuild))
	if v.isError || v.structured["verdict"] != "closed" || v.structured["status"] != "verified" {
		t.Fatalf("verify on the fix branch = %s, want closed and verified", v.raw)
	}

	again := f.callTool(t, "harden_build", map[string]any{"appId": f.app.ID})
	if again.errorCode != "no_autofix" {
		t.Fatalf("harden_build after the fix: code %q, want no_autofix (%s)", again.errorCode, again.raw)
	}

	b, err := os.ReadFile(f.audit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"itemId":"H-build"`) {
		t.Errorf("audit does not record the H-build calls:\n%s", b)
	}
	if strings.Contains(string(b), "@@") || strings.Contains(string(b), "esbuild") {
		t.Errorf("audit holds diff text:\n%s", b)
	}
}

// TestMCPHardenBuildNeedsAFolder: a URL-only app has nothing to harden, and the
// refusal says so before anything else is looked at.
func TestMCPHardenBuildNeedsAFolder(t *testing.T) {
	f := newWriteFixture(t)
	app, err := f.env.st.CreateApp(context.Background(), store.App{Name: "web", Kind: "web", URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	got := f.callTool(t, "harden_build", map[string]any{"appId": app.ID})
	if got.errorCode != "no_folder" {
		t.Fatalf("harden_build on a folder-less app: code %q, want no_folder (%s)", got.errorCode, got.raw)
	}
}

// TestMCPPlantCanariesPreviewApplyVerify: the canaries are planted on a fix branch,
// the self-check finds every mark on a copy, verify closes it once the branch is
// checked out, and no canary value reaches the audit file.
func TestMCPPlantCanariesPreviewApplyVerify(t *testing.T) {
	repo := gitFixtureRepo(t)
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "main.ts"), []byte(itemsTSEntry), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "add", "-A")
	gitIn(t, repo, "commit", "-qm", "entry")
	f := itemsFixture(t, repo)

	pc := f.callTool(t, "plant_canaries", map[string]any{"appId": f.app.ID})
	if pc.isError {
		t.Fatalf("plant_canaries failed: %s", pc.raw)
	}
	if pc.structured["itemId"] != itemCanaries {
		t.Fatalf("itemId = %v, want T-canaries", pc.structured["itemId"])
	}
	hash, _ := pc.structured["diffHash"].(string)
	if len(hash) != 64 {
		t.Fatalf("diffHash = %q, want a SHA-256 hex", hash)
	}
	check, _ := pc.structured["selfCheck"].(map[string]any)
	hits, _ := check["marksDecoded"].(float64)
	marks, _ := check["marks"].(float64)
	if check["closed"] != true || marks == 0 || hits != marks {
		t.Fatalf("selfCheck = %v, want every mark decoded", check)
	}
	t.Logf("MEASURE: plant_canaries self-check: %d/%d marks decoded", int(hits), int(marks))

	real := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": itemCanaries, "diffHash": hash, "dryRun": false})
	if real.isError {
		t.Fatalf("apply_fix on T-canaries failed: %s", real.raw)
	}
	branch, _ := real.structured["branch"].(string)
	if !strings.HasPrefix(branch, "sentinel/fix-") {
		t.Fatalf("branch = %q, want sentinel/fix-...", branch)
	}

	early := f.callTool(t, "verify_fix", f.fixArgsFor(itemCanaries))
	if early.isError || early.structured["verdict"] != "pending_checkout" {
		t.Fatalf("verify before checkout = %s, want pending_checkout", early.raw)
	}

	gitIn(t, repo, "checkout", "-q", branch)
	v := f.callTool(t, "verify_fix", f.fixArgsFor(itemCanaries))
	if v.isError || v.structured["verdict"] != "closed" || v.structured["status"] != "verified" {
		t.Fatalf("verify on the fix branch = %s, want closed and verified", v.raw)
	}

	cans, err := tripwire.List(context.Background(), f.env.st, f.app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cans) == 0 {
		t.Fatal("no canaries stored after plant_canaries")
	}
	b, err := os.ReadFile(f.audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cans {
		if strings.Contains(string(b), c.Value) {
			t.Fatalf("audit holds a canary value %q:\n%s", c.Value, b)
		}
	}
	if !strings.Contains(string(b), `"itemId":"T-canaries"`) {
		t.Errorf("audit does not record the T-canaries calls:\n%s", b)
	}
}
