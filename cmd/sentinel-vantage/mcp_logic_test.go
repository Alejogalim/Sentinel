package main

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

// logicModule is the Tradequote module whose rules move behind the server.
const logicModule = "src/lib/pricing.ts"

// copyTradequoteWeb copies the demo's web app into a temp dir, skipping the
// folders a scan does not read. The demo itself is never written.
func copyTradequoteWeb(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "demo", "tradequote", "web")
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && (d.Name() == "node_modules" || d.Name() == "dist") {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), body, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// newLogicFixture is a store with the Tradequote web app as a folder the fix tools
// may write, and an MCP server with every tool.
func newLogicFixture(t *testing.T) writeFixture {
	t.Helper()
	return newLogicFixtureAt(t, copyTradequoteWeb(t))
}

// newLogicFixtureAt serves root as the desktop app, so a test can shape its own client.
func newLogicFixtureAt(t *testing.T, root string) writeFixture {
	t.Helper()
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("SENTINEL_MCP_AUDIT", audit)

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	app, err := st.CreateApp(context.Background(), store.App{Name: "tradequote", Kind: "desktop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	env := &mcpEnv{st: st, h: coreHandler(st, events.NewBus(), emptyFS{}), writeRoots: []string{root}}
	srv := &mcp.Server{Name: "sentinel", Version: version, Tools: env.allTools(), Resources: env.resources()}
	return writeFixture{env: env, srv: srv, app: app, repo: root, audit: audit}
}

// logicItemFor scans the folder and returns the item id of the logic finding in file.
func logicItemFor(t *testing.T, f writeFixture, file string) string {
	t.Helper()
	appArg := map[string]any{"appId": f.app.ID}
	if s := f.callTool(t, "scan", appArg); s.isError {
		t.Fatalf("scan failed: %s", s.raw)
	}
	list := f.callTool(t, "list_findings", appArg)
	for _, r := range list.structured["findings"].([]any) {
		row := r.(map[string]any)
		loc, _ := row["location"].(string)
		if row["category"] == "logic_in_client" && (loc == file || strings.HasPrefix(loc, file+":")) {
			return row["key"].(string)
		}
	}
	t.Fatalf("no logic finding in %s: %s", file, list.raw)
	return ""
}

// switchFollowupImports is the agent's half of the move: each call site named by a
// followup reads the shim. Type-only lines stay as they are.
func switchFollowupImports(t *testing.T, root string, followups []string) {
	t.Helper()
	for _, line := range followups {
		file := strings.SplitN(line, ":", 2)[0]
		i := strings.Index(line, "from '")
		rest := line[i+len("from '"):]
		spec := rest[:strings.Index(rest, "'")]
		full := filepath.Join(root, filepath.FromSlash(file))
		body, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(body), "\n")
		for n, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), "import type") {
				continue
			}
			lines[n] = strings.ReplaceAll(l, "'"+spec+"'", "'"+spec+".remote'")
		}
		if err := os.WriteFile(full, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMCPMoveLogicPreviewApplyVerify(t *testing.T) {
	f := newLogicFixture(t)
	item := logicItemFor(t, f, logicModule)

	pv := f.callTool(t, "preview_fix", f.fixArgsFor(item))
	if pv.isError {
		t.Fatalf("preview_fix failed: %s", pv.raw)
	}
	if pv.structured["kind"] != "move_to_server" {
		t.Fatalf("kind = %v, want move_to_server", pv.structured["kind"])
	}
	check, _ := pv.structured["selfCheck"].(map[string]any)
	if check["partial"] != true {
		t.Fatalf("selfCheck = %v, want a partial check for a move", check)
	}
	followups, _ := pv.structured["followups"].([]any)
	if len(followups) == 0 || !strings.Contains(pv.raw, "src/screens/NewQuote.tsx") {
		t.Fatalf("followups = %v, want the call sites including NewQuote.tsx", followups)
	}
	// Slice 07: only the rules are awaited; money and round2 stay synchronous.
	wantFollowups := []string{
		"src/screens/NewQuote.tsx:4 imports {computeTotals, money, priceLine} from '../lib/pricing' - import from '../lib/pricing.remote' and await computeTotals, priceLine",
		"src/screens/Materials.tsx:3 imports {money} from '../lib/pricing' - import from '../lib/pricing.remote' (helpers only, stays synchronous)",
		"src/screens/Quotes.tsx:4 imports {money} from '../lib/pricing' - import from '../lib/pricing.remote' (helpers only, stays synchronous)",
	}
	if len(followups) != len(wantFollowups) {
		t.Fatalf("followups = %v, want %d lines", followups, len(wantFollowups))
	}
	for _, want := range wantFollowups {
		found := false
		for _, v := range followups {
			found = found || v == want
		}
		if !found {
			t.Fatalf("followups %v lack %q", followups, want)
		}
	}
	hash, _ := pv.structured["diffHash"].(string)
	if len(hash) != 64 {
		t.Fatalf("diffHash = %q", hash)
	}

	// Before the call sites move, the module is still reached from the entry.
	before := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if before.isError || before.structured["verdict"] != "still_open" {
		t.Fatalf("verify before the move = %s, want still_open", before.raw)
	}
	if detail, _ := before.structured["detail"].(string); !strings.HasPrefix(detail, "reachable: src/main.tsx") {
		t.Fatalf("detail = %q, want the import chain", detail)
	}

	real := f.callTool(t, "apply_fix", map[string]any{
		"appId": f.app.ID, "itemId": item, "diffHash": hash, "dryRun": false, "branch": false,
	})
	if real.isError || real.structured["applied"] != true {
		t.Fatalf("apply_fix = %s", real.raw)
	}
	serverBody, err := os.ReadFile(filepath.Join(f.repo, "server", "sentinel-logic-pricing.mjs"))
	if err != nil {
		t.Fatalf("apply did not write the server module: %v", err)
	}
	if !strings.Contains(string(serverBody), "new Set(['computeTotals', 'priceLine', 'volumeDiscount'])") {
		t.Fatalf("server allowlist is not the rules:\n%s", serverBody)
	}
	shimBody, err := os.ReadFile(filepath.Join(f.repo, "src", "lib", "pricing.remote.ts"))
	if err != nil {
		t.Fatalf("apply did not write the shim: %v", err)
	}
	for _, want := range []string{"export const money = (v: number) =>", "export function round2(v: number): number {"} {
		if !strings.Contains(string(shimBody), want) {
			t.Fatalf("shim lacks the copied helper %q", want)
		}
	}
	if strings.Contains(string(shimBody), "call('money'") || strings.Contains(string(shimBody), "call('round2'") {
		t.Fatal("helpers must not get a remote wrapper")
	}

	var list []string
	for _, v := range followups {
		list = append(list, v.(string))
	}
	switchFollowupImports(t, f.repo, list)

	done := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if done.isError || done.structured["verdict"] != "closed" {
		t.Fatalf("verify after the move = %s, want closed", done.raw)
	}
	if detail, _ := done.structured["detail"].(string); !strings.HasPrefix(detail, "not reachable from the client entry") {
		t.Fatalf("detail = %q", detail)
	}
}

// With no client entry the move cannot be proven: verify_fix answers
// cannot_verify, never closed, and records no verdict.
func TestMCPMoveLogicCannotVerifyWithoutEntry(t *testing.T) {
	f := newLogicFixture(t)
	item := logicItemFor(t, f, logicModule)
	if err := os.Remove(filepath.Join(f.repo, "index.html")); err != nil {
		t.Fatal(err)
	}
	v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if v.isError || v.structured["verdict"] != "cannot_verify" {
		t.Fatalf("verify without a client entry = %s, want cannot_verify", v.raw)
	}
	if n, ok := v.structured["verifyCount"].(float64); !ok || n != 0 {
		t.Fatalf("verifyCount = %v, want 0: nothing was recorded", v.structured["verifyCount"])
	}
}

// synthPricing computes a quote: the discount and the tax-inclusive total.
const synthPricing = "export function quote(subtotal: number, freight: number, rate: number) {\n  const discount = subtotal * rate\n  const total = (subtotal + freight) * 1.0825\n  return { discount, total }\n}\n"

// newSyntheticLogicFixture serves a small client whose entry imports the pricing
// module, so the move's reachability and logic checks run without the demo.
func newSyntheticLogicFixture(t *testing.T) writeFixture {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"index.html":         "<script type=\"module\" src=\"/src/main.tsx\"></script>\n",
		"src/main.tsx":       "import { App } from './App'\n",
		"src/App.tsx":        "import { quote } from './lib/pricing'\nexport function App() { return quote(1, 2, 0.1) }\n",
		"src/lib/pricing.ts": synthPricing,
	}
	for rel, body := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return newLogicFixtureAt(t, root)
}

// A reachable module that still computes the rules is not done: the check stays open.
func TestMCPVerifyLogicReachableWithRulesStaysOpen(t *testing.T) {
	f := newSyntheticLogicFixture(t)
	item := logicItemFor(t, f, logicModule)
	v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if v.isError || v.structured["verdict"] != "still_open" {
		t.Fatalf("verify = %s, want still_open", v.raw)
	}
	if detail, _ := v.structured["detail"].(string); !strings.HasPrefix(detail, "reachable: src/main.tsx") {
		t.Fatalf("detail = %q, want the import chain", detail)
	}
}

// A module the app still imports but that no longer carries the rules is closed:
// the agent removed the logic, so verify must not trap it in still_open.
func TestMCPVerifyLogicReachableWithoutRulesCloses(t *testing.T) {
	f := newSyntheticLogicFixture(t)
	item := logicItemFor(t, f, logicModule)
	types := "export type Row = { id: string; label: string }\n"
	if err := os.WriteFile(filepath.Join(f.repo, "src", "lib", "pricing.ts"), []byte(types), 0o644); err != nil {
		t.Fatal(err)
	}
	v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if v.isError || v.structured["verdict"] != "closed" {
		t.Fatalf("verify = %s, want closed", v.raw)
	}
	want := "still imported (src/main.tsx → src/App.tsx → src/lib/pricing.ts) but the file no longer carries the logic signal"
	if detail, _ := v.structured["detail"].(string); detail != want {
		t.Fatalf("detail = %q, want %q", detail, want)
	}
}
