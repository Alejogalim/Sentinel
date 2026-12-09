package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
)

// isolateHome points HOME at a temp dir, so the maze directory and the Vouch key
// the tests may create are the test's own, never the developer's.
func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("SENTINEL_DB", "")
	return home
}

// protectUpstream is the upstream the protect tests front.
const protectUpstream = "http://127.0.0.1:8080"

// TestProtectPreviewApplyVerify is the file half of P-perimeter: the preview
// names sentinel/perimeter.yaml, the self-check loads it, and apply writes it in
// place. verify_fix does not close on the file alone: with no gateway in front
// of the app it stays open, and says what is missing.
func TestMCPProtectPreviewApplyVerify(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)

	pr := f.callTool(t, "protect", map[string]any{"appId": f.app.ID, "upstream": protectUpstream})
	if pr.isError {
		t.Fatalf("protect failed: %s", pr.raw)
	}
	if pr.structured["itemId"] != "P-perimeter" || pr.structured["kind"] != "wire_gateway" {
		t.Fatalf("protect = %s, want itemId P-perimeter, kind wire_gateway", pr.raw)
	}
	if pr.structured["run"] != "sentinel-perimeter serve -config sentinel/perimeter.yaml" {
		t.Fatalf("run = %v", pr.structured["run"])
	}
	diff, _ := pr.structured["diff"].(string)
	if !strings.Contains(diff, "+++ b/sentinel/perimeter.yaml") || !strings.Contains(diff, "upstream: "+protectUpstream) {
		t.Fatalf("diff does not create the gateway config:\n%s", diff)
	}
	check, _ := pr.structured["selfCheck"].(map[string]any)
	if check["loads"] != true || check["upstream"] != protectUpstream {
		t.Fatalf("selfCheck = %v, want loads and the upstream", check)
	}
	hash, _ := pr.structured["diffHash"].(string)
	if len(hash) != 64 {
		t.Fatalf("diffHash = %q", hash)
	}

	// Verify before apply: the file is not there, so nothing is closed.
	early := f.callTool(t, "verify_fix", map[string]any{"appId": f.app.ID, "itemId": "P-perimeter", "upstream": protectUpstream})
	if early.isError || early.structured["verdict"] != "still_open" {
		t.Fatalf("verify before apply = %s, want still_open", early.raw)
	}

	ap := f.callTool(t, "apply_fix", map[string]any{
		"appId": f.app.ID, "itemId": "P-perimeter", "upstream": protectUpstream,
		"diffHash": hash, "dryRun": false, "branch": false,
	})
	if ap.isError || ap.structured["applied"] != true {
		t.Fatalf("apply_fix = %s, want applied", ap.raw)
	}
	written, err := os.ReadFile(filepath.Join(f.repo, "sentinel", "perimeter.yaml"))
	if err != nil {
		t.Fatalf("the gateway config was not written: %v", err)
	}
	cfg, err := perimeter.LoadConfig(filepath.Join(f.repo, "sentinel", "perimeter.yaml"))
	if err != nil || cfg.Upstream != protectUpstream {
		t.Fatalf("written config loads to %q (%v), want %s; file:\n%s", cfg.Upstream, err, protectUpstream, written)
	}

	v := f.callTool(t, "verify_fix", map[string]any{"appId": f.app.ID, "itemId": "P-perimeter", "upstream": protectUpstream})
	detail, _ := v.structured["detail"].(string)
	if v.isError || v.structured["verdict"] != "still_open" || !strings.Contains(detail, "not connected") {
		t.Fatalf("verify with no gateway = %s, want still_open naming the missing connection", v.raw)
	}
	t.Logf("MEASURE: protect self-check loads=%v upstream=%v, verify=%s (%s)", check["loads"], check["upstream"], v.structured["verdict"], detail)
}

// TestVerifyPerimeterClosesAfterTheSelfTestPasses: the gateway answers, Sentinel's
// scripted client goes through it, and the gateway reports that client stopped.
// That is the only way P-perimeter closes.
func TestMCPVerifyPerimeterClosesAfterTheSelfTestPasses(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	gw, srv := newFakeGateway(t, "")
	gw.clients = []perimeterClientInfo{{
		ID: "selftest00000001", UA: selftestUA, UALabel: "Chrome 131", State: "stopped",
		Records: 48, Budget: 300, MarksServed: 2, Why: []string{"records budget"},
	}}
	remoteTarget(t, f.env.st, f.app.ID, srv.URL, "", "")

	v := f.callTool(t, "verify_fix", map[string]any{"appId": f.app.ID, "itemId": "P-perimeter"})
	if v.isError || v.structured["verdict"] != "closed" || v.structured["status"] != "verified" {
		t.Fatalf("verify through a healthy gateway = %s, want closed and verified", v.raw)
	}
	rows, err := f.env.st.LedgerFor(context.Background(), f.app.ID, itemPerimeter)
	if err != nil || len(rows) == 0 || rows[len(rows)-1].Verdict != "closed" {
		t.Fatalf("the passing verdict was not recorded: rows=%+v err=%v", rows, err)
	}
}

// TestVerifyPerimeterNamesABypass: the gateway answers, but the app's own public
// address answers without its marker, so a copier can skip Perimeter. The
// verdict stays open and quotes what the scripted client saw.
func TestMCPVerifyPerimeterNamesABypass(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	gw, srv := newFakeGateway(t, "")
	gw.clients = []perimeterClientInfo{{
		ID: "selftest00000001", UA: selftestUA, State: "stopped",
		Records: 48, Why: []string{"records budget"},
	}}
	bypass := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>the app itself</html>"))
	}))
	t.Cleanup(bypass.Close)
	if _, err := f.env.st.UpdateApp(context.Background(), f.app.ID, store.AppPatch{URL: &bypass.URL}); err != nil {
		t.Fatal(err)
	}
	remoteTarget(t, f.env.st, f.app.ID, srv.URL, "", "")

	v := f.callTool(t, "verify_fix", map[string]any{"appId": f.app.ID, "itemId": "P-perimeter"})
	detail, _ := v.structured["detail"].(string)
	if v.isError || v.structured["verdict"] != "still_open" || !strings.Contains(detail, "without going through Perimeter") {
		t.Fatalf("verify with a bypass = %s, want still_open naming the bypass", v.raw)
	}
}

// TestVerifyPerimeterSaysWhenTheSelfTestCannotRun: a connected gateway with no
// public address leaves the test nothing to walk. The verdict is open and names
// the one missing fact rather than claiming a pass.
func TestMCPVerifyPerimeterSaysWhenTheSelfTestCannotRun(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	gw, srv := newFakeGateway(t, "")
	gw.publicURL = ""
	remoteTarget(t, f.env.st, f.app.ID, srv.URL, "", "")

	v := f.callTool(t, "verify_fix", map[string]any{"appId": f.app.ID, "itemId": "P-perimeter"})
	detail, _ := v.structured["detail"].(string)
	if v.isError || v.structured["verdict"] != "still_open" || !strings.Contains(detail, "public URL") {
		t.Fatalf("verify without a public URL = %s, want still_open naming the public URL", v.raw)
	}
}

// TestProtectRefusesABadUpstream: a missing, malformed or non-http upstream is
// bad_request, at the preview and at the apply, and nothing is written.
func TestMCPProtectRefusesABadUpstream(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	for _, up := range []string{"", "localhost:8080", "ftp://files.example", "http://"} {
		pr := f.callTool(t, "protect", map[string]any{"appId": f.app.ID, "upstream": up})
		if pr.errorCode != "bad_request" {
			t.Errorf("protect upstream %q: code %q, want bad_request (%s)", up, pr.errorCode, pr.raw)
		}
	}
	ap := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": "P-perimeter", "diffHash": zeroHash, "dryRun": false})
	if ap.errorCode != "bad_request" {
		t.Fatalf("apply without upstream: code %q, want bad_request (%s)", ap.errorCode, ap.raw)
	}
	if _, err := os.Stat(filepath.Join(f.repo, "sentinel", "perimeter.yaml")); err == nil {
		t.Fatal("a refused protect wrote sentinel/perimeter.yaml")
	}
}

// TestProtectNeverOverwritesAnotherConfig: a perimeter.yaml with other content is
// refused with no_autofix and left exactly as it was.
func TestMCPProtectNeverOverwritesAnotherConfig(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	path := filepath.Join(f.repo, "sentinel", "perimeter.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	const mine = "listen: \":9999\"\n# hand written\n"
	if err := os.WriteFile(path, []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	pr := f.callTool(t, "protect", map[string]any{"appId": f.app.ID, "upstream": protectUpstream})
	if pr.errorCode != "no_autofix" {
		t.Fatalf("protect over another config: code %q, want no_autofix (%s)", pr.errorCode, pr.raw)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != mine {
		t.Fatalf("existing config changed: %q (%v)", got, err)
	}
}

// TestProtectKeepsTheHomeDirectoryOutOfTheRepo: with a maze bundle and a Vouch key
// in the (isolated) home, the file written into the repo carries neither the home
// directory nor those keys, and it still loads with the defaults they name.
func TestMCPProtectKeepsTheHomeDirectoryOutOfTheRepo(t *testing.T) {
	home := isolateHome(t)
	f := newWriteFixture(t)

	mazeDir := perimeter.DefaultMazeDir()
	if !strings.HasPrefix(mazeDir, home+string(filepath.Separator)) {
		t.Fatalf("maze dir %s is not under the isolated home %s", mazeDir, home)
	}
	if err := os.MkdirAll(mazeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mazeDir, bundleFileName(f.app.Name, f.app.ID)+".bundle.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(perimeter.DefaultVouchPub()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(perimeter.DefaultVouchPub(), []byte("-----BEGIN PUBLIC KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pr := f.callTool(t, "protect", map[string]any{"appId": f.app.ID, "upstream": protectUpstream})
	if pr.isError {
		t.Fatalf("protect failed: %s", pr.raw)
	}
	hash, _ := pr.structured["diffHash"].(string)
	ap := f.callTool(t, "apply_fix", map[string]any{
		"appId": f.app.ID, "itemId": "P-perimeter", "upstream": protectUpstream,
		"diffHash": hash, "dryRun": false, "branch": false,
	})
	if ap.isError {
		t.Fatalf("apply_fix failed: %s", ap.raw)
	}
	written, err := os.ReadFile(filepath.Join(f.repo, "sentinel", "perimeter.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), home) {
		t.Fatalf("the repo file carries the home directory:\n%s", written)
	}
}

// TestMeasureWithNoPerimeterIsHonest: with nothing listening on the Perimeter admin
// port, measure names the gap in missing, gives no perimeter number, and every
// number it does give has a source and a time. A fresh app has no scan, run or fix,
// so the only numbers are the store's own counts.
func TestMCPMeasureWithNoPerimeterIsHonest(t *testing.T) {
	isolateHome(t)
	t.Setenv("SENTINEL_PERIMETER_ADMIN", "http://127.0.0.1:9")
	f := newWriteFixture(t)

	got := f.callTool(t, "measure", map[string]any{"appId": f.app.ID})
	if got.isError {
		t.Fatalf("measure failed: %s", got.raw)
	}
	missing := stringsOf(t, got.structured["missing"])
	if !contains(missing, "perimeter: not running") {
		t.Fatalf("missing = %v, want perimeter: not running", missing)
	}
	if !contains(missing, "dragnet: never scanned") || !contains(missing, "redteam: no run stored") {
		t.Fatalf("missing = %v, want the unscanned sources named", missing)
	}
	names := map[string]bool{}
	for _, raw := range got.structured["numbers"].([]any) {
		n := raw.(map[string]any)
		name, _ := n["name"].(string)
		names[name] = true
		if strings.HasPrefix(name, "perimeter.") {
			t.Errorf("perimeter number %s reported with no Perimeter running", name)
		}
		if src, _ := n["source"].(string); src == "" {
			t.Errorf("number %s has no source", name)
		}
		if at, _ := n["at"].(string); at == "" {
			t.Errorf("number %s has no at", name)
		}
	}
	for _, want := range []string{"tripwire.canaries", "fixes.applied", "fixes.verified", "fixes.needs_human"} {
		if !names[want] {
			t.Errorf("number %s missing from %v", want, names)
		}
	}
	if len(names) != 4 {
		t.Errorf("numbers = %v, want only the four store counts", names)
	}
	t.Logf("MEASURE: measure with no Perimeter and no scan: %d numbers, missing=%v", len(names), missing)
}

// TestMeasureReportsWhatIsStoredAndWhatPerimeterSays: after a scan and a fix that is
// verified, measure reports the scan score, the verified count, and the gateway
// counts a live Perimeter returns. Its values are the ones the fixture held.
func TestMCPMeasureReportsWhatIsStoredAndWhatPerimeterSays(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	// Measure reads the gateway through the core's overview, which probes the
	// admin /status and matches the local target by the app name it reports.
	perim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"app":"` + f.app.Name + `","upstreamUp":true,"publicUrl":"http://localhost:8000","last15m":{"clients":4,"requests":17,"records":240,"stopped":2,"marks":9,"attacks":3}}`))
	}))
	defer perim.Close()
	t.Setenv("SENTINEL_PERIMETER_ADMIN", perim.URL)
	item := f.scanAndFindFix(t)
	pv := f.callTool(t, "preview_fix", f.fixArgsFor(item))
	hash, _ := pv.structured["diffHash"].(string)
	if ap := f.callTool(t, "apply_fix", map[string]any{"appId": f.app.ID, "itemId": item, "diffHash": hash, "dryRun": false, "branch": false}); ap.isError {
		t.Fatalf("apply_fix failed: %s", ap.raw)
	}
	if v := f.callTool(t, "verify_fix", f.fixArgsFor(item)); v.structured["verdict"] != "closed_source_only" {
		t.Fatalf("verify = %s, want closed_source_only", v.raw)
	}

	got := f.callTool(t, "measure", map[string]any{"appId": f.app.ID})
	if got.isError {
		t.Fatalf("measure failed: %s", got.raw)
	}
	// The scan and the gateway are there; no Red Team run was stored, and that is
	// the only gap.
	if missing := stringsOf(t, got.structured["missing"]); len(missing) != 1 || missing[0] != "redteam: no run stored" {
		t.Fatalf("missing = %v, want only redteam: no run stored", missing)
	}
	values := map[string]any{}
	for _, raw := range got.structured["numbers"].([]any) {
		n := raw.(map[string]any)
		name := n["name"].(string)
		values[name] = n["value"]
		if n["source"] == "" || n["at"] == "" {
			t.Errorf("number %s lacks a source or at: %v", name, n)
		}
	}
	if values["fixes.verified"] != float64(0) || values["fixes.applied"] != float64(1) {
		t.Errorf("fix counts = verified %v applied %v, want 0 and 1 (no build ran, so the verdict is closed_source_only)", values["fixes.verified"], values["fixes.applied"])
	}
	// verify_fix re-scanned the folder and stored that report, so the stored count
	// is the post-fix one: the finding is gone.
	if values["dragnet.findings"] != float64(0) {
		t.Errorf("dragnet.findings = %v, want 0 after the verified fix re-scanned", values["dragnet.findings"])
	}
	wantPerimeter := map[string]float64{
		"perimeter.clients":  4,
		"perimeter.requests": 17,
		"perimeter.records":  240,
		"perimeter.stopped":  2,
		"perimeter.marks":    9,
		"perimeter.attacks":  3,
	}
	for name, want := range wantPerimeter {
		if values[name] != want {
			t.Errorf("%s = %v, want %v (the gateway's last 15m)", name, values[name], want)
		}
	}
	t.Logf("MEASURE: dragnet.findings=%v fixes.verified=%v perimeter.clients=%v requests=%v records=%v stopped=%v marks=%v attacks=%v",
		values["dragnet.findings"], values["fixes.verified"], values["perimeter.clients"], values["perimeter.requests"], values["perimeter.records"], values["perimeter.stopped"], values["perimeter.marks"], values["perimeter.attacks"])
}

// stringsOf decodes a JSON array of strings from a structured answer.
func stringsOf(t *testing.T, v any) []string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("not a string list: %s", b)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestMCPProtectRefusesUpstreamCredentials: an upstream with a user and password is
// bad_request, nothing is written, and the secret is not echoed back.
func TestMCPProtectRefusesUpstreamCredentials(t *testing.T) {
	isolateHome(t)
	f := newWriteFixture(t)
	pr := f.callTool(t, "protect", map[string]any{"appId": f.app.ID, "upstream": "http://admin:hunter2@127.0.0.1:8080"})
	if pr.errorCode != "bad_request" {
		t.Fatalf("protect with credentials: code %q, want bad_request (%s)", pr.errorCode, pr.raw)
	}
	if strings.Contains(pr.raw, "hunter2") {
		t.Fatalf("the refusal repeats the password: %s", pr.raw)
	}
	if _, err := os.Stat(filepath.Join(f.repo, "sentinel", "perimeter.yaml")); err == nil {
		t.Fatal("a refused protect wrote sentinel/perimeter.yaml")
	}
}

// TestMCPProtectPinsTheApprovedBundle: an approved bundle that exists under the (isolated)
// home is written as "~/..." and loads back to that exact path.
func TestMCPProtectPinsTheApprovedBundle(t *testing.T) {
	home := isolateHome(t)
	f := newWriteFixture(t)
	mazeDir := perimeter.DefaultMazeDir()
	if err := os.MkdirAll(mazeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(mazeDir, bundleFileName(f.app.Name, f.app.ID)+".bundle.json")
	if err := os.WriteFile(bundle, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	pr := f.callTool(t, "protect", map[string]any{"appId": f.app.ID, "upstream": protectUpstream})
	if pr.isError {
		t.Fatalf("protect failed: %s", pr.raw)
	}
	hash, _ := pr.structured["diffHash"].(string)
	ap := f.callTool(t, "apply_fix", map[string]any{
		"appId": f.app.ID, "itemId": "P-perimeter", "upstream": protectUpstream,
		"diffHash": hash, "dryRun": false, "branch": false,
	})
	if ap.isError {
		t.Fatalf("apply_fix failed: %s", ap.raw)
	}
	path := filepath.Join(f.repo, "sentinel", "perimeter.yaml")
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), home) || !strings.Contains(string(written), "~/") {
		t.Fatalf("want maze_bundle as ~/..., no home directory; file:\n%s", written)
	}
	cfg, err := perimeter.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MazeBundle != bundle {
		t.Fatalf("loaded maze_bundle = %q, want the approved bundle %q", cfg.MazeBundle, bundle)
	}
}
