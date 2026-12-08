package main

import (
	"os"
	"path/filepath"
	"testing"
)

// verify_fix rescans the folder, so a second verify (or any scan) after a fix finds
// the first finding already gone from the stored report. It must still answer with a
// verdict, not "not_found": the finding existed.
func TestVerifyFixAnswersForAFindingAnEarlierScanAlreadyDropped(t *testing.T) {
	f := dismissFixture(t, map[string]string{"src/app.js": "export function run() {\n  debugger;\n  return 1;\n}\n"})
	items := dismissItems(t, f)
	if len(items) != 1 {
		t.Fatalf("want 1 open Dragnet item, got %v", items)
	}
	if err := os.WriteFile(filepath.Join(f.repo, "src/app.js"), []byte("export function run() {\n  return 1;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// An unrelated scan drops the fixed finding from the stored report.
	if after := dismissItems(t, f); len(after) != 0 {
		t.Fatalf("finding still open after the fix: %v", after)
	}
	r := f.callTool(t, "verify_fix", map[string]any{"appId": f.app.ID, "itemId": items[0]})
	if r.isError {
		t.Fatalf("verify_fix refused a finding that was reported earlier: %s", r.raw)
	}
	if v := r.structured["verdict"]; v != "closed_source_only" {
		t.Errorf("verdict = %v, want closed_source_only", v)
	}
	r = f.callTool(t, "verify_fix", map[string]any{"appId": f.app.ID, "itemId": "D-000000000000"})
	if !r.isError || r.errorCode != "not_found" {
		t.Errorf("an item that was never reported must stay not_found: %s", r.raw)
	}
}
