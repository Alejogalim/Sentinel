package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alejogalim/sentinel/internal/fixplan"
)

// A logic fix verified as closed also refreshes the stored report: the score trend
// and the findings list show the fix, not the scan from before it.
func TestMCPVerifyLogicClosedRefreshesStoredReport(t *testing.T) {
	ctx := context.Background()
	f := newSyntheticLogicFixture(t)
	item := logicItemFor(t, f, logicModule)

	before, ok, err := f.env.st.LoadReport(ctx, f.app.ID)
	if err != nil || !ok {
		t.Fatalf("report before the fix: ok=%v err=%v", ok, err)
	}
	types := "export type Row = { id: string; label: string }\n"
	if err := os.WriteFile(filepath.Join(f.repo, "src", "lib", "pricing.ts"), []byte(types), 0o644); err != nil {
		t.Fatal(err)
	}
	v := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if v.isError || v.structured["verdict"] != "closed" {
		t.Fatalf("verify = %s, want closed", v.raw)
	}

	after, ok, err := f.env.st.LoadReport(ctx, f.app.ID)
	if err != nil || !ok {
		t.Fatalf("report after the fix: ok=%v err=%v", ok, err)
	}
	if after.Score <= before.Score {
		t.Fatalf("stored score = %d after the fix, was %d: the report was not refreshed", after.Score, before.Score)
	}
	for _, fd := range after.Findings {
		if fixplan.DragnetItemID(fd) == item {
			t.Fatalf("stored report still has %s after the fix", item)
		}
	}
	points, err := f.env.st.ListScans(ctx, f.app.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 2 || points[1].Score != after.Score {
		t.Fatalf("trend = %+v, want the scan and the verify rescan, newest at the stored score %d", points, after.Score)
	}
}

// Two still_open verdicts make the item needs_human; the fix verified after that
// still closes it. verify_fix does not refuse needs_human items.
func TestMCPVerifyNeedsHumanThenFixedCloses(t *testing.T) {
	f := newSyntheticLogicFixture(t)
	item := logicItemFor(t, f, logicModule)

	first := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if first.isError || first.structured["verdict"] != "still_open" {
		t.Fatalf("first verify = %s, want still_open", first.raw)
	}
	second := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if second.isError || second.structured["verdict"] != "still_open" {
		t.Fatalf("second verify = %s, want still_open", second.raw)
	}
	if second.structured["status"] != stateNeedsHuman {
		t.Fatalf("status after two still_open verdicts = %v, want %s", second.structured["status"], stateNeedsHuman)
	}

	types := "export type Row = { id: string; label: string }\n"
	if err := os.WriteFile(filepath.Join(f.repo, "src", "lib", "pricing.ts"), []byte(types), 0o644); err != nil {
		t.Fatal(err)
	}
	done := f.callTool(t, "verify_fix", f.fixArgsFor(item))
	if done.isError || done.structured["verdict"] != "closed" {
		t.Fatalf("verify after the fix = %s, want closed", done.raw)
	}
	if done.structured["status"] != stateVerified {
		t.Fatalf("status after the fix = %v, want %s", done.structured["status"], stateVerified)
	}
}
