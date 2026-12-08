package fixplan

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
)

var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func TestFromDragnetShapesByCategory(t *testing.T) {
	cases := map[dragnet.Category]string{
		dragnet.CatSecret:    ShapeMoveSecretServerSide,
		dragnet.CatSourcemap: ShapeDisableSourcemaps,
		dragnet.CatDebug:     ShapeStripDebug,
		dragnet.CatLogic:     ShapeMoveLogicServerSide,
		dragnet.CatPrompt:    ShapeMoveLogicServerSide,
		dragnet.CatEndpoints: ShapeWireGateway,
	}
	for cat, want := range cases {
		rep := dragnet.Report{Findings: []dragnet.Finding{{ID: "F-001", Category: cat, Location: dragnet.Location{File: "a.ts"}}}}
		items := FromDragnet(rep, nil)
		if got := items[0].Patch.Shape; got != want {
			t.Errorf("%s: shape = %s, want %s", cat, got, want)
		}
	}
}

func TestFromDragnetAutofixComesFromTheFix(t *testing.T) {
	rep := dragnet.Report{Findings: []dragnet.Finding{
		{ID: "F-001", Category: dragnet.CatSourcemap, Location: dragnet.Location{File: "vite.config.ts"}},
		{ID: "F-002", Category: dragnet.CatPrompt, Location: dragnet.Location{File: "src/p.ts"}},
	}}
	fixes := []dragnet.Fix{{FindingID: "F-001", Kind: dragnet.KindSourcemap, Files: []string{"vite.config.ts"}}}
	items := FromDragnet(rep, fixes)
	if !items[0].Patch.Autofix || items[0].Patch.Kind != dragnet.KindSourcemap {
		t.Errorf("finding with a fix: patch = %+v", items[0].Patch)
	}
	if len(items[0].Patch.TouchesFiles) != 1 || items[0].Patch.TouchesFiles[0] != "vite.config.ts" {
		t.Errorf("touchesFiles = %v", items[0].Patch.TouchesFiles)
	}
	if items[1].Patch.Autofix || items[1].Patch.Kind != "" {
		t.Errorf("finding without a fix must not be autofix: %+v", items[1].Patch)
	}
}

func TestFromDragnetInventsNoRiskAndUsesFindingText(t *testing.T) {
	rep := dragnet.Report{Findings: []dragnet.Finding{{
		ID: "F-001", Category: dragnet.CatSecret, Severity: dragnet.Critical,
		Location: dragnet.Location{File: "src/c.ts", Line: 3}, Why: "the key is public", Fix: "move it to the server",
	}}}
	it := FromDragnet(rep, nil)[0]
	if it.Risk.Level != "unknown" || it.Risk.BreakingChange {
		t.Errorf("risk = %+v, want unknown and not breaking", it.Risk)
	}
	if it.RootCause != "the key is public" {
		t.Errorf("rootCause = %q, want the finding's own why", it.RootCause)
	}
	if len(it.Patch.Instructions) != 1 || it.Patch.Instructions[0] != "move it to the server" {
		t.Errorf("instructions = %v", it.Patch.Instructions)
	}
	if it.Verification.Tool != "verify_fix" || it.Verification.Expected != "closed" {
		t.Errorf("verification = %+v", it.Verification)
	}
	if it.Source != "dragnet" || it.Confidence != "confirmed" || it.FindingIDs[0] != "F-001" {
		t.Errorf("item = %+v", it)
	}
	if want := "D-" + dragnet.Fingerprint(rep.Findings[0]); it.ItemID != want {
		t.Errorf("itemId = %s, want %s", it.ItemID, want)
	}
}

func TestFromRedTeamShapesAndIDs(t *testing.T) {
	fs := []RedTeamFinding{
		{Fingerprint: "0123456789abcdef0123", Severity: "high", Category: "headers", Title: "no CSP", Location: "https://x.test/ [q]", Fix: ""},
		{Fingerprint: "fedcba9876543210ffff", Severity: "critical", Category: "injection", Title: "sqli", Location: "src/db.ts:12"},
		{Fingerprint: "aaaaaaaaaaaaaaaaaaaa", Severity: "low", Category: "weird", Title: "odd"},
	}
	items := FromRedTeam(fs)
	if items[0].ItemID != "R-0123456789ab" || items[0].Source != "redteam" {
		t.Errorf("item 0 = %s / %s", items[0].ItemID, items[0].Source)
	}
	if items[0].Patch.Shape != ShapeConfigChange {
		t.Errorf("headers shape = %s", items[0].Patch.Shape)
	}
	if got := items[0].Patch.Instructions; len(got) != 1 || got[0] != "no CSP" {
		t.Errorf("empty fix must fall back to the title, got %v", got)
	}
	if items[0].Locations[0].URL != "https://x.test/" {
		t.Errorf("url location = %+v", items[0].Locations[0])
	}
	if items[1].Patch.Shape != ShapeParameterizeQuery {
		t.Errorf("injection shape = %s", items[1].Patch.Shape)
	}
	if items[1].Locations[0].File != "src/db.ts" || items[1].Locations[0].Line != 12 {
		t.Errorf("file:line location = %+v", items[1].Locations[0])
	}
	if items[2].Patch.Shape != ShapeRefactor {
		t.Errorf("unknown category shape = %s, want refactor", items[2].Patch.Shape)
	}
}

func TestBuildOrdersBySeverityThenAutofixThenID(t *testing.T) {
	items := []Item{
		{ItemID: "D-bbbb", Severity: "high", Patch: Patch{Autofix: false}},
		{ItemID: "D-aaaa", Severity: "high", Patch: Patch{Autofix: true}},
		{ItemID: "R-cccc", Severity: "critical", Patch: Patch{Autofix: false}},
		{ItemID: "R-dddd", Severity: "low", Patch: Patch{Autofix: true}},
		{ItemID: "D-eeee", Severity: "high", Patch: Patch{Autofix: true}},
	}
	plan := Build(7, "https://x.test", items, 0, now)
	want := []string{"R-cccc", "D-aaaa", "D-eeee", "D-bbbb", "R-dddd"}
	if len(plan.Items) != len(want) {
		t.Fatalf("got %d items, want %d", len(plan.Items), len(want))
	}
	for i, id := range want {
		if plan.Items[i].ItemID != id {
			t.Errorf("position %d = %s, want %s", i, plan.Items[i].ItemID, id)
		}
		if plan.Items[i].Priority != i+1 || plan.Items[i].Status != "open" {
			t.Errorf("item %s: priority %d status %s", id, plan.Items[i].Priority, plan.Items[i].Status)
		}
	}
	if items[0].Priority != 0 {
		t.Error("Build must not mutate its input")
	}
}

func TestBuildCapsAndDefaults(t *testing.T) {
	var many []Item
	for i := 0; i < 40; i++ {
		many = append(many, Item{ItemID: fmt.Sprintf("D-%03d", i), Severity: "low"})
	}
	if n := len(Build(1, "t", many, 0, now).Items); n != 10 {
		t.Errorf("maxItems 0 gave %d items, want 10", n)
	}
	if n := len(Build(1, "t", many, 99, now).Items); n != 25 {
		t.Errorf("maxItems 99 gave %d items, want the cap of 25", n)
	}
	if n := len(Build(1, "t", many, 3, now).Items); n != 3 {
		t.Errorf("maxItems 3 gave %d items", n)
	}
}

func TestBuildEmptyIsAnEmptyListAndSchema(t *testing.T) {
	plan := Build(2, "t", nil, 0, now)
	if plan.Schema != "sentinel.fixplan/v1" {
		t.Errorf("schema = %s", plan.Schema)
	}
	if plan.Items == nil {
		t.Error("items must be an empty list, not null")
	}
	if !plan.GeneratedAt.Equal(now) || plan.AppID != 2 || plan.Target != "t" {
		t.Errorf("plan header = %+v", plan)
	}
}

// TestBuildCarriesAnEmptyProtectionsList keeps the additive field a list: the UI
// and an agent both map over it, and a null row would be a different shape.
func TestBuildCarriesAnEmptyProtectionsList(t *testing.T) {
	plan := Build(1, "/work/app", nil, 0, time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC))
	if plan.Protections == nil {
		t.Fatal("Protections is nil; want an empty list")
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"protections":[]`) {
		t.Fatalf("protections must serialize as an empty array: %s", raw)
	}
	if !strings.Contains(string(raw), `"items":[]`) {
		t.Fatalf("items must serialize as an empty array: %s", raw)
	}
	if plan.Schema != Schema {
		t.Errorf("schema = %q, want v1: the field is additive", plan.Schema)
	}
}
