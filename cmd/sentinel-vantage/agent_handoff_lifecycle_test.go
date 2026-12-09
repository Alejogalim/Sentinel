package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/protect"
)

// TestAgentLaunchCombinedPromptHasEveryPart hands two sections to one agent and
// checks the report is one document with a part for each, not one section's
// prompt with another's appended.
func TestAgentLaunchCombinedPromptHasEveryPart(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	core, st := newCore(t)
	app, finding := seedAgentApp(t, st, t.TempDir())
	findingID := "D-" + dragnet.Fingerprint(finding)

	res, payload := call(t, core, http.MethodPost, "/api/agent/launch", map[string]any{
		"appId": app.ID, "items": []string{findingID, protect.ItemTrap}, "agent": "claude", "dryRun": true,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("combined dryRun = %d (%s)", res.StatusCode, payload)
	}
	var got struct {
		Prompt   string   `json:"prompt"`
		Count    int      `json:"count"`
		Sections []string `json:"sections"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Count != 2 {
		t.Errorf("count = %d, want 2", got.Count)
	}
	if len(got.Sections) != 2 || got.Sections[0] != "dragnet" || got.Sections[1] != "maze" {
		t.Fatalf("sections = %v, want [dragnet maze]", got.Sections)
	}
	for _, want := range []string{
		"## Part 1 —", "## Part 2 —",
		finding.ID, protect.ItemTrap,
		"The rules for the whole session",
		"Sentinel check for this part",
		"## When you are done",
	} {
		if !containsAll(got.Prompt, want) {
			t.Errorf("the combined prompt lacks %q:\n%s", want, got.Prompt)
		}
	}
	// One session has one branch. Each embedded brief drops the branch rule its
	// standalone report carries, so only the combined header names a branch.
	branches := branchNames(got.Prompt)
	if len(branches) != 1 {
		t.Errorf("combined prompt names %d branches %v, want exactly one:\n%s", len(branches), branches, got.Prompt)
	}
}

// TestAgentPendingListsEverySection checks the pending list is what each section
// already stores, in the launcher's order: Perimeter, findings, Carbon, Tripwire,
// Maze, build.
func TestAgentPendingListsEverySection(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	core, st := newCore(t)
	app := carbonTestApp(t, st)
	// HardenBuild needs the Vite options on their own lines to recognise them.
	viteConfig := "import { defineConfig } from 'vite'\nexport default defineConfig({\n  build: {\n    sourcemap: true,\n  },\n})\n"
	if err := os.WriteFile(filepath.Join(app.Root, "vite.config.ts"), []byte(viteConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	finding := dragnet.Finding{
		ID: "F-001", Severity: "high", Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/main.ts", Line: 2}, Evidence: "console.log(total)",
		Why: "A prompt ships in the bundle.",
	}
	if err := st.SaveReport(ctx, app.ID, dragnet.Report{Kind: "folder", Findings: []dragnet.Finding{finding}}); err != nil {
		t.Fatal(err)
	}
	if err := carbon.SavePlan(ctx, st, carbonTestPlan(app.ID)); err != nil {
		t.Fatal(err)
	}

	res, payload := call(t, core, http.MethodGet, "/api/agent/pending?appId="+itoa(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET pending = %d (%s)", res.StatusCode, payload)
	}
	var got struct {
		Items []pendingItem `json:"items"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		itemPerimeter:                       "perimeter",
		"D-" + dragnet.Fingerprint(finding): "dragnet",
		carbon.TechServerLogic:              "carbon",
		carbon.TechSourcemaps:               "carbon",
		protect.ItemCanaries:                "tripwire",
		protect.ItemHonest:                  "maze",
		protect.ItemTrap:                    "maze",
		itemHardenBuild:                     "build",
	}
	order := map[string]int{}
	for i, section := range launchSections {
		order[section] = i
	}
	last := -1
	for _, item := range got.Items {
		if section, ok := want[item.ID]; ok {
			if item.Section != section {
				t.Errorf("%s section = %q, want %q", item.ID, item.Section, section)
			}
			delete(want, item.ID)
		}
		if item.Status == "" {
			t.Errorf("%s has no status", item.ID)
		}
		if rank, ok := order[item.Section]; ok {
			if rank < last {
				t.Errorf("sections are out of order at %s: %q after rank %d", item.ID, item.Section, last)
			}
			last = rank
		}
	}
	for id := range want {
		t.Errorf("pending is missing %s", id)
	}
	if len(got.Items) == 0 || got.Items[0].ID != itemPerimeter {
		t.Errorf("first pending item = %+v, want P-perimeter", got.Items[0])
	}
	if got.Items[len(got.Items)-1].ID != itemHardenBuild {
		t.Errorf("last pending item = %+v, want H-build", got.Items[len(got.Items)-1])
	}
}

// TestAgentPendingPerimeterNeedsALiveGatewayAndAPassingTest keeps P-perimeter on
// the list until the gateway answers right now and the last self-test passed with
// no bypass. A stored pass from a gateway that has since stopped is not done.
func TestAgentPendingPerimeterNeedsALiveGatewayAndAPassingTest(t *testing.T) {
	ctx := context.Background()
	core, st, _ := newPerimeterTestCore(t)
	app := createPerimeterApp(t, st, "Guarded", "http://127.0.0.1:8099")
	_, gateway := newFakeGateway(t, "")
	remoteTarget(t, st, app.ID, gateway.URL, "", "")

	pendingIDs := func() map[string]string {
		res, payload := call(t, core, http.MethodGet, "/api/agent/pending?appId="+itoa(app.ID), nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET pending = %d (%s)", res.StatusCode, payload)
		}
		var got struct {
			Items []pendingItem `json:"items"`
		}
		if err := json.Unmarshal(payload, &got); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, item := range got.Items {
			out[item.ID] = item.Status
		}
		return out
	}

	if status, ok := pendingIDs()[itemPerimeter]; !ok || status != "self-test not run" {
		t.Errorf("a live gateway with no self-test = %q (present %v), want self-test not run", status, ok)
	}

	bypass, err := json.Marshal(selftestResult{Pass: true, ThroughGateway: true, Bypass: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SavePerimeterSelftest(ctx, app.ID, bypass, time.Now()); err != nil {
		t.Fatal(err)
	}
	if status, ok := pendingIDs()[itemPerimeter]; !ok || status != "bypass found" {
		t.Errorf("a bypassing self-test = %q (present %v), want bypass found", status, ok)
	}

	pass, err := json.Marshal(selftestResult{Pass: true, ThroughGateway: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SavePerimeterSelftest(ctx, app.ID, pass, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := pendingIDs()[itemPerimeter]; ok {
		t.Error("P-perimeter is still pending after a passing, bypass-free self-test on a live gateway")
	}

	// The stored pass belonged to a gateway that is no longer answering. Nothing
	// goes through it now, so the work is not done.
	gateway.Close()
	if status, ok := pendingIDs()[itemPerimeter]; !ok || status != "gateway not answering" {
		t.Errorf("P-perimeter with a stopped gateway = %q (present %v), want gateway not answering", status, ok)
	}
}

// branchNames lists the distinct branch names a prompt hands to an agent.
func branchNames(prompt string) []string {
	re := regexp.MustCompile(`sentinel/(?:agent|perimeter|carbon)-[^\s` + "`" + `]+`)
	seen := map[string]bool{}
	var out []string
	for _, name := range re.FindAllString(prompt, -1) {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}
