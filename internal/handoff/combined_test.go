package handoff

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/protect"
)

// TestEmbeddedSectionBodiesDropTheStandaloneHeader: a brief embedded in a
// combined hand-off starts at its section's facts and rules, and leaves the
// title, the app/folder header and the branch/commit rules to the combined
// prompt that owns the session.
func TestEmbeddedSectionBodiesDropTheStandaloneHeader(t *testing.T) {
	finding := dragnet.Finding{
		ID: "F-001", Severity: dragnet.High, Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/prompt.ts", Line: 12},
		Evidence: "system: hello", Why: "The prompt ships.",
	}
	item := protect.Item{
		ID: protect.ItemHonest, Title: "What agents read", Why: "Agents read it.", Status: protect.StatusMissing,
		Files: []string{"public/agents.md"},
	}
	plan := carbon.Plan{Origin: carbon.OriginTemplate, Summary: "The price table ships."}

	bodies := map[string]string{
		"finding": BuildPrompt(PromptInput{AppID: 7, AppName: "Demo", Folder: "/src", Finding: finding, Embedded: true}),
		"batch": BuildBatchPrompt(BatchPromptInput{
			AppID: 7, AppName: "Demo", Folder: "/src",
			Findings: []dragnet.Finding{finding, finding}, Embedded: true,
		}),
		"protection": BuildProtectionPrompt(ProtectionInput{
			AppID: 7, AppName: "Demo", Folder: "/src", Items: []protect.Item{item}, Embedded: true,
		}),
		"hardening": BuildHardeningPrompt(HardeningInput{
			AppID: 7, AppName: "Demo", Folder: "/src", Plan: plan,
			Items:    []carbon.Item{{ID: carbon.TechSourcemaps, Title: "Turn source maps off", Status: carbon.ItemPlanned}},
			Embedded: true,
		}),
		"perimeter": BuildPerimeterPrompt(PerimeterPromptInput{
			AppID: 7, AppName: "Demo", Folder: "/src", Upstream: "http://127.0.0.1:8080", Embedded: true,
		}),
	}
	for name, body := range bodies {
		if strings.HasPrefix(body, "# ") {
			t.Errorf("%s body keeps its standalone title:\n%s", name, body)
		}
		for _, unwanted := range []string{
			"Branch (only if the folder is a git repo)",
			"create and switch to the branch",
			"commit each fixed finding",
			"One commit per item",
		} {
			if strings.Contains(body, unwanted) {
				t.Errorf("%s body still carries %q:\n%s", name, unwanted, body)
			}
		}
		for _, wanted := range []string{"## Rules", "1. Work only inside the folder above."} {
			if !strings.Contains(body, wanted) {
				t.Errorf("%s body lacks %q:\n%s", name, wanted, body)
			}
		}
	}
}

// TestCombinedPromptNamesOneBranch is the contract of the combined hand-off:
// every embedded body has left its own branch rule behind, so a session that
// covers several sections still names exactly one branch.
func TestCombinedPromptNamesOneBranch(t *testing.T) {
	finding := dragnet.Finding{
		ID: "F-001", Severity: dragnet.High, Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/prompt.ts", Line: 12},
		Evidence: "system: hello", Why: "The prompt ships.",
	}
	parts := []CombinedPart{
		{Section: "dragnet", Title: "Dragnet", Brief: BuildBatchPrompt(BatchPromptInput{
			AppID: 7, AppName: "Demo", Folder: "/src",
			Findings: []dragnet.Finding{finding}, Embedded: true,
		}), Verify: "call verify_fix"},
		{Section: "maze", Title: "Maze", Brief: BuildProtectionPrompt(ProtectionInput{
			AppID: 7, AppName: "Demo", Folder: "/src",
			Items:    []protect.Item{{ID: protect.ItemTrap, Title: "Traps", Status: protect.StatusMissing}},
			Embedded: true,
		}), Verify: "call verify_fix"},
		{Section: "perimeter", Title: "Perimeter", Brief: BuildPerimeterPrompt(PerimeterPromptInput{
			AppID: 7, AppName: "Demo", Folder: "/src", Upstream: "http://127.0.0.1:8080", Embedded: true,
		}), Verify: "call verify_fix"},
	}
	prompt := BuildCombinedPrompt(CombinedInput{
		AppID: 7, AppName: "Demo", Folder: "/src", Parts: parts,
		Started: time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC),
	})

	branches := distinctBranchNames(prompt)
	if len(branches) != 1 {
		t.Fatalf("combined prompt names %d branches %v, want one:\n%s", len(branches), branches, prompt)
	}
	if branches[0] != "sentinel/agent-7-20261209-140000" {
		t.Errorf("branch = %q, want the combined header's sentinel/agent-7-20261209-140000", branches[0])
	}
}

// distinctBranchNames lists the branch names a prompt hands to an agent.
func distinctBranchNames(prompt string) []string {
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
