package handoff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/carbon"
)

func analysisTestInput() AnalysisInput {
	return AnalysisInput{
		AppID:   7,
		AppName: "Tradequote",
		Folder:  "/tmp/tradequote",
		Profile: carbon.Profile{
			Stacks:    []string{carbon.StackWeb, carbon.StackGo},
			Languages: []string{"ts", "go"},
		},
		CrownJewels: []carbon.CrownJewel{{
			File: "web/src/lib/pricing.ts", Line: 9, Name: "quoteTotal",
			Why: "the quote rule a copier would reuse", Client: true,
		}},
		Catalog: carbon.Catalog(),
		Theater: carbon.Theater(),
	}
}

// TestBuildAnalysisPromptCoversTheVocabulary: the brief is the product, so every
// catalog id, every theater id and every rule the tool enforces is in it.
func TestBuildAnalysisPromptCoversTheVocabulary(t *testing.T) {
	in := analysisTestInput()
	got := BuildAnalysisPrompt(in)

	for _, tech := range in.Catalog {
		if !strings.Contains(got, tech.ID) {
			t.Errorf("prompt is missing catalog id %s", tech.ID)
		}
		if !strings.Contains(got, tech.Title) {
			t.Errorf("prompt is missing catalog title %q", tech.Title)
		}
		if tech.Strength != "" && !strings.Contains(got, tech.Strength) {
			t.Errorf("prompt is missing %s's strength %q", tech.ID, tech.Strength)
		}
		if tech.Risk != "" && !strings.Contains(got, tech.Risk) {
			t.Errorf("prompt is missing %s's risk %q", tech.ID, tech.Risk)
		}
	}
	for _, tech := range in.Theater {
		if !strings.Contains(got, tech.ID) {
			t.Errorf("prompt is missing theater id %s", tech.ID)
		}
	}
	wants := []string{
		"Tradequote",
		"appId 7",
		"/tmp/tradequote",
		"## Read the whole project before deciding anything",
		"Stacks: web, go",
		"Languages: ts, go",
		"web/src/lib/pricing.ts:9",
		"ships to the client",
		"## How to choose",
		"Server-side first when crown-jewel logic still ships to the client",
		"At most six items",
		"## Evidence rules",
		"Every item cites at least one real `file:line`",
		"submit_hardening_plan",
		"at most three submissions",
		"Your plan is in Sentinel → Fortify → Carbon",
		"Analysis only. Do not modify, create or delete any file",
		"No git operations",
		"No installs",
		"Never weaken a protection",
	}
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("prompt is missing %q", want)
		}
	}
}

// TestBuildAnalysisPromptExampleIsAValidSubmission extracts the fenced JSON and
// reads it as the tool would: an agent copies this shape literally.
func TestBuildAnalysisPromptExampleIsAValidSubmission(t *testing.T) {
	in := analysisTestInput()
	got := BuildAnalysisPrompt(in)

	const open = "```json\n"
	start := strings.Index(got, open)
	if start < 0 {
		t.Fatal("prompt has no JSON example")
	}
	rest := got[start+len(open):]
	end := strings.Index(rest, "```")
	if end < 0 {
		t.Fatal("JSON example is not closed")
	}
	var example struct {
		AppID int64  `json:"appId"`
		Agent string `json:"agent"`
		Plan  struct {
			Summary string `json:"summary"`
			Items   []struct {
				ID       string   `json:"id"`
				Why      string   `json:"why"`
				Steps    []string `json:"steps"`
				Evidence []struct {
					File string `json:"file"`
					Line int    `json:"line"`
					Note string `json:"note"`
				} `json:"evidence"`
			} `json:"items"`
			CrownJewels []struct {
				File   string `json:"file"`
				Line   int    `json:"line"`
				Client bool   `json:"client"`
			} `json:"crownJewels"`
			Rejected []struct {
				ID     string `json:"id"`
				Reason string `json:"reason"`
			} `json:"rejected"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(rest[:end]), &example); err != nil {
		t.Fatalf("example is not valid JSON: %v\n%s", err, rest[:end])
	}
	if example.AppID != in.AppID {
		t.Errorf("example appId = %d, want %d", example.AppID, in.AppID)
	}
	if example.Agent != "claude" {
		t.Errorf("example agent = %q, want the picker's id", example.Agent)
	}
	if len(example.Plan.Items) == 0 {
		t.Fatal("example plan has no items")
	}
	if example.Plan.Items[0].ID != in.Catalog[0].ID {
		t.Errorf("example item id = %q, want the catalog's first id", example.Plan.Items[0].ID)
	}
	if example.Plan.Items[0].Evidence[0].File != in.CrownJewels[0].File {
		t.Errorf("example evidence file = %q, want the crown jewel's file", example.Plan.Items[0].Evidence[0].File)
	}
	if len(example.Plan.CrownJewels) != 1 || !example.Plan.CrownJewels[0].Client {
		t.Errorf("example crown jewels = %+v, want the client-side hint", example.Plan.CrownJewels)
	}
	if len(example.Plan.Rejected) != 1 || example.Plan.Rejected[0].ID != in.Theater[0].ID {
		t.Errorf("example rejected = %+v, want the first theater id", example.Plan.Rejected)
	}
}

// TestBuildAnalysisPromptWithoutFacts: an empty app is still a complete brief —
// no catalog, no jewels, no theater, and no panic.
func TestBuildAnalysisPromptWithoutFacts(t *testing.T) {
	got := BuildAnalysisPrompt(AnalysisInput{AppID: 1, AppName: "Empty", Folder: "/tmp/empty"})
	wants := []string{
		"The catalog is empty for this install",
		"did not mark any pricing, scoring, licensing or gating logic",
		"submit_hardening_plan",
		"Stacks: none detected",
	}
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("prompt is missing %q", want)
		}
	}
	if strings.Contains(got, "## Techniques Sentinel does not recommend") {
		t.Error("the prompt shows an empty theater section")
	}
}
