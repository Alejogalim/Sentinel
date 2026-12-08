package handoff

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/protect"
)

func TestHardeningPromptCarriesItemsAndRules(t *testing.T) {
	plan := carbon.Plan{
		AppID:   12,
		Commit:  "abc1234",
		Origin:  carbon.OriginTemplate,
		AIError: "no model configured; this plan came from templates",
		Summary: "Your pricing table ships to the browser. Move it behind an API first.",
		Profile: carbon.Profile{
			Profile:   protect.Profile{Framework: "vite"},
			Stacks:    []string{carbon.StackWeb},
			Languages: []string{"ts"},
			Build:     []carbon.Command{{Dir: "web", Run: "npm run build", Source: "web/package.json scripts.build"}},
			Test:      []carbon.Command{{Dir: "web", Run: "npm test", Source: "web/package.json scripts.test"}},
		},
		CrownJewels: []carbon.CrownJewel{{
			File: "web/src/pricing.ts", Line: 42, Name: "computeQuote",
			Why: "the price table and discount rules", Client: true,
		}},
	}
	items := []carbon.Item{
		{
			ID: carbon.TechServerLogic, Title: "Move pricing to your server",
			Why:      "The price table ships in the bundle, so a copier can read it.",
			Protects: "AI agents reading your shipped bundle",
			Strength: carbon.LevelHigh, Risk: carbon.LevelHigh, RiskNote: "latency, offline support",
			Evidence: []carbon.Evidence{{File: "web/src/pricing.ts", Line: 42, Note: "computeQuote holds the price table"}},
			Files:    []string{"web/src/pricing.ts", "web/src/api/quote.ts"},
			Steps:    []string{"Extract the price table", "Serve it from POST /api/quote", "Call the endpoint from computeQuote"},
			Verify:   []string{carbon.GateBuild, carbon.GateTests},
			Status:   carbon.ItemPlanned,
		},
		{
			ID: carbon.TechSourcemaps, Title: "Turn source maps off",
			Why:      "The public .map hands a copier the original TypeScript.",
			Protects: "a copier recovering your source",
			Strength: carbon.LevelMedium, Risk: carbon.LevelLow, RiskNote: "stack traces get worse",
			Evidence: []carbon.Evidence{{File: "vite.config.ts", Line: 3, Note: "sourcemap: true"}},
			Files:    []string{"vite.config.ts"},
			Steps:    []string{"Set build.sourcemap to false"},
			Verify:   []string{carbon.GateBuild},
			Status:   carbon.ItemPlanned,
		},
	}

	prompt := BuildHardeningPrompt(HardeningInput{
		AppID: 12, AppName: "Tradequote", Folder: "/tmp/tradequote", Plan: plan, Items: items,
	})

	branch := regexp.MustCompile(`sentinel/carbon-\d{8}-\d{6}`).FindString(prompt)
	if branch == "" {
		t.Fatalf("prompt names no sentinel/carbon-<UTC> branch:\n%s", prompt)
	}
	for _, want := range []string{
		"Tradequote", "appId 12", "/tmp/tradequote", branch,
		"vite", "npm run build", "npm test",
		"computeQuote", "web/src/pricing.ts:42", "ships to the client",
		"C-server-logic", "C-sourcemaps", "vite.config.ts:3",
		"Move pricing to your server", "latency, offline support",
		"Sentinel checks: build, tests",
		"Never weaken auth, CSP, security headers",
		"debugProtection", "selfDefending", "domainLock",
		"node_modules",
		"sentinel: <item title>",
		"verify_fix", "at most 3 times",
		"git revert", "BROKE THE APP",
		"item | commit | verdict",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt is missing %q", want)
		}
	}
	if strings.Index(prompt, "C-server-logic") > strings.Index(prompt, "C-sourcemaps") {
		t.Error("items must be printed in plan order")
	}
}

func TestHardeningPromptWithoutCrownJewelsOrEvidence(t *testing.T) {
	item := carbon.Item{ID: carbon.TechGoGarble, Title: "Garble the Go build", Status: carbon.ItemPlanned}
	prompt := BuildHardeningPrompt(HardeningInput{
		AppID: 4, AppName: "api", Folder: "/tmp/api",
		Plan:  carbon.Plan{Origin: carbon.OriginTemplate},
		Items: []carbon.Item{item},
	})
	if !strings.Contains(prompt, "Framework: unknown") {
		t.Errorf("an empty profile still reads as a profile:\n%s", prompt)
	}
	if strings.Contains(prompt, "## Crown jewels") {
		t.Error("no crown jewels were marked, so the section must be absent")
	}
	if !strings.Contains(prompt, "C-go-garble") {
		t.Error("the item is still printed")
	}
}
