package carbon

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/store"
)

// submitTestApp is the fixture app for AcceptPlan tests.
var submitTestApp = store.App{ID: 12, Name: "tq", Kind: "web", Root: scanTestFixture}

func TestAcceptPlanHappyPath(t *testing.T) {
	detected := FindCrownJewels(scanTestFixture, Detect(scanTestFixture))
	if len(detected) == 0 {
		t.Fatal("fixture has no detected crown jewel, so the merge cannot be tested")
	}
	seed := detected[0]
	summary := "A copier can read the pricing rules that ship in web/src/lib/pricing.ts. " +
		"Move them behind the API first, then stop publishing source maps."
	sub := SubmittedPlan{
		Summary: summary,
		Items: []SubmittedItem{
			{
				ID:       TechServerLogic,
				Why:      "computeQuote ships in the browser bundle",
				Steps:    []string{"Move computeQuote behind the existing Go API."},
				Files:    []string{"web/src/lib/pricing.ts", "api/main.go"},
				Evidence: []SubmittedEvidence{{File: "web/src/lib/pricing.ts", Line: 1, Note: "the quote math ships here"}},
			},
			{
				ID:       TechSourcemaps,
				Why:      "the Vite build publishes source maps",
				Files:    []string{"web/vite.config.ts"},
				Evidence: []SubmittedEvidence{{File: "web/vite.config.ts", Line: 1, Note: "build.sourcemap is on"}},
			},
		},
		CrownJewels: []SubmittedJewel{{
			File: seed.File, Line: seed.Line, Name: seed.Name,
			Why: "pricing a copier would copy", Client: !seed.Client,
		}},
		Rejected: []SubmittedRejected{{
			ID: TechJSStrings, Reason: "Scrambling strings buys minutes; moving the logic matters more.",
		}},
	}
	plan, problems, err := AcceptPlan(context.Background(), submitTestApp, sub, "claude", "claude-opus-4")
	if err != nil {
		t.Fatalf("AcceptPlan: %v", err)
	}
	if len(problems) != 0 {
		t.Errorf("problems = %v, want none for a clean plan", problems)
	}
	if plan.Origin != OriginAgent || plan.Agent != "claude" || plan.Model != "claude-opus-4" {
		t.Errorf("origin/agent/model = %q/%q/%q, want agent/claude/claude-opus-4", plan.Origin, plan.Agent, plan.Model)
	}
	if plan.AppID != submitTestApp.ID {
		t.Errorf("appId = %d, want %d", plan.AppID, submitTestApp.ID)
	}
	if !scanHasStack(plan.Profile, StackWeb) || !scanHasStack(plan.Profile, StackGo) {
		t.Errorf("profile stacks = %v, want the detected web and go", plan.Profile.Stacks)
	}
	if len(plan.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(plan.Items))
	}
	item := plan.Items[0]
	if item.ID != TechServerLogic {
		t.Errorf("first item = %s, want C-server-logic first when client logic ships", item.ID)
	}
	tech, _ := TechniqueByID(item.ID)
	if item.Strength != tech.Strength || item.Risk != tech.Risk || item.Protects != tech.Protects || item.RiskNote != tech.RiskNote {
		t.Errorf("item did not take strength/risk/protects/riskNote from the catalog: %+v", item)
	}
	if item.Why != "computeQuote ships in the browser bundle" {
		t.Errorf("why = %q, want the agent's tailored sentence kept", item.Why)
	}
	if item.Status != ItemPlanned || len(item.Verify) == 0 {
		t.Errorf("status/verify = %q/%v, want planned with the catalog gates", item.Status, item.Verify)
	}
	for _, want := range []string{"web/src/lib/pricing.ts", "web/vite.config.ts"} {
		if !profileTestHas(plan.Read, want) {
			t.Errorf("read = %v, want it to carry the cited %s", plan.Read, want)
		}
	}
	if len(plan.CrownJewels) == 0 {
		t.Fatal("plan has no crown jewels")
	}
	first := plan.CrownJewels[0]
	if first.File != seed.File || first.Name != seed.Name {
		t.Errorf("first jewel = %+v, want the agent's validated %s %s", first, seed.File, seed.Name)
	}
	if first.Client != seed.Client {
		t.Errorf("jewel client = %v, want %v recomputed from the app's client scope", first.Client, seed.Client)
	}
	dupes := 0
	for _, j := range plan.CrownJewels {
		if j.File == seed.File && j.Name == seed.Name {
			dupes++
		}
	}
	if dupes != 1 {
		t.Errorf("jewel %s %s appears %d times, want it deduped to one", seed.File, seed.Name, dupes)
	}
	var agentReason string
	for _, r := range plan.Rejected {
		if r.ID == TechJSStrings {
			agentReason = r.Reason
		}
	}
	if agentReason != "Scrambling strings buys minutes; moving the logic matters more." {
		t.Errorf("rejected C-js-strings reason = %q, want the agent's reason", agentReason)
	}
	if plan.Summary != summary {
		t.Errorf("summary = %q, want the agent's two sentences kept", plan.Summary)
	}
	if plan.Created.IsZero() {
		t.Error("plan has no created time")
	}
}

func TestAcceptPlanListsProblemsAndKeepsTheRest(t *testing.T) {
	sub := SubmittedPlan{
		Summary: "A copier can read the pricing rules. Move them behind the API first.",
		Items: []SubmittedItem{
			{
				ID:       TechServerLogic,
				Why:      "pricing ships in the bundle",
				Evidence: []SubmittedEvidence{{File: "web/src/lib/pricing.ts", Line: 1, Note: "quote math"}},
			},
			{
				ID:       "C-foo",
				Why:      "invented technique",
				Evidence: []SubmittedEvidence{{File: "web/src/lib/pricing.ts", Line: 1}},
			},
			{
				ID:       TechSecrets,
				Why:      "a key ships",
				Evidence: []SubmittedEvidence{{File: "web/src/lib/pricing.ts", Line: 9999, Note: "claimed key"}},
			},
			{
				ID:       TechJSStrings,
				Why:      "strings ship",
				Evidence: []SubmittedEvidence{{File: "../outside.ts", Line: 1, Note: "escape"}},
			},
		},
		CrownJewels: []SubmittedJewel{
			{File: "../outside.ts", Line: 1, Name: "escape", Why: "invented"},
			{File: "web/src/lib/pricing.ts", Line: 9999, Name: "tooFar", Why: "invented"},
		},
	}
	plan, problems, err := AcceptPlan(context.Background(), submitTestApp, sub, "codex", "")
	if err != nil {
		t.Fatalf("AcceptPlan: %v", err)
	}
	if len(plan.Items) != 1 || plan.Items[0].ID != TechServerLogic {
		t.Fatalf("items = %+v, want only the one valid item", plan.Items)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{
		"item C-foo: unknown technique id",
		"item C-secrets: web/src/lib/pricing.ts:9999 is past the end of the file",
		"item C-js-strings:",
		"leaves the app folder",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems %q do not mention %q", joined, want)
		}
	}
	for _, j := range plan.CrownJewels {
		if j.File == "../outside.ts" || j.Name == "tooFar" {
			t.Errorf("crown jewel %+v survived although its file or line is not in the app", j)
		}
	}
	if plan.Model != "" {
		t.Errorf("model = %q, want empty when the caller named none", plan.Model)
	}
}

func TestAcceptPlanEveryItemDroppedIsRejected(t *testing.T) {
	sub := SubmittedPlan{
		Summary: "Nothing here can be backed.",
		Items: []SubmittedItem{
			{ID: "C-foo", Why: "invented", Evidence: []SubmittedEvidence{{File: "web/src/lib/pricing.ts", Line: 1}}},
			{ID: TechSecrets, Why: "bad line", Evidence: []SubmittedEvidence{{File: "web/src/lib/pricing.ts", Line: 9999}}},
			{ID: TechJSStrings, Why: "escape", Evidence: []SubmittedEvidence{{File: "../outside.ts", Line: 1}}},
		},
	}
	plan, problems, err := AcceptPlan(context.Background(), submitTestApp, sub, "opencode", "")
	if !errors.Is(err, ErrPlanRejected) {
		t.Fatalf("err = %v, want ErrPlanRejected", err)
	}
	if len(problems) == 0 {
		t.Fatal("a rejected plan must list its problems")
	}
	for _, want := range []string{"unknown technique id", "past the end of the file", "leaves the app folder"} {
		if !strings.Contains(strings.Join(problems, "\n"), want) {
			t.Errorf("problems %v do not mention %q", problems, want)
		}
	}
	if !strings.Contains(err.Error(), "unknown technique id") {
		t.Errorf("error %q does not carry the problems", err)
	}
	if len(plan.Items) != 0 || plan.Origin != "" {
		t.Errorf("plan = %+v, want no plan when nothing survives", plan)
	}
}

// TestAcceptPlanListsRejectedCrownJewels: a jewel the agent claims but Sentinel
// cannot back is one problem per claim — a path out of the folder, a file that
// does not exist, a line past the end — and the valid jewel still lands.
func TestAcceptPlanListsRejectedCrownJewels(t *testing.T) {
	sub := SubmittedPlan{
		Summary: "One jewel is real; the rest cannot be backed.",
		Items: []SubmittedItem{{
			ID:       TechServerLogic,
			Why:      "computeQuote ships in the browser bundle",
			Steps:    []string{"Move computeQuote behind the existing Go API."},
			Files:    []string{"web/src/lib/pricing.ts"},
			Evidence: []SubmittedEvidence{{File: "web/src/lib/pricing.ts", Line: 1, Note: "the quote math ships here"}},
		}},
		CrownJewels: []SubmittedJewel{
			{File: "../outside.ts", Line: 1, Name: "escapes", Why: "invented"},
			{File: "web/src/lib/nope.ts", Line: 3, Name: "missing", Why: "invented"},
			{File: "web/src/lib/pricing.ts", Line: 9999, Name: "tooFar", Why: "invented"},
			{File: "web/src/lib/pricing.ts", Line: 2, Name: "kept", Why: "the quote math a copier would take"},
		},
	}
	plan, problems, err := AcceptPlan(context.Background(), submitTestApp, sub, "claude", "")
	if err != nil {
		t.Fatalf("AcceptPlan: %v", err)
	}
	if len(problems) != 3 {
		t.Fatalf("problems = %v, want one per rejected jewel", problems)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{
		`crown jewel ../outside.ts: "../outside.ts" leaves the app folder`,
		`crown jewel web/src/lib/nope.ts: "web/src/lib/nope.ts" does not exist`,
		"crown jewel web/src/lib/pricing.ts: line 9999 is past the end of the file",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems %q do not mention %q", joined, want)
		}
	}
	kept := false
	for _, j := range plan.CrownJewels {
		if j.Name == "tooFar" || j.File == "../outside.ts" || j.File == "web/src/lib/nope.ts" {
			t.Errorf("crown jewel %+v survived although Sentinel could not back it", j)
		}
		if j.Name == "kept" && j.File == "web/src/lib/pricing.ts" && j.Line == 2 && j.Client {
			kept = true
		}
	}
	if !kept {
		t.Errorf("the valid jewel was dropped: %+v", plan.CrownJewels)
	}
}

func TestAcceptPlanNoFolder(t *testing.T) {
	_, _, err := AcceptPlan(context.Background(), store.App{ID: 3, Name: "nowhere"}, SubmittedPlan{}, "claude", "")
	if err == nil || errors.Is(err, ErrPlanRejected) {
		t.Fatalf("err = %v, want a folder error", err)
	}
	if !strings.Contains(err.Error(), "no folder") {
		t.Errorf("err = %v, want it to name the missing folder", err)
	}
}

func TestSubmittedPlanSchema(t *testing.T) {
	raw := SubmittedPlanSchema()
	if !json.Valid(raw) {
		t.Fatalf("schema is not valid JSON: %s", raw)
	}
	var schema struct {
		Properties struct {
			Items struct {
				MaxItems int `json:"maxItems"`
				Items    struct {
					Properties struct {
						ID struct {
							Enum []string `json:"enum"`
						} `json:"id"`
					} `json:"properties"`
					Required []string `json:"required"`
				} `json:"items"`
			} `json:"items"`
			Rejected struct {
				Items struct {
					Properties struct {
						ID struct {
							Enum []string `json:"enum"`
						} `json:"id"`
					} `json:"properties"`
				} `json:"items"`
			} `json:"rejected"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("unmarshal schema: %v", err)
	}
	enum := schema.Properties.Items.Items.Properties.ID.Enum
	catalog := Catalog()
	if len(enum) != len(catalog) {
		t.Fatalf("id enum has %d entries, want the %d catalog ids", len(enum), len(catalog))
	}
	has := map[string]bool{}
	for _, id := range enum {
		has[id] = true
	}
	for _, tech := range catalog {
		if !has[tech.ID] {
			t.Errorf("schema id enum omits %s", tech.ID)
		}
	}
	if has["C-invented"] {
		t.Error("schema id enum admits an invented technique")
	}
	if schema.Properties.Items.MaxItems != scanMaxItems {
		t.Errorf("items maxItems = %d, want %d", schema.Properties.Items.MaxItems, scanMaxItems)
	}
	for _, want := range []string{"id", "why", "steps", "files", "evidence"} {
		found := false
		for _, r := range schema.Properties.Items.Items.Required {
			if r == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("schema item does not require %q", want)
		}
	}
	if !containsString(schema.Properties.Rejected.Items.Properties.ID.Enum, "minify-only") {
		t.Error("rejected id enum omits the theater ids the plan refuses")
	}
}

func TestScanTwoSentences(t *testing.T) {
	got := scanTwoSentences("First sentence. Second sentence! Third one is cut.")
	if got != "First sentence. Second sentence!" {
		t.Errorf("scanTwoSentences = %q, want the first two sentences", got)
	}
	long := strings.Repeat("a", 500) + "."
	if n := utf8.RuneCountInString(scanTwoSentences(long)); n != 400 {
		t.Errorf("scanTwoSentences length = %d, want the 400-character cap", n)
	}
	if scanTwoSentences("   ") != "" {
		t.Error("scanTwoSentences of an empty summary must stay empty")
	}
}

func containsString(in []string, want string) bool {
	for _, s := range in {
		if s == want {
			return true
		}
	}
	return false
}
