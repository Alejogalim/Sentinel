package handoff

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
	"github.com/Alejogalim/sentinel/internal/protect"
)

func TestCapBatchKeepsWorstFirst(t *testing.T) {
	var fs []dragnet.Finding
	for i := range MaxBatchFindings {
		fs = append(fs, dragnet.Finding{ID: fmt.Sprintf("L-%d", i), Severity: dragnet.Low})
	}
	fs = append(fs, dragnet.Finding{ID: "H-1", Severity: dragnet.High}, dragnet.Finding{ID: "C-1", Severity: dragnet.Critical})

	kept, omitted := CapBatch(fs)
	if len(kept) != MaxBatchFindings || omitted != 2 {
		t.Fatalf("kept %d, omitted %d; want %d and 2", len(kept), omitted, MaxBatchFindings)
	}
	if kept[0].ID != "C-1" || kept[1].ID != "H-1" {
		t.Errorf("worst findings not first: %s, %s", kept[0].ID, kept[1].ID)
	}
	if fs[0].ID != "L-0" {
		t.Errorf("CapBatch reordered its input")
	}
}

func TestBuildBatchPromptCoversEveryFinding(t *testing.T) {
	high := dragnet.Finding{
		ID:       "F-001",
		Severity: dragnet.High,
		Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/prompt.ts", Line: 12},
		Evidence: "system: ``` nasty",
		Why:      "The system prompt ships in the bundle.",
	}
	low := dragnet.Finding{
		ID:       "F-002",
		Severity: dragnet.Low,
		Category: dragnet.CatPrompt,
		Location: dragnet.Location{File: "src/other.ts", Line: 3},
		Evidence: "plain",
		Why:      "Minor.",
	}
	started := time.Date(2026, 12, 8, 9, 30, 5, 0, time.UTC)

	out := BuildBatchPrompt(BatchPromptInput{
		AppID: 7, AppName: "Demo", Folder: "/src",
		Findings: []dragnet.Finding{high, low},
		Omitted:  3,
		Started:  started,
	})
	for _, want := range []string{
		"sentinel/agent-7-20261208-093005",
		"F-001", "F-002",
		fixplan.DragnetItemID(high), fixplan.DragnetItemID(low),
		"left out 3",
		"verify_fix` with appId 7",
		"`dismiss_finding` with appId 7",
		"````text",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("batch prompt missing %q", want)
		}
	}
}

func TestSecretsSectionOnlyForSecretFindings(t *testing.T) {
	secret := dragnet.Finding{
		ID:       "S-001",
		Severity: dragnet.Critical,
		Category: dragnet.CatSecret,
		Location: dragnet.Location{File: "server/config.ts", Line: 3},
		Evidence: "key: redacted",
		Why:      "A live key ships in the bundle.",
	}
	plain := dragnet.Finding{ID: "F-009", Severity: dragnet.Low, Category: dragnet.CatPrompt, Why: "Minor."}
	const marker = "## Secrets"

	if out := BuildPrompt(PromptInput{AppID: 7, AppName: "Demo", Folder: "/src", Finding: secret}); !strings.Contains(out, marker) || !strings.Contains(out, "closed_pending_rotation") {
		t.Errorf("single prompt for a secret lacks the SECRETS section")
	}
	if out := BuildPrompt(PromptInput{AppID: 7, AppName: "Demo", Folder: "/src", Finding: plain}); strings.Contains(out, marker) {
		t.Errorf("single prompt for a non-secret has a SECRETS section")
	}
	if out := BuildBatchPrompt(BatchPromptInput{AppID: 7, AppName: "Demo", Folder: "/src", Findings: []dragnet.Finding{plain}}); strings.Contains(out, marker) {
		t.Errorf("batch prompt with no secrets has a SECRETS section")
	}
	if out := BuildBatchPrompt(BatchPromptInput{AppID: 7, AppName: "Demo", Folder: "/src", Findings: []dragnet.Finding{plain, secret}}); !strings.Contains(out, marker) {
		t.Errorf("batch prompt with a secret lacks the SECRETS section")
	}
}

// TestBuildProtectionPromptCoversThePlan is the protection report's contract: the
// profile, every item with its files and state, and the rules that make handing
// the work over safe.
func TestBuildProtectionPromptCoversThePlan(t *testing.T) {
	profile := protect.Profile{
		Framework:  "vite",
		WebRoot:    "public",
		Server:     "go-mux",
		ServerFile: "api/main.go",
		Deploy:     "fly",
		Notes:      []string{"the frontend lives in web/"},
	}
	items := []protect.Item{
		{ID: protect.ItemHonest, Title: "Tell agents the rules", Why: "An agent that reads the licence can stop.", Status: protect.StatusMissing, Detail: "not written yet", Files: []string{"web/public/AGENTS.md", "web/public/robots.txt"}, Autofix: true},
		{ID: protect.ItemTrap, Title: "Set a robots trap", Why: "Copiers find plausible pages.", Status: protect.StatusAgentOnly, Detail: "no Go ServeMux or Express app found"},
	}
	got := BuildProtectionPrompt(ProtectionInput{
		AppID: 7, AppName: "Quotes", Folder: "/work/quotes", Profile: profile, Items: items,
		Trap:     protect.TrapState{Prefix: "/legacy-export", Published: false},
		Settings: protect.Settings{TrapPrefix: "/legacy-export"},
	})

	for _, want := range []string{
		"Quotes", "appId 7", "/work/quotes",
		"Framework: vite", "Web root: public", "Server: go-mux, in api/main.go", "Deploys to: fly",
		"the frontend lives in web/",
		"## 1. Tell agents the rules (M-honest)", "web/public/AGENTS.md", "Status now: missing",
		"## 2. Set a robots trap (M-trap)", "Status now: agent_only",
		"- Trap prefix: `/legacy-export/`",
		// The spec, because M-trap has no generator for this stack.
		"SENTINEL_TRAP_FILE", "X-Robots-Tag: noindex, nofollow", "sentinel-trap hit", "ed25519",
		// The rules.
		"Never put `AGENTS.md` at the repository root; it goes only in the detected public web root", "Never commit `.sentinel/`",
		"Never link the trap prefix", "Never publish trap content", "`verify_fix`",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the prompt does not mention %q:\n%s", want, got)
		}
	}
	// The branch it names is Sentinel's agent branch, so a reviewer can read it.
	if !strings.Contains(got, "sentinel/agent-7-") {
		t.Errorf("the prompt does not name the agent branch:\n%s", got)
	}
	// A public key that is present is printed as the base64 the middleware embeds.
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i)
	}
	withKey := BuildProtectionPrompt(ProtectionInput{
		AppID: 7, AppName: "Quotes", Folder: "/work/quotes", Profile: profile, Items: items[1:],
		Settings: protect.Settings{TrapPrefix: "/legacy-export"}, PublicKey: pub,
	})
	if !strings.Contains(withKey, "Ed25519") || !strings.Contains(withKey, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=") {
		t.Errorf("the prompt does not carry the public key:\n%s", withKey)
	}
}

// TestBuildProtectionPromptOmitsTheSpecWhenSentinelGenerates is the other side: a
// stack with a generator gets its files, not a specification it does not need.
func TestBuildProtectionPromptOmitsTheSpecWhenSentinelGenerates(t *testing.T) {
	got := BuildProtectionPrompt(ProtectionInput{
		AppID: 3, AppName: "Quotes", Folder: "/work/quotes",
		Profile: protect.Profile{Framework: "go", Server: "go-mux", ServerFile: "main.go"},
		Items: []protect.Item{{
			ID: protect.ItemTrap, Title: "Set a robots trap", Status: protect.StatusMissing,
			Files: []string{"sentinel_trap.go", "main.go"}, Autofix: true,
		}},
		Settings: protect.Settings{TrapPrefix: "/legacy-export"},
	})
	if strings.Contains(got, "SENTINEL_TRAP_FILE") {
		t.Errorf("the prompt carries the specification for a stack Sentinel generates:\n%s", got)
	}
	if !strings.Contains(got, "sentinel_trap.go") {
		t.Errorf("the prompt does not name the files the patch writes:\n%s", got)
	}
}

// TestBuildProtectionPromptCarriesTheMarks is T-canaries: every value appears
// verbatim, one per line, with its kind and placement, the per-kind shipping
// rule, the prohibitions, and the verification loop with build:true.
func TestBuildProtectionPromptCarriesTheMarks(t *testing.T) {
	cans := []CanaryBrief{
		{Value: "ledgerAliasV7", Kind: "function", Placement: "src/lib/ledger.ts — the exported helper", Status: "in_source"},
		{Value: "Every deck is scheduled twice nightly", Kind: "copy", Placement: "src/screens/Stats.tsx — the empty-state paragraph", Status: "missing"},
		{Value: "SF-4180-Q", Kind: "record", Placement: "seed/decks.json — the decks array, inserted at row 3 of 40", Body: `{"sku":"SF-4180-Q","name":"Rail Cursor Review","count":18}`},
		{Value: "8.37%", Kind: "config", Placement: "src/screens/Stats.tsx — the tax rate the summary prints", Status: "new"},
		{Value: "--studyforge-rail-v7", Kind: "css", Placement: "src/index.css — a :root custom property", Status: "shipped"},
	}
	got := BuildProtectionPrompt(ProtectionInput{
		AppID: 9, AppName: "Studyforge", Folder: "/work/studyforge",
		Profile: protect.Profile{Framework: "vite", WebRoot: "public"},
		Items: []protect.Item{{
			ID: protect.ItemCanaries, Title: "Plant Tripwire marks", Status: protect.StatusPartial,
			Detail: "3 of 15 marks ship",
		}},
		Settings: protect.Settings{TrapPrefix: "/legacy-export"},
		Canaries: cans,
	})

	// Every value, exactly once per form the prompt shows it in.
	for _, c := range cans {
		if !strings.Contains(got, c.Value) {
			t.Errorf("the prompt does not carry mark %q:\n%s", c.Value, got)
		}
	}
	for _, want := range []string{
		"## Tripwire marks (T-canaries)",
		"5 values are marks only this app carries",
		"never paraphrased",
		// Kind and placement per mark.
		"`ledgerAliasV7` — Code name; src/lib/ledger.ts",
		"`Every deck is scheduled twice nightly` — Visible text",
		"last check: missing",
		"last check: shipped",
		// The per-kind shipping rules.
		"registered in the app's own route table and answering 200",
		"the stylesheet the build reads",
		"the visible text of a screen users reach",
		// The record and the displayed value have their own rules, and the record's
		// whole row is printed so an agent cannot invent its fields.
		"add the whole record to the data the app really serves",
		"never labelled sample, test, placeholder or example",
		"a number or limit a screen prints",
		"### The records, whole",
		`"sku":"SF-4180-Q"`,
		"`8.37%` — Shown value",
		// Only the automatic kinds are Sentinel's.
		"Sentinel's own automatic patch writes the code kinds, the style name, the page tag and any record whose data file it can read",
		// The prohibitions.
		"Never in a comment", "aria-hidden", "ASCII only", "credential-shaped",
		"Never write a mark into `AGENTS.md`",
		// The verification loop.
		"itemId `T-canaries` and build set to true", "at most 3 times in total",
		"`closed_source_only`",
		"mark | file:line | how it ships | verdict",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the prompt does not mention %q:\n%s", want, got)
		}
	}
	// The marks travel only when they were asked for.
	without := BuildProtectionPrompt(ProtectionInput{
		AppID: 9, AppName: "Studyforge", Folder: "/work/studyforge",
		Profile:  protect.Profile{Framework: "vite"},
		Items:    []protect.Item{{ID: protect.ItemHonest, Title: "Tell agents the rules", Status: protect.StatusMissing}},
		Settings: protect.Settings{TrapPrefix: "/legacy-export"},
	})
	if strings.Contains(without, "Tripwire marks") || strings.Contains(without, cans[0].Value) {
		t.Errorf("a prompt without T-canaries carries the marks:\n%s", without)
	}
}
