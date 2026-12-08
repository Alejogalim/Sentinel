package handoff

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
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
