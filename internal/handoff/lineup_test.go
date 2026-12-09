package handoff

import (
	"strings"
	"testing"
)

// TestBuildLineupPrompt: the case brief names the case, what is proven, the
// folder to work in and the tools that let Sentinel judge the result.
func TestBuildLineupPrompt(t *testing.T) {
	prompt := BuildLineupPrompt(LineupPromptInput{
		AppID: 3, AppName: "Tradequote", CaseID: 7,
		Suspect: "https://copy.example.com", OriginalURL: "https://tradequote.example.com",
		Strength: "support",
		Next:     []string{"Put record marks in your data with Tripwire", "Put Perimeter in front of your app"},
		CaseDir:  "/home/u/.local/share/sentinel/lineup/cases/7/agent",
	})
	for _, want := range []string{
		"Lineup case 7",
		"L-7",
		"https://copy.example.com",
		"https://tradequote.example.com",
		"support",
		"lineup_compare",
		"lineup_note",
		"lineup_host",
		"lineup_draft_notice",
		"/home/u/.local/share/sentinel/lineup/cases/7/agent",
		"Put record marks in your data with Tripwire",
		"Never contact anyone",
		"not legal advice",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt does not mention %q\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, "Branch") {
		t.Error("a case prompt asks for a git branch; it changes no code")
	}
}

// TestBuildLineupPromptEmbedded: inside a combined hand-off the section keeps
// its own case folder and rules, and leaves the header to the combined prompt.
func TestBuildLineupPromptEmbedded(t *testing.T) {
	prompt := BuildLineupPrompt(LineupPromptInput{
		AppID: 3, AppName: "Tradequote", CaseID: 9,
		Suspect: "owner/copy", Strength: "not_looked_for",
		CaseDir: "/tmp/case/9/agent", Embedded: true,
	})
	if strings.HasPrefix(prompt, "# Work a copy case") {
		t.Error("an embedded brief repeats the standalone title")
	}
	for _, want := range []string{"Lineup case 9", "/tmp/case/9/agent", "lineup_compare", "not_looked_for"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("embedded prompt does not mention %q", want)
		}
	}
}
