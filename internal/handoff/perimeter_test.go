package handoff

import (
	"regexp"
	"strings"
	"testing"
)

func TestPerimeterPromptCarriesTheCallsAndHumanSteps(t *testing.T) {
	prompt := BuildPerimeterPrompt(PerimeterPromptInput{
		AppID: 7, AppName: "Tradequote", Folder: "/tmp/tradequote",
		Upstream: "http://127.0.0.1:8080", PublicURL: "https://quotes.example.com",
	})

	branch := regexp.MustCompile(`sentinel/perimeter-\d{8}-\d{6}`).FindString(prompt)
	if branch == "" {
		t.Fatalf("prompt names no sentinel/perimeter-<UTC> branch:\n%s", prompt)
	}
	for _, want := range []string{
		"Put Perimeter in front of Tradequote",
		"appId 7", "/tmp/tradequote",
		"http://127.0.0.1:8080", "https://quotes.example.com",
		"sentinel/perimeter.yaml", branch,
		"get_fix_plan", "preview_fix",
		"itemId `P-perimeter`", "diffHash", "apply_fix", "verify_fix",
		"self-test", "still_open", "cannot_verify",
		"not a finding", "nothing here is scored",
		"docker compose up -d", "Publish", "Run self-test",
		"Never read, print, copy, move, commit or change a signing key",
		"token", "`.env`",
		"Never write `.sentinel/`", "never generate or sign",
		"Do not start processes",
		"short report",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt is missing %q", want)
		}
	}
	if strings.Contains(prompt, "closed` every time") {
		t.Errorf("prompt promises a verdict:\n%s", prompt)
	}
}

// TestPerimeterPromptWithoutAddressesStillReadable: an owner who has not given a
// public URL yet still gets a usable prompt, with the missing fact named rather
// than an empty field an agent could read as "already set".
func TestPerimeterPromptWithoutAddressesStillReadable(t *testing.T) {
	prompt := BuildPerimeterPrompt(PerimeterPromptInput{AppID: 3, AppName: "Quotes", Folder: "/src/quotes"})
	for _, want := range []string{
		"not known yet: ask the owner",
		"not set yet",
		"Paste that public address into Live → Perimeter",
		"<upstream>",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt is missing %q", want)
		}
	}
}
