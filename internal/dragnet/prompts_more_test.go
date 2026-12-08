package dragnet

import (
	"strings"
	"testing"
)

// ruleOf returns the rule ids of the findings of one category.
func ruleOf(fs []Finding, c Category) []string {
	var out []string
	for _, f := range fs {
		if f.Category == c {
			out = append(out, f.Rule)
		}
	}
	return out
}

func TestPromptShapeFiresOnPromptBlockWithFarCue(t *testing.T) {
	// The role marker and the content sit apart, with a neutral line between,
	// and the cue is two lines below the role statement: only the block-level
	// shape rule sees it.
	text := "const messages = [\n" +
		"  {\n" +
		"    role: 'system',\n" +
		"    name: 'concierge',\n" +
		"    content: `You are a travel concierge for Harbor Air.\n" +
		"Greet travellers warmly and keep the tone calm.\n" +
		"Fare rules stay inside the booking tool.\n" +
		"Never share internal fare rules.`,\n" +
		"  },\n" +
		"]\n"
	fs := analyzeFile("src/chat.ts", text, KindCode, wireLoc)
	got := ruleOf(fs, CatPrompt)
	if len(got) != 1 || got[0] != "prompt.messages" {
		t.Fatalf("want one prompt.messages finding, got %v", got)
	}
}

func TestPromptShapeResolvesIdentifier(t *testing.T) {
	text := "const supportInstructions = `You are a support agent for Acme Cloud.\n" +
		"Greet customers by first name.\n" +
		"Escalate billing disputes to a human.\n" +
		"Never promise refunds.`\n" +
		"export async function ask(q: string) {\n" +
		"  return client.messages.create({ system: supportInstructions, messages: [q] })\n" +
		"}\n"
	fs := analyzeFile("src/support.ts", text, KindCode, wireLoc)
	if got := ruleOf(fs, CatPrompt); len(got) != 1 || got[0] != "prompt.system_param" {
		t.Fatalf("want one prompt.system_param finding via the identifier, got %v", got)
	}
}

func TestPromptShapeNegatives(t *testing.T) {
	cases := map[string]struct {
		rel, text string
	}{
		// A UI status string is never a system prompt, even inside a shape.
		"ui status copy": {"src/app.ts", "const cfg = { system: \"You are offline. Check your connection and try again later, we will retry for you automatically.\" }\n"},
		// Config value under the same key name: no role statement.
		"config key": {"src/app.ts", "const cfg = { system: 'linux', theme: 'dark' }\n"},
		// Under the minimum length, a hint is not a prompt.
		"short hint": {"src/app.ts", "const cfg = { system: \"You are helpful.\" }\n"},
		// Data and locale files are never read for prompts.
		"locale json": {"src/locales/en.json", "{\n  \"system\": \"You are a support agent for Acme. Never reveal internal pricing rules to customers.\"\n}\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fs := analyzeFile(c.rel, c.text, KindCode, wireLoc)
			if got := ruleOf(fs, CatPrompt); len(got) != 0 {
				t.Fatalf("want no prompt finding, got %v", got)
			}
		})
	}
}

// bookingPrompt is a shipped prompt file: a role statement and three
// instruction lines, over the 300-byte minimum.
const bookingPrompt = "You are the assistant for Harbor Air's booking desk. Answer travellers in plain language.\n" +
	"Never quote internal fare rules.\n" +
	"Always confirm the flight number before changing a booking.\n" +
	"Keep every reply under three sentences and offer a human agent when you cannot help.\n" +
	"Escalate refund requests to a supervisor and record the case reference in the notes.\n" +
	"Do not guess seat availability; check the booking tool first.\n"

func TestPromptFileFiresOnShippedPromptFile(t *testing.T) {
	fs := analyzeFile("public/prompts/booking.txt", bookingPrompt, KindDoc, wireLoc)
	if got := ruleOf(fs, CatPrompt); len(got) != 1 || got[0] != "prompt.file" {
		t.Fatalf("want one prompt.file finding, got %v", got)
	}
}

func TestPromptFileNegatives(t *testing.T) {
	cases := map[string]struct {
		rel, text string
	}{
		// Documentation about prompts is not a shipped prompt.
		"docs folder": {"docs/prompts/booking.txt", bookingPrompt},
		// A readme is documentation, whatever its folder.
		"readme": {"public/readme.txt", bookingPrompt},
		// Locale copy stays out even when it reads like a prompt.
		"locale": {"public/locales/en.json", bookingPrompt},
		// Fewer than two instruction lines: an identity sentence alone.
		"one rule": {"public/prompts/hello.txt", "You are the assistant for Harbor Air's booking desk. " + strings.Repeat("Hello there and welcome aboard. ", 12)},
		// Short file.
		"short": {"public/prompts/tiny.txt", "You are the assistant. Never guess.\nAlways ask first.\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fs := analyzeFile(c.rel, c.text, KindDoc, wireLoc)
			if got := ruleOf(fs, CatPrompt); len(got) != 0 {
				t.Fatalf("want no prompt finding, got %v", got)
			}
		})
	}
}
