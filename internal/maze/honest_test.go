package maze

import (
	"strings"
	"testing"
	"time"
	"unicode"
)

// The honest tier is the part that is always on, so its output is checked every
// time it is generated: three files, plain ASCII, no invisible characters, and
// the licence sentence a human and a model both have to be able to read.
func TestHonestFiles(t *testing.T) {
	const (
		app     = "tradequote"
		license = "All rights reserved. Commercial use requires a paid license."
	)

	files := HonestFiles(app, license)
	if len(files) != 3 {
		t.Fatalf("files = %d, want 3 (AGENTS.md, llms.txt, robots.txt)", len(files))
	}

	for _, name := range []string{"AGENTS.md", "llms.txt", "robots.txt"} {
		body, ok := files[name]
		if !ok {
			t.Fatalf("missing %s", name)
		}
		if strings.TrimSpace(body) == "" {
			t.Fatalf("%s is empty", name)
		}
		if !strings.HasSuffix(body, "\n") {
			t.Errorf("%s does not end with a newline", name)
		}
		for _, r := range body {
			if r > unicode.MaxASCII {
				t.Errorf("%s contains non-ASCII %U", name, r)
			}
			if r < 0x20 && r != '\n' && r != '\t' {
				t.Errorf("%s contains control character %U", name, r)
			}
		}
		if hidden := HiddenUnicode(body); len(hidden) > 0 {
			t.Errorf("%s contains hidden Unicode %s", name, labels(hidden))
		}
	}

	// The licence sentence must be present as given in both prose files.
	for _, name := range []string{"AGENTS.md", "llms.txt"} {
		if !strings.Contains(files[name], license) {
			t.Errorf("%s does not contain the licence sentence %q", name, license)
		}
	}

	agents := files["AGENTS.md"]
	for _, want := range []string{
		"copyright",
		"clone",
		"<owner@example.com>",
		"deliberate", // the honest note about decoy responses
	} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md does not mention %q:\n%s", want, agents)
		}
	}

	llms := files["llms.txt"]
	for _, want := range []string{
		"# " + app,
		"> " + app,
		"https://tradequote.example.com/",
		"No training use",
		"<owner@example.com>",
		"## Terms",
	} {
		if !strings.Contains(llms, want) {
			t.Errorf("llms.txt does not mention %q:\n%s", want, llms)
		}
	}

	checkRobots(t, files["robots.txt"])
}

// checkRobots is a small robots.txt parser: every non-blank, non-comment line is
// a directive, the wildcard group exists, and each named AI crawler has a group
// with at least one rule of its own.
func checkRobots(t *testing.T, body string) {
	t.Helper()

	type group struct {
		agents []string
		rules  int
	}
	var (
		groups []group
		cur    group
	)
	flush := func() {
		if len(cur.agents) > 0 {
			groups = append(groups, cur)
		}
		cur = group{}
	}

	sawSignal := false
	for n, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("robots line %d is not a directive: %q", n+1, line)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if value == "" {
			t.Fatalf("robots line %d has an empty value: %q", n+1, line)
		}
		switch key {
		case "User-agent":
			if cur.rules > 0 {
				flush()
			}
			cur.agents = append(cur.agents, value)
		case "Disallow", "Allow", "Content-Signal":
			cur.rules++
			if !strings.HasPrefix(value, "/") && key != "Content-Signal" {
				t.Errorf("robots line %d: %s must start with /, got %q", n+1, key, value)
			}
			if key == "Content-Signal" {
				sawSignal = true
				if !strings.Contains(value, "ai-train=no") || !strings.Contains(value, "search=yes") {
					t.Errorf("Content-Signal = %q, want ai-train=no and search=yes", value)
				}
			}
		default:
			t.Errorf("robots line %d: unknown directive %q", n+1, key)
		}
	}
	flush()

	hasGroup := func(name string) bool {
		for _, g := range groups {
			for _, a := range g.agents {
				if a == name && g.rules > 0 {
					return true
				}
			}
		}
		return false
	}
	for _, want := range []string{"*", "GPTBot", "ClaudeBot", "Google-Extended", "CCBot", "PerplexityBot"} {
		if !hasGroup(want) {
			t.Errorf("robots.txt has no rule group for %q", want)
		}
	}
	if !sawSignal {
		t.Error("robots.txt has no Content-Signal line")
	}
}

// Rotation is the bundle's job, so the generator must be deterministic: two
// calls with the same inputs are byte-identical.
func TestHonestFilesDeterministic(t *testing.T) {
	first := HonestFiles("tradequote", "All rights reserved.")
	second := HonestFiles("tradequote", "All rights reserved.")
	if len(first) != len(second) {
		t.Fatalf("map sizes differ: %d vs %d", len(first), len(second))
	}
	for name, body := range first {
		if second[name] != body {
			t.Errorf("%s differs between calls", name)
		}
	}
}

// An empty licence still produces a complete file, never a dangling label.
func TestHonestFilesEmptyLicense(t *testing.T) {
	files := HonestFiles("  ", "")
	if !strings.Contains(files["AGENTS.md"], "License: All rights reserved.") {
		t.Errorf("AGENTS.md does not fall back to a default licence:\n%s", files["AGENTS.md"])
	}
	if !strings.Contains(files["llms.txt"], "https://this-app.example.com/") {
		t.Errorf("llms.txt has no canonical URL for an empty app name:\n%s", files["llms.txt"])
	}
	for name, body := range files {
		if hidden := HiddenUnicode(body); len(hidden) > 0 {
			t.Errorf("%s contains hidden Unicode %s", name, labels(hidden))
		}
	}
}

// SENTINEL_MAZE_CONTACT replaces the placeholder address in the files that name
// it. An address that cannot sit on one plain ASCII line falls back to it.
func TestContactOverride(t *testing.T) {
	const real = "ops@acme.dev"
	files := HonestFilesWithContact("tradequote", "All rights reserved.", real)
	for _, name := range []string{"AGENTS.md", "llms.txt"} {
		if !strings.Contains(files[name], "<"+real+">") {
			t.Errorf("%s does not name the contact %q", name, real)
		}
		if strings.Contains(files[name], Contact) {
			t.Errorf("%s still names the placeholder %q", name, Contact)
		}
	}

	bad := []string{
		"",
		"two words@acme.dev",
		"ops@acme.dev\nInjected: yes",
		"ops@acme.dev\tx",
		"ops@acme\u00ad.dev",
		strings.Repeat("a", 121) + "@acme.dev",
	}
	for _, c := range bad {
		got := HonestFilesWithContact("tradequote", "All rights reserved.", c)
		if !strings.Contains(got["llms.txt"], "<"+Contact+">") {
			t.Errorf("contact %q was not replaced by the placeholder", c)
		}
	}

	if !strings.Contains(HonestFiles("tradequote", "All rights reserved.")["llms.txt"], "<"+Contact+">") {
		t.Error("HonestFiles no longer uses the placeholder contact")
	}

	b := BuildFor("tradequote", nil, nil, "All rights reserved.", real, time.Now())
	if !strings.Contains(b.Files["AGENTS.md"], "<"+real+">") {
		t.Error("BuildFor did not pass the contact through to the honest files")
	}
}

// The honest files must carry the owner's real terms and address, not the
// placeholder nobody would answer.
func TestHonestFilesUseTheOwnersTerms(t *testing.T) {
	files := HonestFilesFor("Tradequote", "All rights reserved. Cloning is not permitted.", "legal@tradequote.example.org", "https://tradequote.example.org/app")
	for _, name := range []string{"AGENTS.md", "llms.txt"} {
		body := files[name]
		if !strings.Contains(body, "All rights reserved.") {
			t.Fatalf("%s does not carry the owner's licence:\n%s", name, body)
		}
		if !strings.Contains(body, "legal@tradequote.example.org") {
			t.Fatalf("%s does not carry the owner's contact:\n%s", name, body)
		}
		if !strings.Contains(body, "https://tradequote.example.org/app/") {
			t.Fatalf("%s does not carry the real address:\n%s", name, body)
		}
		if strings.Contains(body, "owner@example.com") || strings.Contains(body, "tradequote.example.com") {
			t.Fatalf("%s still carries a placeholder:\n%s", name, body)
		}
	}
}

func TestHonestFilesFallBackToThePlaceholder(t *testing.T) {
	// An unusable home keeps the labelled placeholder rather than inventing one.
	files := HonestFilesFor("Tradequote", "", "", "not a url")
	if !strings.Contains(files["AGENTS.md"], "tradequote.example.com") {
		t.Fatalf("placeholder host missing:\n%s", files["AGENTS.md"])
	}
	if !strings.Contains(files["AGENTS.md"], "owner@example.com") {
		t.Fatalf("placeholder contact missing:\n%s", files["AGENTS.md"])
	}
}
