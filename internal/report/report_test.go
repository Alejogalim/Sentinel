package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/adversary"
)

func sample() Document {
	return Document{
		AppName: "Tradequote <script>alert(1)</script>",
		Report: adversary.Report{
			Target:   "http://127.0.0.1:8091",
			Kind:     "url",
			Mode:     "deep",
			Started:  time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
			Finished: time.Date(2026, 12, 7, 10, 0, 2, 0, time.UTC),
			Duration: 2 * time.Second,
			Requests: 93,
			Score:    0,
			Summary:  "Start with V-001.",
			Session:  "Cookie",
			Findings: []adversary.Finding{
				{ID: "V-002", Severity: adversary.Low, Category: adversary.CatRateLimit,
					Title: "No rate limit", Evidence: "6 requests", Impact: "brute force", Fix: "budget the route"},
				{ID: "V-001", Severity: adversary.Critical, Category: adversary.CatInjection,
					Title: "SQL injection <b>", Evidence: "q=<script>", Impact: "read the table",
					Fix: "bind the parameter", CWE: "CWE-89", Confidence: "confirmed",
					Location: adversary.Location{URL: "http://127.0.0.1:8091/search", Param: "q"}},
			},
			Steps: []adversary.Step{{Agent: "recon", Title: "Reached the target", Detail: "GET / → 200"}},
			Notes: []string{"static: read the source folder"},
		},
	}
}

func TestRenderIsSelfContained(t *testing.T) {
	body := string(Render(sample()))
	for _, bad := range []string{"http://fonts.", "<script", "src=", "@import", "url(http"} {
		if strings.Contains(body, bad) {
			t.Errorf("the document references outside content: %q", bad)
		}
	}
	if !strings.HasPrefix(body, "<!DOCTYPE html>") {
		t.Error("not an HTML document")
	}
	if !strings.Contains(body, "</html>") {
		t.Error("the document is not closed")
	}
}

// Everything from the target is untrusted: a weakness described in HTML must not
// become HTML in the report.
func TestRenderEscapesContent(t *testing.T) {
	body := string(Render(sample()))
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("the app name was not escaped")
	}
	if strings.Contains(body, "SQL injection <b>") {
		t.Error("a finding title was not escaped")
	}
	if strings.Contains(body, "<svg") {
		t.Error("evidence was not escaped")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("the escaped app name is missing")
	}
}

func TestRenderShowsTheEvidence(t *testing.T) {
	body := string(Render(sample()))
	for _, want := range []string{
		"http://127.0.0.1:8091", "93", "Exploit run", "7 Dec 2026",
		"CWE-89", "bind the parameter", "Why it matters", "The fix",
		"Scout", "Reached the target", "read the source folder",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the report is missing %q", want)
		}
	}
	// Worst first.
	iCrit := strings.Index(body, "SQL injection")
	iLow := strings.Index(body, "No rate limit")
	if iCrit < 0 || iLow < 0 || iCrit > iLow {
		t.Error("findings are not ordered worst first")
	}
}

// An empty run must say that nothing was proved, not render a broken page.
func TestRenderEmptyReport(t *testing.T) {
	doc := Document{Report: adversary.Report{
		Target: "http://127.0.0.1:1", Mode: "standard", Score: 100,
		Finished: time.Now().UTC(),
	}}
	body := string(Render(doc))
	if !strings.Contains(body, "No weakness was proved") {
		t.Error("an empty report does not say so")
	}
	if strings.Contains(body, "<article") {
		t.Error("an empty report rendered finding blocks")
	}
	// A nameless app is named "this app" rather than left blank.
	if !strings.Contains(body, "this app") {
		t.Error("the app name fallback is missing")
	}
}

func TestRenderSaysWhenTheSessionWasRefused(t *testing.T) {
	doc := sample()
	doc.Report.SessionRejected = true
	body := string(Render(doc))
	if !strings.Contains(body, "refused") {
		t.Error("a refused session is not mentioned")
	}
	// And it says the run saw the logged-out app, which is the honest reading.
	if !strings.Contains(body, "logged-out app") {
		t.Error("the report does not say what a refused session means")
	}
}

func TestRenderMarksAutofix(t *testing.T) {
	doc := sample()
	doc.Report.Findings[0].Autofix = true
	if !strings.Contains(string(Render(doc)), "apply this from the app's source folder") {
		t.Error("an autofixable finding is not marked")
	}
}

// The generated time is what makes a report evidence; it must come from the run
// when the caller does not set one.
func TestGeneratedTimeFallsBackToTheRun(t *testing.T) {
	body := string(Render(sample()))
	if !strings.Contains(body, "7 Dec 2026, 10:00 UTC") {
		t.Errorf("the report does not carry the run's finish time")
	}
}

func TestModeNames(t *testing.T) {
	for mode, want := range map[string]string{
		"standard": "Recon run", "deep": "Exploit run", "intrusive": "Breach run", "": "Recon run",
	} {
		if got := modeName(mode); got != want {
			t.Errorf("modeName(%q) = %q, want %q", mode, got, want)
		}
	}
}

func TestAgentNames(t *testing.T) {
	if got := agentName("exploit"); got != "Exploiter" {
		t.Errorf("agentName(exploit) = %q", got)
	}
	if got := agentName("unknown"); got != "unknown" {
		t.Errorf("an unknown agent should pass through, got %q", got)
	}
}
