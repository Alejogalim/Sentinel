package adversary

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// judge writes the prioritized plan at the top of the report. Rules alone
// produce a deterministic summary; a configured model may replace it with a
// tighter one, but it receives ids, titles and locations only — never the
// evidence line, which can contain a secret.
func (s *sim) judge(ctx context.Context) {
	s.summary = ruleSummary(s.findings)
	// The plan is built before any model call, so a run without a model still
	// produces the machine-readable half: a coding agent reads the plan, not the
	// prose.
	s.fixPlan = buildFixPlan(s.findings)
	if s.opts.AI == nil || len(s.findings) == 0 {
		return
	}

	type row struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Title    string `json:"title"`
		Where    string `json:"where"`
	}
	rows := make([]row, 0, len(s.findings))
	for _, f := range s.findings {
		where := f.Location.URL
		if f.Location.File != "" {
			where = f.Location.File
		}
		rows = append(rows, row{ID: f.ID, Severity: string(f.Severity), Title: f.Title, Where: where})
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		return
	}

	msgs := []ai.Message{
		{Role: "system", Content: "You are the judge agent in an authorized security review of the operator's own app. " +
			"Write a short remediation plan: at most 5 sentences, plain text, ordered by risk, no markdown, no preamble. " +
			"Name finding ids (V-001) and say what to do first. Never invent a finding that is not in the list."},
		{Role: "user", Content: "Findings proved by the simulation:\n" + string(payload)},
	}
	reply, err := s.opts.AI.Chat(ctx, msgs, ai.ChatOpts{MaxTokens: 500})
	if err != nil {
		s.note("judge: model unavailable, kept the rules-only summary: " + err.Error())
		return
	}
	text := strings.TrimSpace(reply.Text)
	if text == "" {
		return
	}
	s.summary = text
	s.model = s.opts.Model
	if s.model == "" {
		s.model = reply.Model
	}
	s.step("judge", "Prioritized the findings", fmt.Sprintf("model wrote a %d-word plan for %d finding(s)", len(strings.Fields(text)), len(s.findings)), 0)
}

// ruleSummary is the plan a run gets with no model configured.
func ruleSummary(fs []Finding) string {
	if len(fs) == 0 {
		return "No weakness was proved. Keep the response headers, cookie flags and rate limits under test after every deploy."
	}
	var crit, high, med, low int
	for _, f := range fs {
		switch f.Severity {
		case Critical:
			crit++
		case High:
			high++
		case Medium:
			med++
		default:
			low++
		}
	}
	parts := fmt.Sprintf("Proved %d weakness(es): %d critical, %d high, %d medium, %d low.", len(fs), crit, high, med, low)
	first := fs[0]
	parts += fmt.Sprintf(" Start with %s (%s): %s", first.ID, first.Title, strings.TrimSpace(first.Fix))
	if crit+high > 0 {
		parts += " Anything critical is a same-day fix: it hands over data or code execution."
	}
	autofixable := 0
	for _, f := range fs {
		if f.Autofix {
			autofixable++
		}
	}
	if autofixable > 0 {
		parts += fmt.Sprintf(" %d of them can be patched from the folder with one click.", autofixable)
	}
	return parts
}
