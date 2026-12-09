package carbon

// AcceptPlan: the user's own coding agent reads the whole project and submits a
// hardening plan through MCP. Sentinel runs the same gates Scan runs — catalog
// ids only, stack match, evidence that exists inside the app, at most six
// ordered items — and stores the result with Origin "agent". Nothing the agent
// says is trusted on its own; every file and line it cites is checked here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/store"
)

// SubmittedEvidence is one file:line the agent's plan cites.
type SubmittedEvidence struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Note string `json:"note"`
}

// SubmittedItem is one catalog technique the agent proposes, tailored to the app.
type SubmittedItem struct {
	ID       string              `json:"id"`
	Why      string              `json:"why"`
	Steps    []string            `json:"steps"`
	Files    []string            `json:"files"`
	Evidence []SubmittedEvidence `json:"evidence"`
}

// SubmittedJewel is one piece of code the agent says is worth protecting.
type SubmittedJewel struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Name   string `json:"name"`
	Why    string `json:"why"`
	Client bool   `json:"client"`
}

// SubmittedRejected is one technique the agent says not to use, and why.
type SubmittedRejected struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// SubmittedPlan is the MCP tool's input: the agent's whole analysis of one app.
type SubmittedPlan struct {
	Summary     string              `json:"summary"`
	Items       []SubmittedItem     `json:"items"`
	CrownJewels []SubmittedJewel    `json:"crownJewels"`
	Rejected    []SubmittedRejected `json:"rejected"`
}

// ErrPlanRejected is returned when no submitted item survives validation. The
// wrapped error names every problem, so the agent can fix the plan and resubmit.
var ErrPlanRejected = errors.New("carbon: plan rejected")

// AcceptPlan validates an agent's submitted plan with the same gates Scan uses
// and builds a stored plan from it. It returns the accepted plan, one plain line
// per thing it dropped, and an error only when no item survives (ErrPlanRejected)
// or the app's folder cannot be read.
func AcceptPlan(ctx context.Context, app store.App, sub SubmittedPlan, agent, model string) (Plan, []string, error) {
	if err := ctx.Err(); err != nil {
		return Plan{}, nil, err
	}
	root := strings.TrimSpace(app.Root)
	if root == "" {
		return Plan{}, nil, fmt.Errorf("carbon: app %d has no folder to analyze", app.ID)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return Plan{}, nil, fmt.Errorf("carbon: app folder %q: %w", root, err)
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return Plan{}, nil, fmt.Errorf("carbon: app folder %q cannot be read", root)
	}

	p := Detect(abs)
	detected := FindCrownJewels(abs, p)
	commit, _, baseErr := BaselineRef(abs)
	if baseErr != nil {
		commit = ""
	}

	raw := &scanModelPlan{Summary: sub.Summary, Items: make([]scanModelItem, 0, len(sub.Items))}
	for _, it := range sub.Items {
		ev := make([]scanModelEvidence, 0, len(it.Evidence))
		for _, e := range it.Evidence {
			ev = append(ev, scanModelEvidence{File: e.File, Line: e.Line, Note: e.Note})
		}
		raw.Items = append(raw.Items, scanModelItem{
			ID:       it.ID,
			Why:      it.Why,
			Steps:    it.Steps,
			Files:    it.Files,
			Evidence: ev,
		})
	}

	items, problems := scanValidatePlan(abs, p, detected, raw)
	if len(items) == 0 {
		detail := strings.Join(problems, "; ")
		if detail == "" {
			detail = "no plan item survived validation"
		}
		return Plan{}, problems, fmt.Errorf("%w: %s", ErrPlanRejected, detail)
	}

	jewels, jewelProblems := acceptJewels(abs, p, detected, sub.CrownJewels)
	problems = append(problems, jewelProblems...)
	summary := scanTwoSentences(sub.Summary)
	if summary == "" {
		summary = scanSummary(p, jewels, items)
	}
	plan := Plan{
		AppID:       app.ID,
		Commit:      commit,
		Profile:     p,
		CrownJewels: jewels,
		Items:       items,
		Rejected:    acceptRejected(p, items, sub.Rejected),
		Read:        scanEvidenceFiles(scanItemEvidence(items)),
		Origin:      OriginAgent,
		Agent:       scanOneLine(agent, 40),
		Model:       scanOneLine(model, 120),
		Summary:     summary,
		Created:     time.Now().UTC(),
	}
	if plan.Read == nil {
		plan.Read = []string{}
	}
	return plan, problems, nil
}

// acceptJewels keeps the agent's crown jewels that point at a real file and line
// inside the app, recomputes Client with the same rule FindCrownJewels uses, and
// merges them with the deterministic candidates. Deduplicated by file+name,
// capped at 20, agent entries first. Every submitted jewel it drops is answered
// as one problem, so the agent learns which of its claims did not hold.
func acceptJewels(root string, p Profile, detected []CrownJewel, sub []SubmittedJewel) ([]CrownJewel, []string) {
	problems := []string{}
	if len(sub) == 0 {
		return detected, problems
	}
	jewelProblem := func(sj SubmittedJewel, reason string) string {
		label := strings.TrimSpace(sj.File)
		if label == "" {
			label = strings.TrimSpace(sj.Name)
		}
		if label == "" {
			label = "(unnamed)"
		}
		return "crown jewel " + label + ": " + reason
	}
	scopes := jewelScopes(root, p, profileWalk(root))
	key := func(j CrownJewel) string { return j.File + "\x00" + j.Name }
	seen := map[string]bool{}
	out := make([]CrownJewel, 0, len(sub)+len(detected))
	for _, sj := range sub {
		file := strings.TrimSpace(sj.File)
		if file == "" {
			problems = append(problems, jewelProblem(sj, "names no file"))
			continue
		}
		abs, clean, err := scanResolveFile(root, file)
		if err != nil {
			problems = append(problems, jewelProblem(sj, err.Error()))
			continue
		}
		line := sj.Line
		if line < 0 {
			problems = append(problems, jewelProblem(sj, fmt.Sprintf("line %d is not a line", line)))
			continue
		}
		lines := strings.Count(string(scanReadBounded(abs, 1<<20)), "\n") + 1
		if line > lines {
			problems = append(problems, jewelProblem(sj, fmt.Sprintf("line %d is past the end of the file (%d lines)", line, lines)))
			continue
		}
		if line == 0 {
			line = 1
		}
		name := scanOneLine(sj.Name, 120)
		if name == "" {
			name = path.Base(clean)
		}
		why := scanOneLine(sj.Why, 300)
		if why == "" {
			why = "Your agent flagged this as code a copier would want."
		}
		client, _ := jewelFileRole(clean, scopes)
		j := CrownJewel{File: clean, Line: line, Name: name, Why: why, Client: client}
		if seen[key(j)] {
			continue
		}
		if len(out) >= 20 {
			problems = append(problems, jewelProblem(sj, "is over the 20-jewel cap"))
			continue
		}
		seen[key(j)] = true
		out = append(out, j)
	}
	for _, j := range detected {
		if len(out) >= 20 {
			break
		}
		if seen[key(j)] {
			continue
		}
		seen[key(j)] = true
		out = append(out, j)
	}
	return out, problems
}

// acceptRejected merges the agent's reasons into the deterministic "why not"
// list. Only catalog and theater ids are accepted; the agent can explain a
// technique or refuse one, never invent one.
func acceptRejected(p Profile, items []Item, sub []SubmittedRejected) []Rejected {
	chosen := map[string]bool{}
	for _, it := range items {
		chosen[it.ID] = true
	}
	titles := map[string]string{}
	for _, t := range catalog {
		titles[t.ID] = t.Title
	}
	for _, t := range Theater() {
		titles[t.ID] = t.Title
	}
	reasonFor := map[string]string{}
	for _, sr := range sub {
		id := strings.TrimSpace(sr.ID)
		if id == "" || chosen[id] {
			continue
		}
		if _, ok := titles[id]; !ok {
			continue
		}
		reason := scanOneLine(sr.Reason, 400)
		if reason == "" {
			continue
		}
		if _, dup := reasonFor[id]; !dup {
			reasonFor[id] = reason
		}
	}

	out := []Rejected{}
	seen := map[string]bool{}
	for _, r := range scanRejected(p, items) {
		if chosen[r.ID] || seen[r.ID] {
			continue
		}
		if reason, ok := reasonFor[r.ID]; ok {
			r.Reason = reason
		}
		seen[r.ID] = true
		out = append(out, r)
	}
	for _, sr := range sub {
		id := strings.TrimSpace(sr.ID)
		if id == "" || chosen[id] || seen[id] {
			continue
		}
		title, ok := titles[id]
		if !ok {
			continue
		}
		reason := scanOneLine(sr.Reason, 400)
		if reason == "" {
			reason = scanNotPicked[id]
		}
		if reason == "" {
			continue
		}
		seen[id] = true
		out = append(out, Rejected{ID: id, Title: title, Reason: reason})
	}
	return out
}

// scanItemEvidence collects the evidence of the accepted items.
func scanItemEvidence(items []Item) []Evidence {
	var out []Evidence
	for _, it := range items {
		out = append(out, it.Evidence...)
	}
	return out
}

// scanTwoSentences trims an agent summary to at most two sentences and 400
// characters: the screen shows a headline, not an essay.
func scanTwoSentences(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	runes := []rune(s)
	cut := len(runes)
	count := 0
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '.', '!', '?':
			if i+1 == len(runes) || runes[i+1] == ' ' {
				count++
				if count == 2 {
					cut = i + 1
					i = len(runes)
				}
			}
		}
	}
	out := strings.TrimSpace(string(runes[:cut]))
	if utf8.RuneCountInString(out) > 400 {
		out = string([]rune(out)[:400])
	}
	return out
}

// SubmittedPlanSchema is the JSON Schema for the MCP tool input: the exact
// SubmittedPlan shape, with the technique id closed to the catalog.
func SubmittedPlanSchema() json.RawMessage {
	ids := make([]string, 0, len(catalog))
	for _, t := range catalog {
		ids = append(ids, t.ID)
	}
	rejectedIDs := append([]string(nil), ids...)
	for _, t := range Theater() {
		rejectedIDs = append(rejectedIDs, t.ID)
	}
	str := map[string]any{"type": "string"}
	strArray := map[string]any{"type": "array", "items": str}
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"summary": map[string]any{
				"type":        "string",
				"description": "Two plain sentences a non-expert reads: what a copier gets from this app, and what to do first.",
			},
			"items": map[string]any{
				"type":        "array",
				"maxItems":    6,
				"description": "The hardening plan, ordered by protection per unit of breakage. At most six.",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":    map[string]any{"type": "string", "enum": ids, "description": "A catalog technique id. Never invent one."},
						"why":   map[string]any{"type": "string", "description": "One plain sentence for this app."},
						"steps": strArray,
						"files": strArray,
						"evidence": map[string]any{
							"type":     "array",
							"minItems": 1,
							"items": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"file": map[string]any{"type": "string", "description": "Root-relative path inside the app folder."},
									"line": map[string]any{"type": "integer", "description": "A line that exists in that file."},
									"note": map[string]any{"type": "string", "description": "What this line shows."},
								},
								"required":             []string{"file", "line", "note"},
								"additionalProperties": false,
							},
						},
					},
					"required":             []string{"id", "why", "steps", "files", "evidence"},
					"additionalProperties": false,
				},
			},
			"crownJewels": map[string]any{
				"type":        "array",
				"maxItems":    20,
				"description": "Code worth protecting that you found while reading the project.",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"file":   map[string]any{"type": "string", "description": "Root-relative path inside the app folder."},
						"line":   map[string]any{"type": "integer"},
						"name":   map[string]any{"type": "string"},
						"why":    map[string]any{"type": "string"},
						"client": map[string]any{"type": "boolean", "description": "True when this ships to the client; Sentinel recomputes it."},
					},
					"required":             []string{"file", "line", "name", "why", "client"},
					"additionalProperties": false,
				},
			},
			"rejected": map[string]any{
				"type":        "array",
				"description": "Techniques you considered and will not use, with the reason in one plain sentence.",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":     map[string]any{"type": "string", "enum": rejectedIDs},
						"reason": map[string]any{"type": "string"},
					},
					"required":             []string{"id", "reason"},
					"additionalProperties": false,
				},
			},
		},
		"required":             []string{"summary", "items"},
		"additionalProperties": false,
	}
	out, err := json.Marshal(schema)
	if err != nil {
		// The schema is built from literals and the catalog; a failure here is
		// impossible unless the catalog itself cannot encode, in which case a
		// minimal object schema is still a valid tool input.
		return json.RawMessage(`{"type":"object"}`)
	}
	return out
}
