package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/fixplan"
	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/store"
)

const (
	// minDismissReason is the shortest reason an agent may give, in characters:
	// enough to name what was searched and why the finding is not a leak.
	minDismissReason = 20
	// dismissSessionBudget is how many findings one MCP session may dismiss.
	dismissSessionBudget = 10
)

// toolDismissFinding is dismiss_finding: the agent's "Not an issue" for a Dragnet
// false positive. It goes through the same route as the screen, with source
// "agent", so the dismissal, the report and the score change the same way.
func (e *mcpEnv) toolDismissFinding(ctx context.Context, args json.RawMessage) (out any, err error) {
	var a struct {
		AppID  int64  `json:"appId"`
		ItemID string `json:"itemId"`
		Reason string `json:"reason"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	defer func() { e.audit("dismiss_finding", a.AppID, a.ItemID, "", false, err == nil, errCodeOf(err)) }()

	reason := strings.TrimSpace(a.Reason)
	if n := utf8.RuneCountInString(reason); n < minDismissReason || n > maxDismissReason {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: fmt.Sprintf(
			"reason must be %d to %d characters: say what you searched and why the finding is not shipped or holds no rule",
			minDismissReason, maxDismissReason)}
	}
	app, err := e.app(ctx, a.AppID)
	if err != nil {
		return nil, err
	}
	rep, err := storedReport(ctx, e.st, app)
	if err != nil {
		return nil, err
	}
	var f dragnet.Finding
	found := false
	for _, cand := range rep.Findings {
		if fixplan.DragnetItemID(cand) == a.ItemID {
			f, found = cand, true
			break
		}
	}
	if !found {
		return nil, &mcp.ToolError{Code: "not_found", Message: fmt.Sprintf(
			"no open Dragnet finding has item %q; list_findings shows the open ones", a.ItemID)}
	}
	// An agent may not dismiss what only a person can decide: a leaked credential
	// stays real until it is rotated, and a source map stays exposed until the
	// build stops shipping it.
	switch f.Category {
	case dragnet.CatSecret:
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "a leaked credential is real until rotated, so a person must decide"}
	case dragnet.CatSourcemap:
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "only fixing the build closes it"}
	}
	if e.dismissed >= dismissSessionBudget {
		return nil, &mcp.ToolError{Code: "budget_spent", Message: fmt.Sprintf(
			"this session has dismissed %d findings, its limit; a person can dismiss the rest in Sentinel", dismissSessionBudget)}
	}

	var res struct {
		Fingerprint string `json:"fingerprint"`
		Exposure    *int   `json:"exposure"`
	}
	if err := e.call(ctx, http.MethodPost, "/api/dragnet/dismiss", map[string]any{
		"appId":     app.ID,
		"findingId": f.ID,
		"reason":    reason,
		"source":    store.DismissedByAgent,
	}, &res); err != nil {
		return nil, err
	}
	e.dismissed++
	return map[string]any{
		"dismissed":   true,
		"itemId":      a.ItemID,
		"fingerprint": res.Fingerprint,
		"exposure":    res.Exposure,
	}, nil
}
