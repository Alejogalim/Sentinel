package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alejogalim/sentinel/internal/mcp"
	"github.com/Alejogalim/sentinel/internal/notice"
	"github.com/Alejogalim/sentinel/internal/store"
)

// Lineup's MCP tools: the ones a launched "work this case" session calls. They
// read and store evidence, draft a notice, and run a comparison over what the
// agent fetched. None of them sends anything or changes an app's files.

// lineupTools are the tools the case session is given.
func (e *mcpEnv) lineupTools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name:        "lineup_case",
			Description: "Read one Lineup case: the suspect, the evidence strength Sentinel decided, why, what would raise it, the comparisons, notices and notes already on it. Start here and read it again after each comparison.",
			InputSchema: schema(`{"caseId":{"type":"integer","minimum":1}}`, []string{"caseId"}),
			Call:        e.toolLineupCase,
		},
		{
			Name:        "lineup_compare",
			Description: "Run Sentinel's comparison for a case over what you fetched. Give at most one suspect: suspectUrl (a live address), suspectDir (a folder you saved or cloned, which must be inside the case folder or the case's own folder) or repo (owner/name of a public repository, which Sentinel clones itself). With none, it re-compares the case's own suspect. Answers the strength Sentinel decided, why, the next steps, the marks and the Perimeter sessions found. Save raw pages first; do not summarise them. It runs a browser against the app's own address when the suspect has one.",
			InputSchema: schema(`{"caseId":{"type":"integer","minimum":1},"suspectUrl":{"type":"string"},"suspectDir":{"type":"string"},"repo":{"type":"string"}}`, []string{"caseId"}),
			Call:        e.toolLineupCompare,
		},
		{
			Name:        "lineup_note",
			Write:       true,
			Description: "Add a finding to the case as the agent: what you found, where it is (page or file you saved) and which call proved it. Keep it a fact, not a conclusion. Changes no file; it stores the note in the case.",
			InputSchema: schema(`{"caseId":{"type":"integer","minimum":1},"text":{"type":"string","minLength":1,"maxLength":4000}}`, []string{"caseId", "text"}),
			Call:        e.toolLineupNote,
		},
		{
			Name:        "lineup_host",
			Description: "Find out who hosts a suspect address: provider, the evidence for it (DNS, headers, suffixes), the abuse contact when Sentinel can find one, and the form to use. Reads the network; sends nothing to the host.",
			InputSchema: schema(`{"url":{"type":"string","minLength":1}}`, []string{"url"}),
			Call:        e.toolLineupHost,
		},
		{
			Name:        "lineup_draft_notice",
			Write:       true,
			Description: "Draft the notice for a case's newest comparison on one channel (see the channel list). It stores the draft for the user to review; nothing in this session can send it. Refused with the next steps when Sentinel's strength is below strong.",
			InputSchema: schema(`{"caseId":{"type":"integer","minimum":1},"channel":{"type":"string","minLength":1}}`, []string{"caseId", "channel"}),
			Call:        e.toolLineupDraftNotice,
		},
	}
}

// toolLineupCase reads one case through the core route, so the tool and the
// screen read the same shape.
func (e *mcpEnv) toolLineupCase(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		CaseID int64 `json:"caseId"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.CaseID <= 0 {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "caseId is required"}
	}
	var out map[string]any
	if err := e.call(ctx, "GET", fmt.Sprintf("/api/lineup/cases/%d", a.CaseID), nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// toolLineupCompare runs a comparison for a case over one of the three suspect
// shapes. A folder is accepted only inside the case folder or the case's own
// folder: a case session has no business reading the rest of the disk.
func (e *mcpEnv) toolLineupCompare(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		CaseID     int64  `json:"caseId"`
		SuspectURL string `json:"suspectUrl"`
		SuspectDir string `json:"suspectDir"`
		Repo       string `json:"repo"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.CaseID <= 0 {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "caseId is required"}
	}
	cs, err := e.st.GetLineupCase(ctx, a.CaseID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, &mcp.ToolError{Code: "not_found", Message: fmt.Sprintf("no case with id %d", a.CaseID)}
	}
	if err != nil {
		return nil, err
	}

	url, dir, repo := strings.TrimSpace(a.SuspectURL), strings.TrimSpace(a.SuspectDir), strings.TrimSpace(a.Repo)
	given := 0
	for _, v := range []string{url, dir, repo} {
		if v != "" {
			given++
		}
	}
	if given > 1 {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "give at most one of suspectUrl, suspectDir or repo"}
	}
	if given == 0 {
		// Re-compare the case's own suspect: the address when it has one, else
		// the repository, else the folder the case was opened on.
		url, repo = strings.TrimSpace(cs.SuspectURL), strings.TrimSpace(cs.RepoURL)
		if url == "" && repo == "" {
			dir = strings.TrimSpace(cs.SuspectRoot)
		}
		if url == "" && repo == "" && dir == "" {
			return nil, &mcp.ToolError{Code: "invalid_input", Message: "this case names no suspect: give suspectUrl, suspectDir or repo"}
		}
	} else if url != "" {
		// The agent may fetch only what a visitor could reach: a loopback or
		// private address, literal or resolved, would turn the comparison into a
		// probe of this machine or its network. DNS is checked here, before the
		// capture starts, and the browser's dialer checks it again.
		if err := notice.ResolvePublic(ctx, url); err != nil {
			return nil, &mcp.ToolError{Code: "invalid_input", Message: err.Error()}
		}
	}
	if dir != "" {
		if err := checkLineupSuspectDir(cs, dir); err != nil {
			return nil, &mcp.ToolError{Code: "invalid_input", Message: err.Error()}
		}
	}

	var rep struct {
		ID      int64 `json:"id"`
		CaseID  int64 `json:"caseId"`
		Verdict struct {
			Strength string   `json:"strength"`
			Why      []string `json:"why"`
			Next     []string `json:"next"`
		} `json:"verdict"`
		Searched struct {
			Marks  int `json:"marks"`
			Strong int `json:"strong"`
		} `json:"searched"`
		Coverage struct {
			Notes []string `json:"notes"`
		} `json:"coverage"`
		Tripwire struct {
			Hits       []json.RawMessage `json:"hits"`
			Sessions   []json.RawMessage `json:"sessions"`
			Candidates []json.RawMessage `json:"candidates"`
		} `json:"tripwire"`
		Steps []struct {
			Name       string `json:"name"`
			Comparable bool   `json:"comparable"`
			Status     string `json:"status"`
		} `json:"steps"`
	}
	// The case's own revision and path ride along; the run merges them in when
	// the caller does not name them.
	body := map[string]any{"caseId": a.CaseID, "suspect": map[string]string{
		"url": url, "root": dir, "repo": repo, "commit": cs.Commit, "path": cs.Path,
	}}
	if err := e.call(ctx, "POST", "/api/lineup/run", body, &rep); err != nil {
		return nil, err
	}
	comparable := 0
	for _, s := range rep.Steps {
		if s.Comparable {
			comparable++
		}
	}
	return map[string]any{
		"reportId":          rep.ID,
		"caseId":            rep.CaseID,
		"strength":          rep.Verdict.Strength,
		"why":               rep.Verdict.Why,
		"next":              rep.Verdict.Next,
		"marksSearched":     rep.Searched.Marks,
		"strongMarks":       rep.Searched.Strong,
		"marks":             rep.Tripwire.Hits,
		"sessions":          rep.Tripwire.Sessions,
		"candidates":        rep.Tripwire.Candidates,
		"comparableScreens": comparable,
		"coverage":          rep.Coverage.Notes,
	}, nil
}

// checkLineupSuspectDir keeps a comparison inside the case: the folder must
// exist, and its real path (symlinks resolved) must sit under the case's agent
// folder or the case's own suspect folder.
func checkLineupSuspectDir(cs store.LineupCase, dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("suspectDir must be an absolute path")
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return errors.New("suspectDir is not an existing folder")
	}
	roots := []string{lineupCaseDir(cs.ID)}
	if root := strings.TrimSpace(cs.SuspectRoot); root != "" {
		roots = append(roots, root)
	}
	for _, root := range roots {
		if pathInside(root, dir) {
			return nil
		}
	}
	return fmt.Errorf("suspectDir must be inside %s or the case's own folder", lineupCaseDir(cs.ID))
}

// pathInside reports whether path is root or below it, after resolving symlinks
// on both sides. A symlink pointing out of the case resolves outside and is
// refused.
func pathInside(root, path string) bool {
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	pathReal, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rootReal, pathReal)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// toolLineupNote stores the agent's finding on the case.
func (e *mcpEnv) toolLineupNote(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		CaseID int64  `json:"caseId"`
		Text   string `json:"text"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.CaseID <= 0 {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "caseId is required"}
	}
	var out map[string]any
	if err := e.call(ctx, "POST", fmt.Sprintf("/api/lineup/cases/%d/notes", a.CaseID), map[string]string{
		"text": a.Text, "author": "agent",
	}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// toolLineupHost answers who hosts an address.
func (e *mcpEnv) toolLineupHost(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(a.URL)
	if raw == "" {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "url is required"}
	}
	// A host lookup that is allowed to reach this machine or its private network
	// is an SSRF probe; the MCP session only names public addresses.
	if err := notice.CheckPublicURL(raw); err != nil {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: err.Error()}
	}
	var out map[string]any
	if err := e.call(ctx, "GET", "/api/lineup/host?url="+url.QueryEscape(raw), nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// toolLineupDraftNotice drafts a notice from the case's newest comparison.
func (e *mcpEnv) toolLineupDraftNotice(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		CaseID  int64  `json:"caseId"`
		Channel string `json:"channel"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.CaseID <= 0 {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "caseId is required"}
	}
	if strings.TrimSpace(a.Channel) == "" {
		return nil, &mcp.ToolError{Code: "invalid_input", Message: "channel is required"}
	}
	var detail struct {
		Reports []struct {
			ID int64 `json:"id"`
		} `json:"reports"`
	}
	if err := e.call(ctx, "GET", fmt.Sprintf("/api/lineup/cases/%d", a.CaseID), nil, &detail); err != nil {
		return nil, err
	}
	if len(detail.Reports) == 0 {
		return nil, &mcp.ToolError{Code: "conflict", Message: "this case has no comparison yet: call lineup_compare first"}
	}
	var out map[string]any
	if err := e.call(ctx, "POST", "/api/lineup/notice", map[string]any{
		"caseId": a.CaseID, "reportId": detail.Reports[0].ID, "channel": a.Channel,
	}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// allToolsWithLineup is the server's list: the sections' tools, then Lineup's.
// Lineup's are separate because they are the only ones a case session needs, and
// a session without a case simply never calls them.
func (e *mcpEnv) allToolsWithLineup() []mcp.Tool {
	return append(e.allTools(), e.lineupTools()...)
}
