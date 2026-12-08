package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/handoff"
	"github.com/Alejogalim/sentinel/internal/store"
)

// registerAgentRoutes serves Fix with agent: which coding agents and terminal
// exist, and launching one on stored Dragnet findings.
func registerAgentRoutes(mux *http.ServeMux, st *store.Store) {
	mux.HandleFunc("GET /api/agents", func(w http.ResponseWriter, r *http.Request) {
		name, ok := handoff.FindTerminal()
		writeJSON(w, http.StatusOK, map[string]any{
			"terminal": map[string]any{"found": ok, "name": name},
			"agents":   handoff.Agents(),
		})
	})

	mux.HandleFunc("POST /api/dragnet/agent/launch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID      int64    `json:"appId"`
			FindingID  string   `json:"findingId"`
			FindingIDs []string `json:"findingIds"`
			All        bool     `json:"all"`
			Agent      string   `json:"agent"`
			Model      string   `json:"model"`
			DryRun     bool     `json:"dryRun"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		scopes := 0
		for _, set := range []bool{body.FindingID != "", len(body.FindingIDs) > 0, body.All} {
			if set {
				scopes++
			}
		}
		if scopes != 1 {
			writeError(w, http.StatusBadRequest, errors.New("choose one scope: findingId, findingIds, or all"))
			return
		}
		if !handoff.KnownAgent(body.Agent) {
			writeError(w, http.StatusBadRequest, errors.New("unknown agent"))
			return
		}
		if !handoff.ValidModel(body.Model) {
			writeError(w, http.StatusBadRequest, errors.New("invalid model name"))
			return
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		folder := strings.TrimSpace(app.Root)
		if folder == "" {
			writeError(w, http.StatusConflict, errors.New("this app has no source folder to open an agent in"))
			return
		}
		if folder, err = filepath.Abs(folder); err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}
		if fi, err := os.Stat(folder); err != nil || !fi.IsDir() {
			writeError(w, http.StatusConflict, errors.New("this app's source folder is not an existing directory"))
			return
		}
		findings, err := storedFindings(r.Context(), st, app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		var covered []dragnet.Finding
		if body.All {
			if len(findings) == 0 {
				writeError(w, http.StatusConflict, errors.New("this app has no open findings to hand off"))
				return
			}
			covered = findings
		} else {
			ids := body.FindingIDs
			if body.FindingID != "" {
				ids = []string{body.FindingID}
			}
			for _, id := range ids {
				i := slices.IndexFunc(findings, func(f dragnet.Finding) bool { return f.ID == id })
				if i < 0 {
					writeError(w, http.StatusNotFound, fmt.Errorf("finding %s is not in this app's Dragnet report", id))
					return
				}
				covered = append(covered, findings[i])
			}
		}
		var prompt string
		if body.FindingID != "" {
			prompt = handoff.BuildPrompt(handoff.PromptInput{AppID: app.ID, AppName: app.Name, Folder: folder, Finding: covered[0]})
		} else {
			var omitted int
			covered, omitted = handoff.CapBatch(covered)
			prompt = handoff.BuildBatchPrompt(handoff.BatchPromptInput{
				AppID: app.ID, AppName: app.Name, Folder: folder, Findings: covered, Omitted: omitted, Started: time.Now(),
			})
		}
		count := len(covered)
		if body.DryRun {
			writeJSON(w, http.StatusOK, map[string]any{"launched": false, "agent": body.Agent, "model": body.Model, "prompt": prompt, "count": count})
			return
		}
		res, err := handoff.Launch(handoff.LaunchOptions{Agent: body.Agent, Model: body.Model, Folder: folder, Prompt: prompt})
		switch {
		case errors.Is(err, handoff.ErrUnknownAgent), errors.Is(err, handoff.ErrBadModel):
			writeError(w, http.StatusBadRequest, err)
		case errors.Is(err, handoff.ErrBadFolder), errors.Is(err, handoff.ErrNotInstalled), errors.Is(err, handoff.ErrNoTerminal):
			writeError(w, http.StatusConflict, err)
		case err != nil:
			writeError(w, http.StatusInternalServerError, err)
		default:
			writeJSON(w, http.StatusOK, map[string]any{
				"launched": true, "agent": res.Agent, "model": res.Model, "dir": res.Folder, "terminal": res.Terminal, "count": count,
			})
		}
	})
}

// storedFindings lists the open findings of the app's last Dragnet report, or of
// the findings table when the report is not cached (as GET /api/dragnet/report does).
func storedFindings(ctx context.Context, st *store.Store, appID int64) ([]dragnet.Finding, error) {
	rep, cached, err := st.LoadReport(ctx, appID)
	if err != nil {
		return nil, err
	}
	if cached {
		var open []dragnet.Finding
		for _, f := range rep.Findings {
			if !f.Accepted {
				open = append(open, f)
			}
		}
		return open, nil
	}
	return st.ListFindings(ctx, appID)
}
