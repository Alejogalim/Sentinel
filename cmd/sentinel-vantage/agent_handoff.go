package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/handoff"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/protect"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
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
			AppID         int64    `json:"appId"`
			FindingID     string   `json:"findingId"`
			FindingIDs    []string `json:"findingIds"`
			ProtectionIDs []string `json:"protectionIds"`
			HardeningIDs  []string `json:"hardeningIds"`
			All           bool     `json:"all"`
			Analyze       bool     `json:"analyze"`
			Agent         string   `json:"agent"`
			Model         string   `json:"model"`
			DryRun        bool     `json:"dryRun"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		protectionIDs := dedupStrings(body.ProtectionIDs)
		hardeningIDs := dedupStrings(body.HardeningIDs)
		scopes := 0
		for _, set := range []bool{body.FindingID != "", len(body.FindingIDs) > 0, body.All, len(protectionIDs) > 0, len(hardeningIDs) > 0, body.Analyze} {
			if set {
				scopes++
			}
		}
		if scopes != 1 {
			writeError(w, http.StatusBadRequest, errors.New("choose one scope: findingId, findingIds, all, protectionIds, hardeningIds, or analyze"))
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
		// Protections are their own scope: they are not findings, so they are read
		// from Fortify's plan and never from the Dragnet report. Hardening is the
		// same shape against Carbon's stored plan.
		if len(protectionIDs) > 0 {
			writeProtectionHandoff(w, r, st, app, folder, protectionIDs, body.Agent, body.Model, body.DryRun)
			return
		}
		if len(hardeningIDs) > 0 {
			writeHardeningHandoff(w, r, st, app, folder, hardeningIDs, body.Agent, body.Model, body.DryRun)
			return
		}
		if body.Analyze {
			writeAnalysisHandoff(w, app, folder, body.Agent, body.Model, body.DryRun)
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

// writeProtectionHandoff answers the launch route when the scope is protections:
// the plan's items, validated against the ids the caller named, reported to the
// agent as one prompt. dryRun answers the prompt instead of opening a terminal,
// exactly as the finding scopes do.
func writeProtectionHandoff(w http.ResponseWriter, r *http.Request, st *store.Store, app store.App, folder string, ids []string, agent, model string, dryRun bool) {
	row, _, err := st.FortifySettings(r.Context(), app.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	papp := protect.App{ID: app.ID, Name: app.Name, Root: app.Root, URL: app.URL, Kind: "folder"}
	if strings.TrimSpace(app.Root) == "" {
		papp.Kind = "url"
	}
	settings := protect.Settings{
		CanonicalURL: row.CanonicalURL,
		Contact:      row.Contact,
		License:      row.License,
		TrapPrefix:   row.TrapPrefix,
	}
	// T-canaries is the one item the agent cannot infer: it needs the exact
	// values, so they are resolved before the plan is built and the item is
	// reported against them. With none stored, the first plant invents and
	// stores a set, exactly as Fortify's own preview and apply do.
	wantsCanaries := slices.Contains(ids, protect.ItemCanaries)
	cans, err := tripwire.List(r.Context(), st, app.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if wantsCanaries && len(cans) == 0 {
		if cans, err = tripwire.Ensure(r.Context(), st, app, 3); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	// The prompt names the trap spec, which embeds the install's public key: a
	// preview is a step toward implementing it, so the key is created here.
	var pub ed25519.PublicKey
	if key, kerr := maze.LoadOrCreateKey(); kerr == nil {
		pub = key.Public().(ed25519.PublicKey)
	}
	plan, err := protect.BuildPlan(r.Context(), papp, settings, cans, pub, fortifyHTTPClient)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if settings.TrapPrefix == "" && plan.Trap.Prefix != "" {
		row.TrapPrefix = plan.Trap.Prefix
		settings.TrapPrefix = plan.Trap.Prefix
		if err := st.SaveFortifySettings(r.Context(), app.ID, row); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	// The ids are validated against the plan, so a typo is a 404 naming the item
	// instead of a prompt that silently describes something else.
	var covered []protect.Item
	for _, id := range ids {
		i := slices.IndexFunc(plan.Items, func(it protect.Item) bool { return it.ID == id })
		if i < 0 {
			writeError(w, http.StatusNotFound, fmt.Errorf("protection %s is not in this app's Fortify plan", id))
			return
		}
		covered = append(covered, plan.Items[i])
	}
	// T-canaries is the one item whose values the agent cannot infer: the prompt
	// carries them verbatim, and only for the trip where they were asked for.
	var briefs []handoff.CanaryBrief
	if wantsCanaries {
		for _, c := range cans {
			briefs = append(briefs, handoff.CanaryBrief{
				Value: c.Value, Kind: c.Kind, Placement: c.Placement, Status: c.Status,
				Body: c.Body,
			})
		}
	}
	prompt := handoff.BuildProtectionPrompt(handoff.ProtectionInput{
		AppID: app.ID, AppName: app.Name, Folder: folder,
		Profile: plan.Profile, Items: covered, Trap: plan.Trap, Settings: settings,
		Canaries: briefs, PublicKey: pub,
	})
	count := len(covered)
	if dryRun {
		writeJSON(w, http.StatusOK, map[string]any{
			"launched": false, "agent": agent, "model": model, "prompt": prompt, "count": count,
		})
		return
	}
	res, err := handoff.Launch(handoff.LaunchOptions{Agent: agent, Model: model, Folder: folder, Prompt: prompt})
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
}

// writeHardeningHandoff answers the launch route when the scope is Carbon's
// hardening plan: the plan's items, validated against the ids the caller named,
// reported to the agent as one prompt. dryRun answers the prompt instead of
// opening a terminal, exactly as the other scopes do.
func writeHardeningHandoff(w http.ResponseWriter, r *http.Request, st *store.Store, app store.App, folder string, ids []string, agent, model string, dryRun bool) {
	plan, ok, err := carbon.LoadPlan(r.Context(), st, app.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !ok {
		writeError(w, http.StatusConflict, errors.New("this app has no hardening plan yet: scan it in Carbon first"))
		return
	}
	// The ids are validated against the stored plan, so a typo is a 404 naming
	// the item instead of a prompt that silently describes something else.
	var covered []carbon.Item
	for _, id := range ids {
		i := slices.IndexFunc(plan.Items, func(it carbon.Item) bool { return it.ID == id })
		if i < 0 {
			writeError(w, http.StatusNotFound, fmt.Errorf("hardening item %s is not in this app's plan", id))
			return
		}
		covered = append(covered, plan.Items[i])
	}
	prompt := handoff.BuildHardeningPrompt(handoff.HardeningInput{
		AppID: app.ID, AppName: app.Name, Folder: folder, Plan: plan, Items: covered,
	})
	count := len(covered)
	if dryRun {
		writeJSON(w, http.StatusOK, map[string]any{
			"launched": false, "agent": agent, "model": model, "prompt": prompt, "count": count,
		})
		return
	}
	res, err := handoff.Launch(handoff.LaunchOptions{Agent: agent, Model: model, Folder: folder, Prompt: prompt})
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
}

// writeAnalysisHandoff answers the launch route when the scope is analyze: the
// whole app's analysis brief, which asks the user's own agent to read the project
// and submit the hardening plan through the Sentinel MCP tool. The prompt is the
// deliverable, so dryRun is how the screen shows it without opening a terminal.
func writeAnalysisHandoff(w http.ResponseWriter, app store.App, folder, agent, model string, dryRun bool) {
	p := carbon.Detect(folder)
	prompt := handoff.BuildAnalysisPrompt(handoff.AnalysisInput{
		AppID:       app.ID,
		AppName:     app.Name,
		Folder:      folder,
		Profile:     p,
		CrownJewels: carbon.FindCrownJewels(folder, p),
		Catalog:     carbon.Catalog(),
		Theater:     carbon.Theater(),
	})
	if dryRun {
		writeJSON(w, http.StatusOK, map[string]any{
			"launched": false, "agent": agent, "model": model, "prompt": prompt,
		})
		return
	}
	// The analysis prompt asks for a plan, never for a change: the attached
	// server carries no --write root, so the agent can submit the plan and
	// nothing else can touch the folder.
	res, err := handoff.Launch(handoff.LaunchOptions{Agent: agent, Model: model, Folder: folder, Prompt: prompt, ReadOnly: true})
	switch {
	case errors.Is(err, handoff.ErrUnknownAgent), errors.Is(err, handoff.ErrBadModel):
		writeError(w, http.StatusBadRequest, err)
	case errors.Is(err, handoff.ErrBadFolder), errors.Is(err, handoff.ErrNotInstalled), errors.Is(err, handoff.ErrNoTerminal):
		writeError(w, http.StatusConflict, err)
	case err != nil:
		writeError(w, http.StatusInternalServerError, err)
	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"launched": true, "agent": res.Agent, "model": res.Model, "dir": res.Folder, "terminal": res.Terminal,
		})
	}
}

// dedupStrings keeps the values once each, in the order given, dropping blanks.
func dedupStrings(xs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, raw := range xs {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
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
