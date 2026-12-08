package main

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// registerFixPlanRoute serves the preview of "Fix N automatically": the fixes
// apply-all would try, in order, and where it would write. It writes nothing.
func registerFixPlanRoute(mux *http.ServeMux, st *store.Store) {
	mux.HandleFunc("POST /api/dragnet/fix/plan", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		if app.Root == "" {
			writeError(w, http.StatusConflict, errors.New("this app has no source folder to fix"))
			return
		}
		dismissed, err := st.DismissedSet(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		plan, err := dragnet.PlanAllAutofix(app.Root, dismissed)
		if err != nil {
			writeError(w, http.StatusConflict, err)
			return
		}

		type planFix struct {
			FindingID string   `json:"findingId"`
			Title     string   `json:"title"`
			Kind      string   `json:"kind"`
			Path      string   `json:"path"`
			Files     []string `json:"files"`
		}
		fixes := make([]planFix, 0, len(plan.Fixes))
		for _, fx := range plan.Fixes {
			files := fx.Files
			if files == nil {
				files = []string{}
			}
			fixes = append(fixes, planFix{FindingID: fx.FindingID, Title: fx.Title, Kind: string(fx.Kind), Path: fx.Path, Files: files})
		}
		git := map[string]any{"repo": plan.Git.Repo}
		if plan.Git.Repo {
			git["detached"] = plan.Git.Detached
			git["hasCommits"] = plan.Git.HasCommits
			if plan.Git.Branch != "" {
				git["branch"] = plan.Git.Branch
			}
		}
		resp := map[string]any{
			"fixes":   fixes,
			"git":     git,
			"mode":    plan.Mode,
			"blocked": plan.Blocked,
		}
		if plan.ModeReason != "" {
			resp["modeReason"] = plan.ModeReason
		}
		writeJSON(w, http.StatusOK, resp)
	})
}
