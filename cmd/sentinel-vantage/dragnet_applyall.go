package main

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// registerApplyAllRoute serves "Apply all fixes": every automatic fix the app's
// folder offers is applied in turn, then the folder is rescanned so the response
// and the stored report show what is left. branch defaults to true; a folder
// that cannot take a branch is written in place, and mode says which happened.
func registerApplyAllRoute(mux *http.ServeMux, st *store.Store) {
	mux.HandleFunc("POST /api/dragnet/fix/apply-all", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID  int64 `json:"appId"`
			Branch *bool `json:"branch"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		branch := body.Branch == nil || *body.Branch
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
		out, err := dragnet.ApplyAllAutofix(app.Root, branch, dismissed)
		if err != nil {
			// Some fixes may already be on disk: bring the stored report in line with
			// the folder before answering, so the screen never shows stale findings.
			if rep, scanErr := dragnet.ScanFolder(r.Context(), app.Root); scanErr == nil {
				_ = st.SaveReport(r.Context(), app.ID, dragnet.ApplyDismissals(rep, dismissed))
			}
			writeError(w, http.StatusConflict, err)
			return
		}
		// A rules-only rescan: the AI pass is not rerun here, so findings only it
		// produced are dropped from the stored report until the next full scan.
		rep, err := dragnet.ScanFolder(r.Context(), app.Root)
		if err != nil {
			writeScanError(w, err)
			return
		}
		rep = dragnet.ApplyDismissals(rep, dismissed)
		if err := st.SaveReport(r.Context(), app.ID, rep); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		applied := out.Applied
		if applied == nil {
			applied = []dragnet.AppliedFix{}
		}
		skipped := out.Skipped
		if skipped == nil {
			skipped = []dragnet.SkippedFix{}
		}
		resp := map[string]any{
			"applied":   applied,
			"skipped":   skipped,
			"remaining": len(rep.Findings),
			"mode":      out.Mode,
			"score":     rep.Score,
			"exposure":  rep.Exposure,
		}
		if out.ModeReason != "" {
			resp["modeReason"] = out.ModeReason
		}
		if out.Branch != "" {
			resp["branch"] = out.Branch
			resp["from"] = out.From
		}
		writeJSON(w, http.StatusOK, resp)
	})
}
