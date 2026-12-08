package main

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Alejogalim/sentinel/internal/store"
)

// registerHistoryRoutes serves the score trend: one point per stored scan of an
// app, oldest first. A missing limit means the store's default; the store clamps it.
func registerHistoryRoutes(mux *http.ServeMux, st *store.Store) {
	mux.HandleFunc("GET /api/dragnet/history", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId must be a number"))
			return
		}
		limit := 0
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if limit, err = strconv.Atoi(raw); err != nil {
				writeError(w, http.StatusBadRequest, errors.New("limit must be a number"))
				return
			}
		}
		app, err := st.GetApp(r.Context(), appID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		points, err := st.ListScans(r.Context(), app.ID, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, points)
	})
}
