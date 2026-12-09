package main

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Alejogalim/sentinel/internal/posture"
	"github.com/Alejogalim/sentinel/internal/store"
)

// registerPostureRoutes wires the posture routes with the gateway numbers that
// belong to each app's own Perimeter target.
//
// posture.Handler takes one RecentEvents for every app, which is right for an
// in-process bus and wrong for a table of gateways: app A's traffic would be
// app B's defense score. The three routes are therefore registered here, with
// the app id in hand, and every other part of posture.Build is reused unchanged.
func registerPostureRoutes(
	mux *http.ServeMux,
	st *store.Store,
	appByID func(w http.ResponseWriter, r *http.Request, id int64) (store.App, bool),
	writeJSON func(w http.ResponseWriter, status int, v any),
	writeError func(w http.ResponseWriter, status int, err error),
	counts func(appID int64) posture.GatewayCounts,
) {
	gateway := func(appID int64) posture.GatewayCounts {
		if counts == nil {
			return posture.GatewayCounts{}
		}
		return counts(appID)
	}

	mux.HandleFunc("GET /api/posture", func(w http.ResponseWriter, r *http.Request) {
		apps, err := st.ListApps(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		out := make([]posture.Snapshot, 0, len(apps))
		for _, a := range apps {
			snap, err := posture.Build(r.Context(), st, a.ID, gateway(a.ID))
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			out = append(out, snap)
		}
		writeJSON(w, http.StatusOK, out)
	})

	// appID parses and checks the path value through the core's own lookup.
	appID := func(w http.ResponseWriter, r *http.Request) (int64, bool) {
		id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("appId")), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, errors.New("app id must be a positive number"))
			return 0, false
		}
		if _, ok := appByID(w, r, id); !ok {
			return 0, false
		}
		return id, true
	}

	mux.HandleFunc("GET /api/posture/{appId}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := appID(w, r)
		if !ok {
			return
		}
		snap, err := posture.Build(r.Context(), st, id, gateway(id))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("GET /api/posture/{appId}/timeline", func(w http.ResponseWriter, r *http.Request) {
		id, ok := appID(w, r)
		if !ok {
			return
		}
		limit := 30
		if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 200 {
				limit = n
			}
		}
		entries, err := posture.Timeline(r.Context(), st, id, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, entries)
	})
}

// gatewayCounts reads an app's last /status from the bridge's cache. No target
// means no measurement: a gateway that has seen nothing has defended nothing,
// and posture says so instead of scoring 100.
func (b *perimeterBridge) gatewayCounts(appID int64) posture.GatewayCounts {
	status, ok := b.cachedStatus(appID)
	if !ok {
		return posture.GatewayCounts{}
	}
	stopped := status.Last15m.Stopped
	if stopped > status.Last15m.Requests {
		stopped = status.Last15m.Requests
	}
	return posture.GatewayCounts{Total: status.Last15m.Requests, Blocked: stopped}
}
