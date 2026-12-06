package posture

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/store"
)

// The posture routes: one answer built from what every feature already recorded.
//
// The endpoint reads the store and never starts a probe, which is what makes it
// safe to call on page load. The gateway's numbers come from a window of live
// events; the store keeps no gateway history of its own, so the core hands this
// handler a function that reads the bus. An empty bus means no defense score,
// and absent is honest: a gateway that has seen nothing has defended nothing.

// Handler is the posture route's HTTP wiring. The write helpers are passed in
// because they belong to the core's JSON contract, not to this package.
type Handler struct {
	Store *store.Store
	// RecentEvents returns the events still worth counting, or nil for none.
	RecentEvents func() []events.Event
	// AppByID is the core's own lookup, so an unknown app is the same 404
	// everywhere.
	AppByID func(w http.ResponseWriter, r *http.Request, id int64) (store.App, bool)
	// WriteJSON and WriteError are the core's response helpers.
	WriteJSON  func(w http.ResponseWriter, status int, v any)
	WriteError func(w http.ResponseWriter, status int, err error)
}

// Register adds the posture routes.
func (h Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/posture", func(w http.ResponseWriter, r *http.Request) {
		apps, err := h.Store.ListApps(r.Context())
		if err != nil {
			h.WriteError(w, http.StatusInternalServerError, err)
			return
		}
		out := make([]Snapshot, 0, len(apps))
		for _, a := range apps {
			s, err := h.snapshot(r, a.ID)
			if err != nil {
				h.WriteError(w, http.StatusInternalServerError, err)
				return
			}
			out = append(out, s)
		}
		h.WriteJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/posture/{appId}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := h.appID(w, r)
		if !ok {
			return
		}
		s, err := h.snapshot(r, id)
		if err != nil {
			h.WriteError(w, http.StatusInternalServerError, err)
			return
		}
		h.WriteJSON(w, http.StatusOK, s)
	})

	mux.HandleFunc("GET /api/posture/{appId}/timeline", func(w http.ResponseWriter, r *http.Request) {
		id, ok := h.appID(w, r)
		if !ok {
			return
		}
		limit := 30
		if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 200 {
				limit = n
			}
		}
		entries, err := Timeline(r.Context(), h.Store, id, limit)
		if err != nil {
			h.WriteError(w, http.StatusInternalServerError, err)
			return
		}
		h.WriteJSON(w, http.StatusOK, entries)
	})
}

// snapshot builds one app's posture with the gateway's live numbers.
func (h Handler) snapshot(r *http.Request, appID int64) (Snapshot, error) {
	var gw GatewayCounts
	if h.RecentEvents != nil {
		gw = CountGateway(h.RecentEvents())
	}
	return Build(r.Context(), h.Store, appID, gw)
}

// appID parses and checks the path value through the core's lookup.
func (h Handler) appID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("appId")), 10, 64)
	if err != nil || id <= 0 {
		h.WriteError(w, http.StatusBadRequest, errors.New("app id must be a positive number"))
		return 0, false
	}
	if _, ok := h.AppByID(w, r, id); !ok {
		return 0, false
	}
	return id, true
}
