package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/store"
)

// maxDismissReason is the longest reason a dismissal keeps, in characters.
const maxDismissReason = 300

// Bounds of an accepted_risk: its reason length, and how many days it lasts.
const (
	minAcceptedReason = 10
	defaultAcceptDays = 30
	maxAcceptDays     = 365
)

// registerDismissRoutes serves "Not an issue": a finding the user dismisses leaves
// the stored report and stays out of every later scan until it is restored.
func registerDismissRoutes(mux *http.ServeMux, st *store.Store) {
	mux.HandleFunc("POST /api/dragnet/dismiss", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID       int64  `json:"appId"`
			FindingID   string `json:"findingId"`
			Reason      string `json:"reason"`
			Source      string `json:"source"`
			Kind        string `json:"kind"`
			ExpiresDays *int   `json:"expiresDays"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		reason := strings.TrimSpace(body.Reason)
		reasonLen := utf8.RuneCountInString(reason)
		if reasonLen > maxDismissReason {
			writeError(w, http.StatusBadRequest, errors.New("reason is longer than 300 characters"))
			return
		}
		source := body.Source
		if source == "" {
			source = store.DismissedByUser
		}
		if source != store.DismissedByUser && source != store.DismissedByAgent {
			writeError(w, http.StatusBadRequest, errors.New(`source must be "user" or "agent"`))
			return
		}
		kind, expires, err := dismissKind(body.Kind, body.ExpiresDays, reasonLen, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		rep, err := storedReport(r.Context(), st, app)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		var f dragnet.Finding
		found := false
		for _, cand := range rep.Findings {
			if cand.ID == body.FindingID {
				f, found = cand, true
				break
			}
		}
		if !found {
			writeError(w, http.StatusNotFound, errors.New("the app's stored report has no finding with that id"))
			return
		}

		fp := dragnet.Fingerprint(f)
		if err := st.DismissFinding(r.Context(), app.ID, store.Dismissal{
			Fingerprint: fp,
			Category:    f.Category,
			File:        f.Location.File,
			URL:         f.Location.URL,
			Line:        f.Location.Line,
			Evidence:    f.Evidence,
			Reason:      reason,
			Source:      source,
			Created:     time.Now().UTC(),
			Kind:        kind,
			Expires:     expires,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		dismissed, err := st.DismissedSet(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// Persist the filtered report so the findings table, which the MCP
		// list_findings and get_fix_plan read, agrees with what the UI shows.
		next := dragnet.ApplyDismissals(rep, dismissed)
		if err := st.SaveReport(r.Context(), app.ID, next); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"fingerprint": fp,
			"score":       next.Score,
			"exposure":    next.Exposure,
			"dismissed":   len(dismissed),
		})
	})

	mux.HandleFunc("POST /api/dragnet/restore", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID       int64  `json:"appId"`
			Fingerprint string `json:"fingerprint"`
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
		restored, err := st.RestoreDismissal(r.Context(), app.ID, body.Fingerprint)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !restored {
			writeError(w, http.StatusNotFound, errors.New("this app has no dismissal with that fingerprint"))
			return
		}
		dismissed, err := st.DismissedSet(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"restored": true, "dismissed": len(dismissed)})
	})

	mux.HandleFunc("GET /api/dragnet/dismissed", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		app, err := st.GetApp(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		list, err := st.ListDismissals(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, list)
	})
}

// dismissKind checks a dismissal's kind and expiry, and returns the kind to store
// and its expiry (nil when the kind never ends). An accepted_risk needs a reason
// of 10 to 300 characters; it lasts 30 days unless expiresDays says otherwise. The
// other kinds take no expiry.
func dismissKind(kind string, expiresDays *int, reasonLen int, now time.Time) (string, *time.Time, error) {
	switch kind {
	case "", store.DismissKindFalsePositive, store.DismissKindStructural:
		if expiresDays != nil {
			return "", nil, errors.New("expiresDays applies only to accepted_risk")
		}
		if kind == "" {
			kind = store.DismissKindFalsePositive
		}
		return kind, nil, nil
	case store.DismissKindAcceptedRisk:
		if reasonLen < minAcceptedReason {
			return "", nil, errors.New("accepted_risk needs a reason of 10 to 300 characters")
		}
		days := defaultAcceptDays
		if expiresDays != nil {
			days = *expiresDays
		}
		if days < 1 || days > maxAcceptDays {
			return "", nil, errors.New("expiresDays must be between 1 and 365")
		}
		expires := now.Add(time.Duration(days) * 24 * time.Hour)
		return kind, &expires, nil
	default:
		return "", nil, errors.New(`kind must be "false_positive", "structural" or "accepted_risk"`)
	}
}

// storedReport is the app's last Dragnet report as the store holds it. An app
// whose report row is missing but whose findings survive (the state GET
// /api/dragnet/report rebuilds from) gets the same report rebuilt from them, with
// the app's own target; its scan time is unknown, so it is left zero.
func storedReport(ctx context.Context, st *store.Store, app store.App) (dragnet.Report, error) {
	rep, cached, err := st.LoadReport(ctx, app.ID)
	if err != nil || cached {
		return rep, err
	}
	findings, err := st.ListFindings(ctx, app.ID)
	if err != nil {
		return dragnet.Report{}, err
	}
	rep = dragnet.Report{Kind: "folder", Target: app.Root, Findings: findings}
	if app.Kind == "web" {
		rep.Kind, rep.Target = "url", app.URL
	}
	return rep, nil
}
