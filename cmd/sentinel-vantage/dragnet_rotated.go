package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Alejogalim/sentinel/internal/store"
)

// errNotSecret means the app has never had a secret with that fingerprint: a
// rotation can only be attested for a credential a scan actually found.
var errNotSecret = errors.New("no secret finding with that fingerprint has been scanned")

// attestRotation records that the credential behind a secret was rotated. It is
// the only way a closed_pending_rotation verdict becomes closed.
func attestRotation(ctx context.Context, st *store.Store, appID int64, fingerprint, note string) error {
	ok, err := st.AttestRotation(ctx, appID, fingerprint, note)
	if err != nil {
		return err
	}
	if !ok {
		return errNotSecret
	}
	return nil
}

// registerRotationRoutes serves "Rotated": the person has rotated the credential
// behind a leaked secret, so the secret can close once its source is clean.
func registerRotationRoutes(mux *http.ServeMux, st *store.Store) {
	mux.HandleFunc("POST /api/dragnet/rotated", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID       int64  `json:"appId"`
			Fingerprint string `json:"fingerprint"`
			// Kind is "rotated" (default) or "not_a_secret": the scanner reported a
			// value that was never a credential and no scan reports it any more.
			Kind string `json:"kind"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		fingerprint := strings.TrimSpace(body.Fingerprint)
		if fingerprint == "" {
			writeError(w, http.StatusBadRequest, errors.New("fingerprint is required"))
			return
		}
		if _, err := st.GetApp(r.Context(), body.AppID); err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		note := "rotated in Sentinel"
		switch body.Kind {
		case "", "rotated":
		case "not_a_secret":
			note = "marked in Sentinel: never a real credential"
		default:
			writeError(w, http.StatusBadRequest, errors.New(`kind must be "rotated" or "not_a_secret"`))
			return
		}
		if err := attestRotation(r.Context(), st, body.AppID, fingerprint, note); err != nil {
			if errors.Is(err, errNotSecret) {
				writeError(w, http.StatusNotFound, err)
				return
			}
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"fingerprint": fingerprint, "attested": true})
	})
	mux.HandleFunc("GET /api/dragnet/rotations", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil || appID < 1 {
			writeError(w, http.StatusBadRequest, errors.New("appId must be a positive integer"))
			return
		}
		if _, err := st.GetApp(r.Context(), appID); err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		pending, err := st.PendingRotations(r.Context(), appID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"pending": pending})
	})
}
