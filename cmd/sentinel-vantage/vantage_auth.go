package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alejogalim/sentinel/internal/adversary"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/vault"
)

// The session routes: the one place a credential is written or removed.
//
// The shape is deliberate. A PUT carries a value in; every answer carries only
// metadata, and no route ever returns a value. The screen asks "does this app
// have a session" and "in which header", which is all it can do anything with.

// authAPI holds the vault and answers the session routes.
type authAPI struct {
	vault *vault.Vault
	kind  vault.Kind
}

// newAuthAPI opens the credential vault next to the database. A vault that cannot
// be opened is not fatal: the app still scans anonymously, and the screen says
// the session feature is unavailable rather than failing to start.
func newAuthAPI() (*authAPI, error) {
	dir := filepath.Dir(store.DefaultPath())
	if p := os.Getenv("SENTINEL_VAULT_DIR"); p != "" {
		dir = p
	}
	// A layer of its own, so a database in a temp dir does not leave credentials
	// beside somebody else's data.
	v, kind, err := vault.Open(filepath.Join(dir, "vault"))
	if err != nil {
		return nil, err
	}
	return &authAPI{vault: v, kind: kind}, nil
}

// credential is what a run needs: the header and the value, plus enough to say
// which slot it came from in the report.
func (a *authAPI) credential(ctx context.Context, appID int64) (adversary.Auth, bool) {
	if a == nil || a.vault == nil {
		return adversary.Auth{}, false
	}
	for _, slot := range vault.Slots {
		sec, err := a.vault.Get(ctx, vault.Key{AppID: appID, Slot: slot})
		if err != nil {
			continue
		}
		return adversary.Auth{Header: sec.Header, Value: sec.Value}, true
	}
	return adversary.Auth{}, false
}

// has reports whether an app has a credential, without reading the value.
func (a *authAPI) has(ctx context.Context, appID int64) bool {
	if a == nil || a.vault == nil {
		return false
	}
	for _, slot := range vault.Slots {
		if a.vault.Has(ctx, vault.Key{AppID: appID, Slot: slot}) {
			return true
		}
	}
	return false
}

// register adds the session routes.
func (a *authAPI) register(mux *http.ServeMux, appByID func(http.ResponseWriter, *http.Request, int64) (store.App, bool), onAppDeleted func(int64)) {
	// The vault's own state, so Settings can say where a credential lives and
	// whether this machine has a keyring at all.
	mux.HandleFunc("GET /api/vantage/auth", func(w http.ResponseWriter, r *http.Request) {
		if a == nil || a.vault == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"available": false,
				"backend":   "",
				"reason":    "no vault could be opened on this machine",
			})
			return
		}
		metas, err := a.vault.List(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"available": true,
			"backend":   string(a.kind),
			"entries":   metas,
		})
	})

	// Store a credential for an app. The body carries the value; the answer
	// carries metadata only.
	mux.HandleFunc("PUT /api/vantage/auth/{appId}", func(w http.ResponseWriter, r *http.Request) {
		if a == nil || a.vault == nil {
			writeError(w, http.StatusServiceUnavailable,
				errors.New("this machine has no credential store (no keyring and no writable data directory)"))
			return
		}
		var body struct {
			Slot   string `json:"slot"`
			Header string `json:"header"`
			Value  string `json:"value"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		appID, ok := pathAppID(w, r, appByID)
		if !ok {
			return
		}
		slot := strings.TrimSpace(body.Slot)
		if slot == "" {
			slot = defaultSlot(body.Header)
		}
		header := strings.TrimSpace(body.Header)
		if header == "" {
			header = defaultHeader(slot)
		}
		if err := headerForSlot(slot, header); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		meta, err := a.vault.Put(r.Context(), vault.Key{AppID: appID, Slot: slot}, body.Value, header)
		if err != nil {
			writeError(w, authErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, meta)
	})

	// Read the metadata for one app. Never the value.
	mux.HandleFunc("GET /api/vantage/auth/{appId}", func(w http.ResponseWriter, r *http.Request) {
		appID, ok := pathAppID(w, r, appByID)
		if !ok {
			return
		}
		if a == nil || a.vault == nil {
			writeJSON(w, http.StatusOK, map[string]any{"hasAuth": false, "slots": []vault.Meta{}})
			return
		}
		metas, err := a.vault.List(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		own := make([]vault.Meta, 0, 2)
		for _, m := range metas {
			if m.AppID == appID {
				own = append(own, m)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"hasAuth": len(own) > 0,
			"slots":   own,
			"backend": string(a.kind),
		})
	})

	// Forget a credential. Removing the last one makes the app anonymous again.
	mux.HandleFunc("DELETE /api/vantage/auth/{appId}", func(w http.ResponseWriter, r *http.Request) {
		appID, ok := pathAppID(w, r, appByID)
		if !ok {
			return
		}
		if a == nil || a.vault == nil {
			writeError(w, http.StatusNotFound, errors.New("this machine has no credential store"))
			return
		}
		slot := strings.TrimSpace(r.URL.Query().Get("slot"))
		var err error
		if slot == "" {
			err = a.vault.DropApp(r.Context(), appID)
		} else {
			err = a.vault.Delete(r.Context(), vault.Key{AppID: appID, Slot: slot})
		}
		if errors.Is(err, vault.ErrNotFound) {
			writeError(w, http.StatusNotFound, errors.New("this app has no stored session"))
			return
		}
		if err != nil {
			writeError(w, authErrorStatus(err), err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	_ = onAppDeleted
}

// pathAppID parses the {appId} path value and checks the app exists.
func pathAppID(w http.ResponseWriter, r *http.Request, appByID func(http.ResponseWriter, *http.Request, int64) (store.App, bool)) (int64, bool) {
	var id int64
	if _, err := fmt.Sscanf(strings.TrimSpace(r.PathValue("appId")), "%d", &id); err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, errors.New("app id must be a positive number"))
		return 0, false
	}
	if _, ok := appByID(w, r, id); !ok {
		return 0, false
	}
	return id, true
}

// defaultSlot infers the slot from a header name.
func defaultSlot(header string) string {
	if strings.EqualFold(strings.TrimSpace(header), "Authorization") {
		return "bearer"
	}
	return "cookie"
}

// defaultHeader is the header a slot belongs in.
func defaultHeader(slot string) string {
	if slot == "bearer" {
		return "Authorization"
	}
	return "Cookie"
}

// headerForSlot refuses a combination the engine cannot send: a bearer token in
// Cookie would be sent to the app as a cookie and silently ignored.
func headerForSlot(slot, header string) error {
	switch slot {
	case "cookie":
		if !strings.EqualFold(header, "Cookie") {
			return fmt.Errorf("a cookie session goes in the Cookie header, not %s", header)
		}
	case "bearer":
		if !strings.EqualFold(header, "Authorization") {
			return fmt.Errorf("a bearer session goes in the Authorization header, not %s", header)
		}
	default:
		return fmt.Errorf("slot must be cookie or bearer, got %q", slot)
	}
	return nil
}

// authErrorStatus maps a vault error to a status. A refused key is the caller's
// fault; a failing backend is ours.
func authErrorStatus(err error) int {
	if errors.Is(err, vault.ErrNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, vault.ErrNoBackend) {
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}
