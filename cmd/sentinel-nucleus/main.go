// Command sentinel-nucleus runs the Sentinel server: licenses, the Nightscope
// scheduler and the hosted Perimeter registry.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
)

// defaultLicenseDays is how long a licence lasts when the request does not say.
const defaultLicenseDays = 365

// maxLicenseDays caps a licence at five years. Without it a typo like
// days=36500 would mint a licence that outlives the product, and a licence key
// that never expires cannot be rotated except by issuing a new build.
const maxLicenseDays = 5 * 365

// defaultLicenseKeyPath is where Nucleus looks for the signing key when
// $SENTINEL_LICENSE_KEY is unset: ~/.config/sentinel/license.key.
func defaultLicenseKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".config", "sentinel", "license.key")
	}
	return filepath.Join(home, ".config", "sentinel", "license.key")
}

// licenseKeyPath returns the signing key's path, preferring $SENTINEL_LICENSE_KEY.
func licenseKeyPath() string {
	if p := strings.TrimSpace(os.Getenv("SENTINEL_LICENSE_KEY")); p != "" {
		return p
	}
	return defaultLicenseKeyPath()
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// licenseRequest is POST /license's body. Days is optional, so a zero value has
// to mean "the default", not "expire today".
type licenseRequest struct {
	Email string `json:"email"`
	Plan  string `json:"plan"`
	Days  int    `json:"days"`
}

// licenseResponse is POST /license's body: the token plus the fields it carries,
// so the caller can show the customer what was issued without decoding it.
type licenseResponse struct {
	Token string `json:"token"`
	Email string `json:"email"`
	Plan  string `json:"plan"`
	Exp   int64  `json:"exp"` // unix seconds
}

// issueLicense signs one licence. The private key is read per request and never
// generated here: a server that silently made a new key would invalidate every
// licence it had already issued, and nobody would notice until a customer's app
// locked itself.
func issueLicense(w http.ResponseWriter, r *http.Request) {
	// Admin only. An unset token means the endpoint is off, never open.
	want := os.Getenv("NUCLEUS_ADMIN_TOKEN")
	if want == "" {
		writeError(w, http.StatusServiceUnavailable, errors.New("licence issuing is disabled: set NUCLEUS_ADMIN_TOKEN"))
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+want)) != 1 {
		writeError(w, http.StatusUnauthorized, errors.New("admin token required"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var body licenseRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, errors.New("request body is too large"))
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}

	email := strings.TrimSpace(body.Email)
	if email == "" {
		writeError(w, http.StatusBadRequest, errors.New("email is required"))
		return
	}
	plan := strings.TrimSpace(body.Plan)
	if plan == "" {
		plan = overclock.PlanOverclock
	}
	if !overclock.KnownPlan(plan) {
		writeError(w, http.StatusBadRequest, fmt.Errorf("unknown plan %q", plan))
		return
	}

	days := body.Days
	if days == 0 {
		days = defaultLicenseDays
	}
	if days < 0 {
		writeError(w, http.StatusBadRequest, errors.New("days must not be negative"))
		return
	}
	if days > maxLicenseDays {
		days = maxLicenseDays
	}

	path := licenseKeyPath()
	priv, err := overclock.LoadPrivateKey(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// 503, not 500: the server is fine, it is missing its configuration.
			// The message has to be actionable, because the fix is a shell command.
			writeError(w, http.StatusServiceUnavailable, fmt.Errorf(
				"licence signing key not found at %s; create one with `openssl genpkey -algorithm ed25519 -out %s` (or point $SENTINEL_LICENSE_KEY at an existing key)",
				path, path))
			return
		}
		writeError(w, http.StatusInternalServerError, fmt.Errorf("reading licence key: %w", err))
		return
	}

	claims := overclock.Claims{
		Email: email,
		Plan:  plan,
		Exp:   time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix(),
	}
	token, err := overclock.Issue(priv, claims)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, licenseResponse{
		Token: token,
		Email: claims.Email,
		Plan:  claims.Plan,
		Exp:   claims.Exp,
	})
}

// routes is the Nucleus mux. Tests exercise it directly, so the handlers never
// need a live listener to be checked.
//
// st and r may be nil: licenses need no store, and a test that only exercises
// them should not open the operator's database. With a store, the Nightscope
// routes are registered on r, so a "Run now" and a scheduled sweep share the one
// lock that serialises sweeps.
func routes(st *store.Store, r *radar) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /license", issueLicense)
	if st != nil {
		if r == nil {
			r = newRadar(st)
		}
		nightscopeRoutes(mux, r)
	} else {
		// Registered anyway, so a client sees "the radar is unavailable" and
		// not "there is no radar in this build".
		mux.HandleFunc("GET /nightscope/status", radarUnavailable)
		mux.HandleFunc("POST /nightscope/run", radarUnavailable)
	}
	return mux
}

func main() {
	// Loopback by default: this process mints signed licences, and a wildcard
	// bind meant anyone on the same network could POST /license and receive an
	// Overclock token valid in every shipped build. A hosted registry, when it
	// exists, needs its own listener.
	listen := env("NUCLEUS_LISTEN", "127.0.0.1:7700")

	// Nucleus opens the same SQLite store the core does: the radar stores its
	// hits where the UI reads them, and the two processes coexist because the
	// store's DSN sets WAL and a busy timeout.
	//
	// A store it cannot open must not take licensing down with it: the licence
	// endpoint needs no database, and an install whose data directory is on a
	// full disk still has to be able to activate. The radar answers 503 instead.
	st, err := store.Open(store.DefaultPath())
	if err != nil {
		log.Printf("nucleus: store unavailable, radar disabled: %v", err)
		st = nil
	}
	if st != nil {
		defer st.Close()
	}

	// SIGTERM/SIGINT stop the scheduler and the listener. Without the Shutdown a
	// signal only cancelled the scheduler and the process kept :7700 open, so
	// `make stop` left an orphan that blocked the next `make dev`.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var r *radar
	if st != nil {
		r = newRadar(st)
		startScheduler(ctx, r)
	}

	srv := &http.Server{Addr: listen, Handler: routes(st, r)}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("nucleus: listening on %s", listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("nucleus: %v", err)
	}
}

// radarUnavailable answers the radar routes when Nucleus has no store.
func radarUnavailable(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusServiceUnavailable, errors.New("nightscope is unavailable: the store could not be opened"))
}

// writeJSON writes v as a JSON response with the given status.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError writes a JSON error body with the given status.
func writeError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
