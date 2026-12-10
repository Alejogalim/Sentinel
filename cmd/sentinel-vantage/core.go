package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/carbon"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/evidence"
	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/nightscope"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
	"github.com/Alejogalim/sentinel/internal/tripwire"
	"github.com/Alejogalim/sentinel/internal/vault"
	"github.com/Alejogalim/sentinel/internal/witness"
)

// version is reported by the core health endpoint.
const version = "0.1.0"

// defaultCoreAddr is where the Vantage core API listens when nothing overrides it.
const defaultCoreAddr = "127.0.0.1:7710"

// defaultPerimeterAdmin is where the Perimeter admin API listens when $SENTINEL_PERIMETER_ADMIN is unset.
const defaultPerimeterAdmin = "http://127.0.0.1:7701"

// allowedOrigins are the browser origins that may call the core API. Loopback
// origins are additionally allowed by allowOrigin below, because WKWebView and
// Chromium disagree about whether the window's origin is "localhost" or
// "127.0.0.1" on the same port.
var allowedOrigins = map[string]bool{
	"wails://wails":                 true,
	"http://wails.localhost":        true,
	"http://wails.localhost:34115":  true,
	"wails://wails.localhost:34115": true, // WebKitGTK's dev window origin (wails dev, Linux)
	"http://localhost:34115":        true,
	"http://127.0.0.1:34115":        true,
	"http://localhost:5173":         true,
	"http://127.0.0.1:5173":         true,
	"http://127.0.0.1:7710":         true,
	"http://localhost:7710":         true,
}

// perimeterProxy reversely proxies /api/perimeter/ to the Perimeter admin API, $SENTINEL_PERIMETER_ADMIN (default "http://127.0.0.1:7701"), stripping the prefix.
// perimeterAdmin is the Perimeter admin base URL, $SENTINEL_PERIMETER_ADMIN or the
// default. Both the reverse proxy and the internal GETs below resolve it here, so
// they can never disagree about which Perimeter they talk to.
func perimeterAdmin() *url.URL {
	raw := strings.TrimSpace(os.Getenv("SENTINEL_PERIMETER_ADMIN"))
	if raw == "" {
		raw = defaultPerimeterAdmin
	}
	target, err := url.Parse(raw)
	if err != nil || target.Scheme == "" || target.Host == "" {
		target, _ = url.Parse(defaultPerimeterAdmin)
	}
	return target
}

func perimeterProxy() http.Handler {
	target := perimeterAdmin()
	return &httputil.ReverseProxy{
		FlushInterval: -1, // stream SSE bodies through immediately
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, "/api/perimeter")
			pr.Out.URL.RawPath = ""
			if pr.Out.URL.Path == "" {
				pr.Out.URL.Path = "/"
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "perimeter offline"})
		},
	}
}

// startCore serves the Vantage core API and the built UI on $SENTINEL_CORE_ADDR (default "127.0.0.1:7710"). It returns once listening; serve errors are logged.
// coreHandler builds the core API router: every route below, plus the built UI
// for anything else. It takes its dependencies so tests can build one around a
// temporary store and a discarded event bus.
func coreHandler(st *store.Store, bus *events.Bus, ui fs.FS) http.Handler {
	return coreHandlerWithPerimeter(st, bus, ui, nil)
}

// coreHandlerWithPerimeter is coreHandler with the Perimeter bridge it should
// run. startCore passes one and starts it; tests pass nil and get the same
// routes with no background goroutines touching a gateway.
func coreHandlerWithPerimeter(st *store.Store, bus *events.Bus, ui fs.FS, bridge *perimeterBridge) http.Handler {
	if bridge == nil {
		bridge = newPerimeterBridge(st, bus)
	}
	mux := http.NewServeMux()
	// The session vault: a credential the simulation sends when the app is behind
	// a login. Opened first, because deleting an app has to drop its credential.
	auth, authErr := newAuthAPI()
	if authErr != nil {
		log.Printf("vantage: session vault unavailable: %v (runs will be anonymous)", authErr)
	}
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": version})
	})
	mux.HandleFunc("GET /api/apps", func(w http.ResponseWriter, r *http.Request) {
		apps, err := st.ListApps(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, bridge.appsView(st, apps))
	})
	mux.HandleFunc("POST /api/apps", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Name    string `json:"name"`
			Kind    string `json:"kind"`
			Root    string `json:"root"`
			URL     string `json:"url"`
			License string `json:"license"`
			Contact string `json:"contact"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		license, contact, err := normalizeTerms(body.License, body.Contact)
		if err != nil {
			if !writeTermsError(w, err) {
				writeError(w, http.StatusUnprocessableEntity, err)
			}
			return
		}
		draft := store.App{
			Name:    body.Name,
			Kind:    body.Kind,
			Root:    body.Root,
			URL:     body.URL,
			License: license,
			Contact: contact,
		}
		if err := validateApp(draft); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.CreateApp(r.Context(), draft)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusCreated, app)
	})
	// appID parses the {id} path value. A malformed id names no app, which is a
	// 404 rather than a 400: there is nothing to fix in the request either way.
	appID := func(w http.ResponseWriter, r *http.Request) (int64, bool) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusNotFound, errUnknownApp)
			return 0, false
		}
		return id, true
	}
	mux.HandleFunc("PATCH /api/apps/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := appID(w, r)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var patch store.AppPatch
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// The licence and contact are written verbatim into plain ASCII files an
		// agent reads, so they are folded to ASCII here, once, wherever the terms
		// are saved from.
		if patch.License != nil || patch.Contact != nil {
			license, contact := "", ""
			if patch.License != nil {
				license = *patch.License
			}
			if patch.Contact != nil {
				contact = *patch.Contact
			}
			license, contact, err := normalizeTerms(license, contact)
			if err != nil {
				if !writeTermsError(w, err) {
					writeError(w, http.StatusUnprocessableEntity, err)
				}
				return
			}
			if patch.License != nil {
				patch.License = &license
			}
			if patch.Contact != nil {
				patch.Contact = &contact
			}
		}
		current, err := st.GetApp(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		merged := current
		if patch.Name != nil {
			merged.Name = *patch.Name
		}
		if patch.Kind != nil {
			merged.Kind = *patch.Kind
		}
		if patch.Root != nil {
			merged.Root = *patch.Root
		}
		if patch.URL != nil {
			merged.URL = *patch.URL
		}
		if err := validateApp(merged); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.UpdateApp(r.Context(), id, patch)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, app)
	})
	mux.HandleFunc("DELETE /api/apps/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, ok := appID(w, r)
		if !ok {
			return
		}
		if err := st.DeleteApp(r.Context(), id); err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		// A credential for a deleted app is a secret with no owner: drop it, and
		// do not fail the delete if the vault refuses.
		if auth != nil {
			if err := auth.vault.DropApp(r.Context(), id); err != nil && !errors.Is(err, vault.ErrNotFound) {
				log.Printf("vantage: could not drop the session for app %d: %v", id, err)
			}
		}
		// 204: the app and its findings are gone, so there is nothing to return.
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		events.ServeSSE(w, r, bus)
	})

	// ---- Settings ----
	// One install, one AI configuration. The row lives in the store so a scan and
	// the settings screen cannot disagree; with no row the SENTINEL_AI_* env the
	// app has always used stays in charge, which is why existing demos keep
	// working untouched.

	// loadAISettings is the single decision point: stored row, else environment.
	loadAISettings := func(ctx context.Context) (store.AISettings, error) {
		stored, found, err := st.LoadAISettings(ctx)
		if err != nil {
			return store.AISettings{}, err
		}
		return resolveAISettings(stored, found), nil
	}

	// renderSettings is the GET and PUT body. It reloads instead of echoing the
	// request so the UI always sees what the store now holds, including a key
	// that was kept rather than replaced.
	renderSettings := func(ctx context.Context) (settingsResponse, error) {
		set, err := loadAISettings(ctx)
		if err != nil {
			return settingsResponse{}, err
		}
		return settingsResponse{AI: viewOfSettings(set), Ollama: probeOllama(ctx)}, nil
	}

	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		view, err := renderSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})

	mux.HandleFunc("PUT /api/settings", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var body settingsRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		current, err := loadAISettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		next, err := validatedSettings(current, body.AI)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := st.SaveAISettings(r.Context(), next); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		view, err := renderSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})

	// ---- Overclock ----
	// Activation is checked here, with the public key compiled into this build
	// and the local clock. There is no network call, ever: the app has to keep
	// working with the laptop offline, which is most of why a licence is a
	// signature instead of a server check.

	// licenseStatus reads what the license row says and describes it at now.
	// Free is the absence of a row, not an error.
	licenseStatus := func(ctx context.Context, now time.Time) (overclock.Status, error) {
		return licenseStatusFor(ctx, st, now)
	}

	mux.HandleFunc("GET /api/license", func(w http.ResponseWriter, r *http.Request) {
		status, err := licenseStatus(r.Context(), time.Now())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, status)
	})

	mux.HandleFunc("POST /api/license", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		token := strings.TrimSpace(body.Token)
		if token == "" {
			writeError(w, http.StatusBadRequest, errors.New("token is required"))
			return
		}
		now := time.Now()
		claims, err := overclock.Verify(licenseKey, token, now)
		if err != nil {
			// 422: the request is well formed, the licence is not acceptable.
			// reason is a stable word (expired/signature/malformed/plan) so the
			// activation screen never has to parse the prose.
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
				"error":  err.Error(),
				"reason": licenseReason(err),
			})
			return
		}
		// One licence per install: SaveLicense replaces the old row, so pasting
		// a new key is reactivation and not a second licence.
		if err := st.SaveLicense(r.Context(), token, claims); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, overclock.Describe(claims, now))
	})

	mux.HandleFunc("DELETE /api/license", func(w http.ResponseWriter, r *http.Request) {
		if err := st.ClearLicense(r.Context()); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, overclock.Describe(overclock.Claims{Plan: overclock.PlanFree}, time.Now()))
	})

	// appByID resolves the app a Dragnet request names. Every Dragnet route
	// starts here so an unknown app is one 404, not five different messages.
	appByID := func(w http.ResponseWriter, r *http.Request, id int64) (store.App, bool) {
		app, err := st.GetApp(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return store.App{}, false
		}
		return app, true
	}

	// ---- Perimeter ----
	// Every target-aware route first; the old catch-all proxy stays last for
	// paths written before the target table existed.
	registerPerimeterRoutes(mux, st, bridge, appByID, writeJSON, writeError)
	mux.Handle("/api/perimeter/", perimeterProxy())

	// ---- Posture ----
	// One answer from what every feature already recorded: the exposure a Red
	// Team run proved, the leaks Dragnet found, the defenses that fired. It reads
	// the store and never probes, so it is safe on page load.
	registerPostureRoutes(mux, st, appByID, writeJSON, writeError, bridge.gatewayCounts)

	// ---- Vantage ----
	// The attack simulation is its own section: it shares the app list, the
	// store and the AI settings, and none of the routes above.
	auth.register(mux, appByID, nil)
	newVantageAPI(st, bus, loadAISettings, auth).register(mux, appByID)

	// ---- Witness ----
	// A snapshot is hashes + a digest + two external proofs. Nothing about the
	// user's code leaves the machine.

	// witnessView is the timeline row; the full bundle stays in the store.
	type witnessView struct {
		ID            int64  `json:"id"`
		Digest        string `json:"digest"`
		ContentDigest string `json:"contentDigest"`
		Created       string `json:"created"`
		SubjectName   string `json:"subjectName"`
		Kind          string `json:"kind"`
		FileCount     int    `json:"fileCount"`
		TSA           bool   `json:"tsa"`
		Rekor         bool   `json:"rekor"`
		// What the timestamp actually says, and which trust set proved it. The
		// screen must show this rather than the bundle's own Created field,
		// which is a claim the owner writes.
		TSAURL     string `json:"tsaUrl,omitempty"`
		TSAGenTime string `json:"tsaGenTime,omitempty"`
		TSAAnchor  string `json:"tsaAnchor,omitempty"`
		// Notes are what the snapshot left out; CanariesMissing are claims the
		// bundle names but the files did not contain. CanaryChecks carries the
		// file:line for the marks that were found.
		Notes           []string              `json:"notes,omitempty"`
		CanariesMissing []string              `json:"canariesMissing,omitempty"`
		CanaryChecks    []witness.CanaryCheck `json:"canaryChecks,omitempty"`
		Legacy          bool                  `json:"legacy,omitempty"`
		DigestAlg       string                `json:"digestAlg,omitempty"`
		RekorUUID       string                `json:"rekorUuid,omitempty"`
		RekorIndex      int64                 `json:"rekorIndex,omitempty"`
		Warnings        []string              `json:"warnings,omitempty"`
	}

	viewOf := func(id int64, b witness.Bundle, warnings []string) witnessView {
		v := witnessView{
			ID:            id,
			Digest:        b.Digest,
			ContentDigest: witness.SubjectDigest(b.Subject),
			Created:       b.Created,
			SubjectName:   b.Subject.Name,
			Kind:          b.Subject.Kind,
			FileCount:     len(b.Subject.Files),
			TSA:           b.TSA != nil,
			Rekor:         b.Rekor != nil,
			Notes:         b.Notes,
			CanaryChecks:  b.CanaryChecks,
			Legacy:        b.DigestAlg == "",
			DigestAlg:     b.DigestAlg,
			Warnings:      warnings,
		}
		if b.TSA != nil {
			v.TSAURL, v.TSAAnchor = b.TSA.URL, b.TSA.Anchor
			if at, ok := witness.AttestedTime(b); ok {
				v.TSAGenTime = at
			}
		}
		if b.Rekor != nil {
			v.RekorUUID, v.RekorIndex = b.Rekor.UUID, b.Rekor.LogIndex
		}
		for _, c := range b.CanaryChecks {
			if !c.Found {
				v.CanariesMissing = append(v.CanariesMissing, c.Value)
			}
		}
		return v
	}

	// newestWitness returns the most recently stored bundle for an app. It is
	// only used to decide whether a background snapshot would repeat content.
	newestWitness := func(ctx context.Context, appID int64) (witness.Bundle, bool) {
		records, err := st.ListWitness(ctx, appID)
		if err != nil || len(records) == 0 {
			return witness.Bundle{}, false
		}
		var b witness.Bundle
		if err := json.Unmarshal(records[0].Bundle, &b); err != nil {
			return witness.Bundle{}, false
		}
		return b, true
	}

	// takeWitness snapshots the app and asks for both proofs. A failing proof is
	// a warning, not a failure: an offline machine must still produce a bundle
	// that says what it has rather than refusing to witness anything.
	//
	// dedupe is for the background snapshot after a scan: when the content is
	// identical to the newest record there is nothing new to prove, so it skips
	// the timestamp/log calls and the row. A manual record always creates one.
	takeWitness := func(ctx context.Context, app store.App, dedupe bool) (witness.Bundle, []string, bool, error) {
		// Existing marks only. Witness must not mint a protection set as a side
		// effect: unplanted marks are noise, and a URL page cannot carry a
		// planted source mark at all.
		cans, err := tripwire.List(ctx, st, app.ID)
		if err != nil {
			return witness.Bundle{}, nil, false, err
		}
		values := tripwire.Values(cans)

		var (
			subj   witness.Subject
			notes  []string
			checks []witness.CanaryCheck
		)
		// Match Dragnet's target choice: a web app is scanned at its URL, a
		// desktop app at its folder. When both exist, the snapshot must describe
		// the same thing the scan read, not a different one.
		useURL := app.Kind == "web" && strings.TrimSpace(app.URL) != ""
		if useURL {
			subj, err = witness.SnapshotURL(ctx, app.URL)
			// No checks: the page was not searched for marks, so claiming any
			// were "not found" would be a fact the snapshot does not have.
		} else if strings.TrimSpace(app.Root) != "" {
			subj, notes, checks, err = witness.SnapshotFolderChecked(ctx, app.Root, witness.DefaultSnapshotLimits(), values)
		} else if strings.TrimSpace(app.URL) != "" {
			subj, err = witness.SnapshotURL(ctx, app.URL)
		} else {
			return witness.Bundle{}, nil, false, errAppNoURL
		}
		if err != nil {
			return witness.Bundle{}, nil, false, err
		}
		b, err := witness.NewWith(subj, values, checks, notes, time.Now())
		if err != nil {
			return witness.Bundle{}, nil, false, err
		}
		if dedupe {
			// The proof digest covers the recording time, so it cannot group
			// identical content. The content fingerprint can. Only a complete
			// newest proof suppresses a repeat: an incomplete one must get
			// another chance to acquire its missing half.
			if latest, ok := newestWitness(ctx, app.ID); ok &&
				latest.TSA != nil && latest.Rekor != nil &&
				witness.SubjectDigest(latest.Subject) == witness.SubjectDigest(b.Subject) {
				return b, nil, true, nil
			}
		}
		var warnings []string
		if tsa, err := witness.Stamp(ctx, b); err != nil {
			warnings = append(warnings, "timestamp authority: "+err.Error())
		} else {
			b.TSA = &tsa
		}
		if rk, err := witness.Publish(ctx, b); err != nil {
			warnings = append(warnings, "transparency log: "+err.Error())
		} else {
			b.Rekor = &rk
		}
		return b, warnings, false, nil
	}

	saveWitness := func(ctx context.Context, appID int64, b witness.Bundle, warnings []string) (witnessView, error) {
		body, err := json.MarshalIndent(b, "", "  ")
		if err != nil {
			return witnessView{}, err
		}
		id, err := st.SaveWitness(ctx, appID, b.Digest, body)
		if err != nil {
			return witnessView{}, err
		}
		return viewOf(id, b, warnings), nil
	}

	mux.HandleFunc("POST /api/dragnet/scan", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID   int64 `json:"appId"`
			AI      bool  `json:"ai"`
			Consent bool  `json:"consent"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		set, err := loadAISettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), scanTimeout)
		defer cancel()
		rep, err := scanApp(ctx, target, scanOptions(body.AI, body.Consent, set))
		if err != nil {
			writeScanError(w, err)
			return
		}

		// A dismissed finding stays out: drop it before the report is stored, so the
		// stored report, its score and every later read agree.
		dismissed, err := st.DismissedSet(r.Context(), target.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		rep = dragnet.ApplyDismissals(rep, dismissed)

		// Persist before answering: the report the UI renders is the one the
		// next request reads back, and it survives a restart.
		if err := st.SaveReport(r.Context(), target.ID, rep); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		// The atoms are what verify_fix searches the built output for; they are
		// stored with the findings they came from, so they follow the report.
		if err := st.SaveAtoms(r.Context(), target.ID, rep); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		// Findings are persisted by SaveReport in the same transaction as the
		// report; a second writer here made findings.created drift from
		// reports.scanned_at and turned a NULL line into 0.

		// The shell watches this stream; a scan is a score event. Risk is the
		// exposure (lower is better). A scan that measured nothing publishes no
		// event: the stream carries a float, so it cannot say "not measured".
		if rep.Exposure != nil {
			bus.Publish(events.Event{
				TS:      time.Now().UTC(),
				Session: "dragnet",
				Kind:    events.KindScore,
				Path:    target.URL,
				Risk:    float64(*rep.Exposure) / 100,
				Reason:  fmt.Sprintf("dragnet: %s exposure %d/100 with %d findings", target.Name, *rep.Exposure, len(rep.Findings)),
			})
		}

		writeJSON(w, http.StatusOK, rep)

		// Auto-snapshot after a scan, in the background: the timestamp and log
		// take seconds, and a scan should not wait for a proof. Identical
		// content is skipped, so repeated scans do not flood the timeline. A
		// failure is logged; the screen reports a missing half honestly.
		go func(app store.App) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			b, warnings, skipped, err := takeWitness(ctx, app, true)
			if err != nil {
				log.Printf("witness: auto-snapshot for %s failed: %v", app.Name, err)
				return
			}
			if skipped {
				log.Printf("witness: auto-snapshot for %s skipped; content unchanged", app.Name)
				return
			}
			view, err := saveWitness(ctx, app.ID, b, warnings)
			if err != nil {
				log.Printf("witness: saving auto-snapshot for %s failed: %v", app.Name, err)
				return
			}
			bus.Publish(events.Event{
				TS:      time.Now().UTC(),
				Session: "witness",
				Kind:    events.KindScore,
				Path:    app.Root,
				Reason:  fmt.Sprintf("witness: auto-snapshot %d for %s (%s)", view.ID, app.Name, view.Digest[:12]),
			})
		}(target)
	})

	mux.HandleFunc("GET /api/ai/status", func(w http.ResponseWriter, r *http.Request) {
		set, err := loadAISettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		p, configured := providerFromSettings(set)
		if !configured {
			// Nothing usable yet: name the client that is missing a key rather
			// than an empty provider, so the AI screen can say what to fill in.
			p = dragnet.ProviderFromEnv()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": configured,
			"local":      p.Local,
			"provider":   p.Name,
			"model":      p.Model,
		})
	})

	// Consent runs the real scan with no provider attached, so the preview comes
	// from the same bodies a scan prepares and nothing can leave the machine. The
	// stored report is left alone: this answers "what would you send?", it is not
	// a scan, and overwriting the last report would erase findings the UI shows.
	mux.HandleFunc("POST /api/dragnet/consent", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}

		// Local comes from the same provider decision a scan would make, so the UI
		// can skip a preview exactly when a real scan would not need one.
		set, err := loadAISettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		p, usable := providerFromSettings(set)
		if !usable {
			// Nothing can run triage, so there is nothing to approve: the scan
			// would be rules-only and a dialog would ask for consent to nothing.
			writeError(w, http.StatusConflict, errNoProvider)
			return
		}
		local := p.Local
		var preview dragnet.Consent
		opts := dragnet.Options{
			Local: local,
			Collect: func(c dragnet.Consent) {
				preview.Chunks = append(preview.Chunks, c.Chunks...)
				preview.Redactions += c.Redactions
			},
		}

		ctx, cancel := context.WithTimeout(r.Context(), scanTimeout)
		defer cancel()
		if _, err := scanApp(ctx, target, opts); err != nil {
			writeScanError(w, err)
			return
		}

		// Bodies are prepared one at a time, each numbering from 0; the preview
		// reads as one list, so renumber in the order the scan collected them.
		chunks := make([]dragnet.ConsentChunk, len(preview.Chunks))
		for i, c := range preview.Chunks {
			c.Index = i
			chunks[i] = c
		}
		writeJSON(w, http.StatusOK, consentPreview{
			Chunks:      chunks,
			Redactions:  preview.Redactions,
			Local:       local,
			ChunksTotal: len(chunks),
		})
	})

	mux.HandleFunc("GET /api/dragnet/report", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		rep, ok, err := st.LoadReport(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if !ok {
			// After a restart the cache is empty but the scan is not: rebuild the
			// report from the stored findings.
			findings, err := st.ListFindings(r.Context(), id)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			if len(findings) == 0 {
				writeError(w, http.StatusNotFound, errors.New("no scan for this app yet"))
				return
			}
			rep = dragnet.Assess(dragnet.Report{Findings: findings})
			writeJSON(w, http.StatusOK, rep)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})

	// Fix preview and apply share this lookup: a fix always belongs to a finding
	// from the last scan of a folder app, never to a hand-typed id.
	fixTarget := func(w http.ResponseWriter, r *http.Request) (store.App, dragnet.Finding, bool, error) {
		var body struct {
			AppID     int64  `json:"appId"`
			FindingID string `json:"findingId"`
			Branch    bool   `json:"branch"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			return store.App{}, dragnet.Finding{}, false, err
		}
		apps, err := st.ListApps(r.Context())
		if err != nil {
			return store.App{}, dragnet.Finding{}, false, err
		}
		for _, a := range apps {
			if a.ID != body.AppID {
				continue
			}
			// A web app may also keep its source folder; what matters for a patch
			// is the folder, not the kind.
			if strings.TrimSpace(a.Root) == "" {
				return a, dragnet.Finding{}, body.Branch, errors.New("this app has no source folder, so there is nothing to patch")
			}
			rep, ok, err := st.LoadReport(r.Context(), a.ID)
			if err != nil {
				return store.App{}, dragnet.Finding{}, body.Branch, err
			}
			if !ok {
				return a, dragnet.Finding{}, body.Branch, errors.New("scan the app before fixing it")
			}
			// A scan of the live URL names assets on someone else's server, so
			// it has no files to patch. Say that, instead of "no automatic fix".
			if rep.Kind != "folder" {
				return a, dragnet.Finding{}, body.Branch, errors.New("this app's last Dragnet scan read its live URL, so there are no files to patch; scan its source folder to get patches (Vantage's own fixes use the folder already)")
			}
			for _, f := range rep.Findings {
				if f.ID == body.FindingID {
					if !f.Autofix {
						return a, f, body.Branch, errors.New("this finding has no automatic fix")
					}
					return a, f, body.Branch, nil
				}
			}
			return a, dragnet.Finding{}, body.Branch, errors.New("unknown finding")
		}
		return store.App{}, dragnet.Finding{}, body.Branch, errors.New("unknown app")
	}

	mux.HandleFunc("POST /api/dragnet/fix/preview", func(w http.ResponseWriter, r *http.Request) {
		app, finding, _, err := fixTarget(w, r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		rep, _, err := st.LoadReport(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		fixes, err := dragnet.Suggest(app.Root, rep)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		for _, fx := range fixes {
			if fx.FindingID == finding.ID {
				writeJSON(w, http.StatusOK, fx)
				return
			}
		}
		writeError(w, http.StatusNotFound, errors.New("no patch available for this finding"))
	})

	mux.HandleFunc("POST /api/dragnet/fix/apply", func(w http.ResponseWriter, r *http.Request) {
		app, finding, branch, err := fixTarget(w, r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		rep, _, err := st.LoadReport(r.Context(), app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		fixes, err := dragnet.Suggest(app.Root, rep)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		for _, fx := range fixes {
			if fx.FindingID != finding.ID {
				continue
			}
			if branch {
				branch, from, err := dragnet.ApplyOnBranch(app.Root, fx)
				if err != nil {
					writeError(w, http.StatusConflict, err)
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"applied": true, "path": fx.Path, "branch": branch, "from": from,
				})
				return
			}
			if err := dragnet.Apply(app.Root, fx); err != nil {
				writeError(w, http.StatusConflict, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"applied": true, "path": fx.Path})
			return
		}
		writeError(w, http.StatusNotFound, errors.New("no patch available for this finding"))
	})
	registerAgentRoutes(mux, st, bridge)
	registerFortifyRoutes(mux, st, loadAISettings)
	registerDismissRoutes(mux, st)
	registerApplyAllRoute(mux, st)
	registerFixPlanRoute(mux, st)
	registerRotationRoutes(mux, st)
	registerHistoryRoutes(mux, st)
	mux.HandleFunc("POST /api/witness/snapshot", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		b, warnings, _, err := takeWitness(ctx, target, false)
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		view, err := saveWitness(r.Context(), target.ID, b, warnings)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		bus.Publish(events.Event{
			TS:      time.Now().UTC(),
			Session: "witness",
			Kind:    events.KindScore,
			Path:    target.URL,
			Reason:  fmt.Sprintf("witness: snapshot %d for %s (%s)", view.ID, target.Name, view.Digest[:12]),
		})
		writeJSON(w, http.StatusOK, view)
	})

	mux.HandleFunc("GET /api/witness/bundles", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		records, err := st.ListWitness(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		views := make([]witnessView, 0, len(records))
		for _, rec := range records {
			var b witness.Bundle
			if err := json.Unmarshal(rec.Bundle, &b); err != nil {
				continue // a bundle we cannot parse cannot be shown either
			}
			views = append(views, viewOf(rec.ID, b, nil))
		}
		writeJSON(w, http.StatusOK, views)
	})

	// witnessRecord finds one stored bundle for an app.
	witnessRecord := func(r *http.Request, appID, bundleID int64) (witness.Bundle, store.WitnessRecord, error) {
		records, err := st.ListWitness(r.Context(), appID)
		if err != nil {
			return witness.Bundle{}, store.WitnessRecord{}, err
		}
		for _, rec := range records {
			if rec.ID != bundleID {
				continue
			}
			var b witness.Bundle
			if err := json.Unmarshal(rec.Bundle, &b); err != nil {
				return witness.Bundle{}, rec, err
			}
			return b, rec, nil
		}
		return witness.Bundle{}, store.WitnessRecord{}, errors.New("unknown snapshot")
	}

	mux.HandleFunc("GET /api/witness/bundle", func(w http.ResponseWriter, r *http.Request) {
		appID, err1 := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		bundleID, err2 := strconv.ParseInt(r.URL.Query().Get("bundleId"), 10, 64)
		if err1 != nil || err2 != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId and bundleId are required"))
			return
		}
		b, _, err := witnessRecord(r, appID, bundleID)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, b)
	})

	mux.HandleFunc("POST /api/witness/verify", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID    int64 `json:"appId"`
			BundleID int64 `json:"bundleId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		b, _, err := witnessRecord(r, body.AppID, body.BundleID)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()

		// The proof half never depends on the app still being there. Check it
		// first, so a moved folder or an offline URL can still be shown as a
		// valid historical record.
		res := witness.VerifyBundle(ctx, b)

		// The subject half is a separate question. Its absence or failure is a
		// fact about today, not a broken proof.
		var current witness.Subject
		switch {
		case b.Subject.Kind == "url" && strings.TrimSpace(target.URL) == "":
			res.SubjectError = "this app has no URL to compare against"
		case b.Subject.Kind != "url" && strings.TrimSpace(target.Root) == "":
			res.SubjectError = "this app has no folder to compare against"
		case b.Subject.Kind == "url":
			current, err = witness.SnapshotURL(ctx, target.URL)
		default:
			current, err = witness.SnapshotFolder(ctx, target.Root)
		}
		if res.SubjectError == "" {
			if err != nil {
				res.SubjectError = err.Error()
			} else {
				res.SubjectChecked = true
				res.MatchesCurrent, res.Changed = witness.CompareSubject(b, current)
			}
		}
		writeJSON(w, http.StatusOK, res)
	})

	// ---- Evidence ----
	// One pack answers "who copied us": Tripwire's marks, Perimeter's ledger, and
	// a witness bundle, signed and zipped so it verifies on a machine that has
	// never run Sentinel. Nothing here invents a fact: a session is named only
	// when a mark or key order in the suspect's own bytes ties it to that session.
	evidenceDir := evidence.DefaultDir()

	// evidenceInputs assembles the three inputs every pack needs. A missing
	// piece is a warning the pack carries, never a failure: an app with no
	// canaries still has a copy worth documenting.
	evidenceInputs := func(ctx context.Context, app store.App, bundleID int64) (evidence.Options, []string, error) {
		cans, err := tripwire.ListForDecode(ctx, st, app.ID)
		if err != nil {
			return evidence.Options{}, nil, err
		}
		var warnings []string
		var bundleJSON []byte
		records, err := st.ListWitness(ctx, app.ID)
		if err != nil {
			return evidence.Options{}, nil, err
		}
		switch {
		case len(records) == 0:
			warnings = append(warnings, "no witness bundle exists yet: take one before publishing, or this pack cannot prove the marks predate the copy")
		case bundleID != 0:
			found := false
			for _, rec := range records {
				if rec.ID == bundleID {
					bundleJSON, found = []byte(rec.Bundle), true
					break
				}
			}
			if !found {
				return evidence.Options{}, nil, fmt.Errorf("bundle %d does not belong to this app", bundleID)
			}
		default:
			bundleJSON = []byte(records[0].Bundle)
		}
		return evidence.Options{
			App:          app,
			Canaries:     tripwire.Values(cans),
			LedgerPath:   tripwire.LedgerPath(),
			LedgerPaths:  tripwire.LedgerPaths(),
			BundleJSON:   bundleJSON,
			SessionsFrom: func(ids []string) (map[string]store.Attribution, error) { return st.AttributionByID(ctx, ids) },
		}, warnings, nil
	}

	type evidenceView struct {
		ID       string                `json:"id"`
		Manifest evidence.Manifest     `json:"manifest"`
		Verify   evidence.VerifyResult `json:"verify"`
		Warnings []string              `json:"warnings,omitempty"`
	}

	mux.HandleFunc("POST /api/witness/evidence", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID    int64 `json:"appId"`
			BundleID int64 `json:"bundleId"`
			Suspect  struct {
				Root string `json:"root"`
				URL  string `json:"url"`
				Text string `json:"text"`
			} `json:"suspect"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}
		opts, warnings, err := evidenceInputs(r.Context(), target, body.BundleID)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}

		var pack evidence.Pack
		switch {
		case strings.TrimSpace(body.Suspect.Root) != "":
			opts.Suspect = evidence.Suspect{Root: strings.TrimSpace(body.Suspect.Root)}
			pack, err = evidence.Build(opts)
		case strings.TrimSpace(body.Suspect.URL) != "":
			opts.Suspect = evidence.Suspect{URL: strings.TrimSpace(body.Suspect.URL)}
			pack, err = evidence.Build(opts)
		case strings.TrimSpace(body.Suspect.Text) != "":
			opts.Suspect = evidence.Suspect{Text: true}
			pack, err = evidence.BuildText(opts, []byte(body.Suspect.Text))
		default:
			writeError(w, http.StatusBadRequest, errors.New("give a suspect: root, url, or text"))
			return
		}
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}

		id, err := evidence.Save(evidenceDir, pack)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		view, err := evidence.Verify(pack.Zip)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusCreated, evidenceView{ID: id, Manifest: pack.Manifest, Verify: view, Warnings: append(warnings, pack.Manifest.Warnings...)})
	})

	mux.HandleFunc("GET /api/witness/evidence/list", func(w http.ResponseWriter, r *http.Request) {
		var appID int64
		if v := r.URL.Query().Get("appId"); v != "" {
			if _, err := fmt.Sscanf(v, "%d", &appID); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
		}
		packs, err := evidence.List(evidenceDir, appID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, packs)
	})

	mux.HandleFunc("GET /api/witness/evidence", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		zipBytes, err := evidence.Load(evidenceDir, id)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.zip"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(zipBytes)))
		_, _ = w.Write(zipBytes)
	})

	mux.HandleFunc("POST /api/witness/evidence/verify", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		zipBytes, err := evidence.Load(evidenceDir, body.ID)
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		res, err := evidence.Verify(zipBytes)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// ---- Maze ----
	// A draft is linted, approved (signed), saved where Perimeter can load it,
	// and then it is Perimeter's job to decide who sees it. The Vantage core
	// never serves decoys to a browser: that would be the wrong door.
	var (
		mazeMu       sync.Mutex
		mazeDrafts   = map[int64]maze.Bundle{}
		mazeApproved = map[int64]maze.Bundle{}
	)

	// The status read answers whether the published bundle is what Perimeter
	// serves, whether the repo leaks a trap, and what real readers did. The MCP
	// maze_status tool calls this same route.
	mazeStatusRoute := &mazeStatusAPI{st: st, bridge: bridge, appByID: appByID, writeErr: writeError}
	mux.HandleFunc("GET /api/maze/status", mazeStatusRoute.handleStatus)

	const mazeLicense = "All rights reserved. Copyright the app owner. Cloning this application, or using it to train a model, is not permitted."

	// mazeRoutes grounds decoys in the app's real route table: the endpoint map
	// Dragnet found, plus the root page. Without a scan there is nothing honest
	// to build on, so the caller gets a small generic set.
	mazeRoutes := func(rep dragnet.Report) []maze.Route {
		seen := map[string]bool{}
		var out []maze.Route
		for _, f := range rep.Findings {
			if f.Category != dragnet.CatEndpoints {
				continue
			}
			for _, part := range strings.Split(f.Evidence, ",") {
				path := strings.TrimSpace(part)
				if i := strings.Index(path, " (+"); i > 0 {
					path = path[:i]
				}
				if !strings.HasPrefix(path, "/") || seen[path] || strings.Contains(path, "…") {
					continue
				}
				seen[path] = true
				out = append(out, maze.Route{Method: "GET", Path: path, Kind: maze.RouteAPI})
			}
		}
		if len(out) == 0 {
			out = append(out, maze.Route{Method: "GET", Path: "/api", Kind: maze.RouteAPI})
		}
		if !seen["/"] {
			out = append(out, maze.Route{Method: "GET", Path: "/", Kind: maze.RoutePage})
		}
		return out
	}

	mux.HandleFunc("POST /api/maze/draft", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}

		rep, _, err := st.LoadReport(r.Context(), target.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()

		routes := mazeRoutes(rep)
		// Decoys carry Tripwire's marks, never invented ones: a value served
		// here has to be one Witness recorded and Nightscope can search for.
		// Maze needs at least three (an endpoint, a page, a row).
		cans, err := tripwire.Ensure(r.Context(), st, target, 3)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		canaries := tripwire.ForMaze(cans)

		// Draft produces decoys; Build assembles the whole bundle (honest files,
		// rotation, version). Keeping them separate is the package's design, so
		// the caller must not forget the second step.
		var decoys []maze.Decoy
		draftProblems := []maze.Problem{}
		// Drafting uses the same settings a scan would: a provider chosen in the
		// settings screen must not be silently ignored here.
		set, err := loadAISettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if p, ok := providerFromSettings(set); ok {
			b, err := maze.Draft(ctx, ai.New(p), target.Name, routes, canaries)
			if err != nil {
				decoys = maze.DraftFromTemplates(target.Name, routes, canaries).Decoys
				draftProblems = append(draftProblems, maze.Problem{
					Field: "ai", Rule: "templates", Severity: maze.SeverityWarn,
					Detail: mazeFallbackSentence(err),
					Raw:    err.Error(),
				})
			} else {
				decoys = b.Decoys
			}
		} else {
			decoys = maze.DraftFromTemplates(target.Name, routes, canaries).Decoys
		}
		contact := os.Getenv("SENTINEL_MAZE_CONTACT")
		if contact == "" {
			contact = maze.Contact
		}
		license := strings.TrimSpace(target.License)
		if license == "" {
			license = mazeLicense
		}
		who := strings.TrimSpace(target.Contact)
		if who == "" {
			who = contact
		}
		draft := maze.BuildWithHome(target.Name, routes, decoys, license, who, mazePublicHome(r.Context(), st, bridge, target), time.Now())

		problems := append(draftProblems, maze.Lint(draft)...)
		mazeMu.Lock()
		mazeDrafts[target.ID] = draft
		mazeMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"bundle": draft, "problems": problems})
	})

	mux.HandleFunc("POST /api/maze/approve", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}

		mazeMu.Lock()
		draft, has := mazeDrafts[target.ID]
		mazeMu.Unlock()
		if !has {
			writeError(w, http.StatusBadRequest, errors.New("generate a draft first"))
			return
		}

		key, err := maze.LoadOrCreateKey()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// ApproveChecked lints and refuses to sign; the enforcement lives in the
		// package so no caller (including this one) can forget it.
		approved, problems, err := maze.ApproveChecked(draft, key)
		if errors.Is(err, maze.ErrBlocked) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"approved": false,
				"problems": problems,
				"error":    "the draft has blocking problems and was not signed",
			})
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}

		// Save where Perimeter can load it; the path is stable per app.
		dir := filepath.Join(filepath.Dir(maze.KeyPath()), "maze")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		bundleName := bundleFileName(target.Name, target.ID)
		path := filepath.Join(dir, bundleName+".bundle.json")
		if err := maze.Save(path, approved); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// Perimeter verifies the signature before serving a decoy; it needs the
		// public half next to the bundle.
		pubPath := filepath.Join(dir, bundleName+".bundle.pub.pem")
		if err := os.WriteFile(pubPath, maze.PublicKeyPEM(key), 0o644); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		mazeMu.Lock()
		mazeApproved[target.ID] = approved
		mazeMu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"approved": true,
			"bundle":   approved,
			"problems": []maze.Problem{},
			"path":     path,
		})
	})

	mux.HandleFunc("GET /api/maze/bundle", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		mazeMu.Lock()
		b, ok := mazeApproved[id]
		mazeMu.Unlock()
		if !ok {
			// The approved map is in memory; the signed bundle is on disk. After a
			// restart the screen used to say "not approved" while Perimeter served
			// the file. Load and verify it, so both agree.
			apps, err := st.ListApps(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			var app store.App
			found := false
			for _, a := range apps {
				if a.ID == id {
					app, found = a, true
					break
				}
			}
			if !found {
				writeError(w, http.StatusNotFound, errors.New("unknown app"))
				return
			}
			dir := filepath.Join(filepath.Dir(maze.KeyPath()), "maze")
			fromDisk, err := maze.Load(filepath.Join(dir, bundleFileName(app.Name, app.ID)+".bundle.json"))
			if err != nil {
				writeError(w, http.StatusNotFound, errors.New("no approved maze bundle for this app"))
				return
			}
			if key, err := maze.LoadOrCreateKey(); err == nil {
				if verr := maze.VerifyBundle(fromDisk, key.Public().(ed25519.PublicKey)); verr != nil {
					writeError(w, http.StatusConflict, fmt.Errorf("stored bundle does not verify: %w", verr))
					return
				}
			}
			mazeMu.Lock()
			mazeApproved[id] = fromDisk
			mazeMu.Unlock()
			writeJSON(w, http.StatusOK, fromDisk)
			return
		}
		writeJSON(w, http.StatusOK, b)
	})

	// ---- Tripwire ----
	// Canaries, the source patch that plants them, and the decoder that reads
	// them back out of a clone. Everything here works on the app's own folder:
	// a URL app has no source, so its marks only travel on the wire.

	// tripwireApp resolves the app a Tripwire request names, with the folder a
	// patch needs. A URL app is refused here rather than confused with one. An
	// unknown id is its own 404 message, so the screen can tell a missing app
	// from a core build without the routes.
	tripwireApp := func(w http.ResponseWriter, r *http.Request, id int64, needRoot bool) (store.App, bool) {
		app, err := st.GetApp(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, errors.New("app not found"))
				return store.App{}, false
			}
			writeError(w, appErrorStatus(err), err)
			return store.App{}, false
		}
		if needRoot && strings.TrimSpace(app.Root) == "" {
			writeError(w, http.StatusConflict, tripwire.ErrNoSource)
			return store.App{}, false
		}
		return app, true
	}

	mux.HandleFunc("GET /api/tripwire/canaries", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		app, ok := tripwireApp(w, r, id, false)
		if !ok {
			return
		}
		cans, err := tripwire.List(r.Context(), st, app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, cans)
	})

	mux.HandleFunc("POST /api/tripwire/generate", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID      int64 `json:"appId"`
			Regenerate bool  `json:"regenerate"`
			// AI is the provider switch; absent means yes. A caller that wants the
			// template set on purpose (a machine with no model, a fast test) sends
			// false instead of relying on a provider being absent.
			AI *bool `json:"ai"`
			// Consent is this request's permission to call a hosted model, the same
			// rule Dragnet, Lineup and Carbon follow: a cloud provider runs only
			// with it and the install's preview setting. A local model needs none,
			// which is why the check lives inside the provider decision.
			Consent bool `json:"consent"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := tripwireApp(w, r, body.AppID, false)
		if !ok {
			return
		}
		// Generating again would invalidate every patch and witness bundle that
		// named the old marks, so a plain generate is a no-op when the app already
		// has a set: it answers the stored one, with the origin it was made with.
		if !body.Regenerate {
			cans, err := tripwire.List(r.Context(), st, app.ID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			if len(cans) > 0 {
				writeJSON(w, http.StatusOK, generateResponse(cans, ""))
				return
			}
		}
		// The provider is the one the settings screen chose, the same decision
		// Dragnet's triage and Maze's draft make; with none the templates answer.
		// A model that fails is never a failed route: its fallback set is saved and
		// the reason travels in aiError. A refused cloud call is the same kind of
		// answer, not a 409: the user still gets a usable set and a sentence saying
		// what to change.
		var client ai.Client
		aiError := ""
		if body.AI == nil || *body.AI {
			set, err := loadAISettings(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			if p, usable := providerFromSettings(set); usable {
				switch {
				case p.Local:
					client = ai.New(p)
				case body.Consent && set.ConsentPreview:
					client = ai.New(p)
				default:
					aiError = "cloud AI needs consent in Settings; this set came from templates"
				}
			}
		}
		// Every value this install ever made, across apps: the canary value column
		// is UNIQUE across the whole table and retired rows stay decodable, so a
		// regenerate that repeated any earlier value would fail to save. Handing
		// the generator the list is what makes a fresh set fresh.
		existing, err := st.AllCanaryValues(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), tripwireGenerateTimeout)
		defer cancel()
		cans, aiErr := tripwire.ProposeAvoiding(ctx, client, app, tripwire.DefaultCount, existing)
		reason := aiError
		if aiErr != nil {
			// A real failure replaces the refusal sentence: it is the newer fact.
			reason = aiErr.Error()
		}
		// The save is not part of the model's budget: a propose that ran out of
		// time still has a usable template set, and spending the expired context on
		// the write would lose it.
		if err := tripwire.SaveCanaries(r.Context(), st, app.ID, cans); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, generateResponse(cans, reason))
	})

	// POST /api/tripwire/check answers "do the marks actually ship": a source
	// search, a real build when the app has a folder, a live fetch when it is only
	// a URL. The build is project code and can take minutes, so the request's own
	// context is given the whole budget rather than a short one.
	mux.HandleFunc("POST /api/tripwire/check", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
			Build *bool `json:"build"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := tripwireApp(w, r, body.AppID, false)
		if !ok {
			return
		}
		cans, err := tripwire.List(r.Context(), st, app.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		build := body.Build == nil || *body.Build
		if strings.TrimSpace(app.Root) == "" {
			// Nothing to build: a URL app is checked on the wire, which Check does.
			build = false
		}
		ctx, cancel := context.WithTimeout(r.Context(), tripwireCheckTimeout)
		defer cancel()
		res, err := tripwire.Check(ctx, app, cans, build, nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// The statuses are stored so the Fortify plan and the next screen read the
		// same verdict instead of asking for another build. The request's own
		// context writes them: a build that used its whole budget still measured
		// something, and the expired budget must not throw the answer away.
		if err := tripwire.SaveCheck(r.Context(), st, app.ID, res); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/tripwire/patch/preview", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := tripwireApp(w, r, body.AppID, true)
		if !ok {
			return
		}
		cans, err := tripwire.Ensure(r.Context(), st, app, 1)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		patch, err := tripwire.Preview(app, cans)
		if err != nil {
			writeTripwireError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"diff": patch.Diff, "files": patch.Files, "hash": tripwire.DiffHash(patch.Diff),
		})
	})

	mux.HandleFunc("POST /api/tripwire/patch/apply", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID    int64  `json:"appId"`
			Branch   bool   `json:"branch"`
			DiffHash string `json:"diffHash"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := tripwireApp(w, r, body.AppID, true)
		if !ok {
			return
		}
		cans, err := tripwire.Ensure(r.Context(), st, app, 1)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// Apply writes only the diff the reviewer was shown. Rebuilding the patch
		// from the current folder and store must produce that same diff; if the
		// files moved or the canaries changed, refuse instead of writing a patch
		// nobody read.
		rebuilt, err := tripwire.Preview(app, cans)
		if err != nil {
			writeTripwireError(w, err)
			return
		}
		if body.DiffHash == "" || body.DiffHash != tripwire.DiffHash(rebuilt.Diff) {
			writeError(w, http.StatusConflict, tripwire.ErrStale)
			return
		}
		if body.Branch {
			patch, branch, from, err := tripwire.ApplyOnBranch(app, cans)
			if err != nil {
				writeTripwireError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"applied": true, "path": patch.Files[0], "branch": branch, "from": from,
			})
			return
		}
		patch, err := tripwire.Apply(app, cans)
		if err != nil {
			writeTripwireError(w, err)
			return
		}
		// The patch is written either way; whether the marks actually ship is the
		// question a reviewer has, and the v2 check answers it (and builds a
		// throwaway copy to do so).
		writeJSON(w, http.StatusOK, map[string]any{"applied": true, "path": patch.Files[0]})
	})

	mux.HandleFunc("POST /api/tripwire/decode", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64  `json:"appId"`
			Text  string `json:"text"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if strings.TrimSpace(body.Text) == "" {
			writeError(w, http.StatusBadRequest, errors.New("text is required"))
			return
		}
		// A path input is CLI-only: the UI pastes text, and a route that reads
		// the filesystem on a caller's say-so would be a different feature.
		var canaries []string
		if body.AppID != 0 {
			app, ok := tripwireApp(w, r, body.AppID, false)
			if !ok {
				return
			}
			// Retired marks still decode: a copy of an earlier capture must name
			// its session even after the app generated a new set.
			cans, err := tripwire.ListForDecode(r.Context(), st, app.ID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			canaries = tripwire.Values(cans)
		} else {
			all, err := st.AllCanaryValues(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			canaries = all
		}
		decoded, err := tripwire.DecodeLedgers(strings.NewReader(body.Text), canaries, tripwire.LedgerPaths())
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, decoded)
	})

	// ---- Lineup ----
	// A comparison captures both apps, decodes Tripwire, optionally asks the
	// vision judge, and stores the report with its screenshots. The routes below
	// only read what a run stored, so the screen and the export can never
	// disagree about what was found.

	// lineupReport loads and decodes one stored report, filling the id the
	// stored body does not carry.
	lineupReport := func(ctx context.Context, id int64) (lineup.Report, error) {
		body, err := st.LoadLineupReport(ctx, id)
		if err != nil {
			return lineup.Report{}, err
		}
		var rep lineup.Report
		if err := json.Unmarshal(body, &rep); err != nil {
			return lineup.Report{}, fmt.Errorf("lineup: stored report %d: %w", id, err)
		}
		rep.ID = id
		// A report stored before the run recorded its bundle still gets one named:
		// the proof is the app's newest, which is the one that existed when the
		// comparison was made.
		if rep.Witness == nil {
			rep.Witness = lineup.WitnessFor(ctx, st, rep.AppID)
		}
		return rep, nil
	}

	mux.HandleFunc("POST /api/lineup/run", func(w http.ResponseWriter, r *http.Request) {
		if err := entitlementCheck(r.Context(), st, overclock.FeatureLineup); err != nil {
			if !writeLocked(w, err) {
				writeError(w, http.StatusInternalServerError, err)
			}
			return
		}
		var body struct {
			AppID   int64 `json:"appId"`
			Suspect struct {
				URL  string `json:"url"`
				Root string `json:"root"`
			} `json:"suspect"`
			// OriginalURL is the original app's live address when it is a folder
			// app with no URL of its own.
			OriginalURL string `json:"originalUrl"`
			AI          bool   `json:"ai"`
			Consent     bool   `json:"consent"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if strings.TrimSpace(body.Suspect.URL) == "" && strings.TrimSpace(body.Suspect.Root) == "" {
			writeError(w, http.StatusBadRequest, errors.New("suspect needs a url or a root"))
			return
		}
		target, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}

		cans, err := tripwire.ListForDecode(r.Context(), st, target.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}

		opts := lineup.Options{
			App:         target,
			Suspect:     lineup.Suspect{URL: body.Suspect.URL, Root: body.Suspect.Root},
			OriginalURL: body.OriginalURL,
			Store:       st,
			Canaries:    tripwire.Values(cans),
			Ledger:      tripwire.LedgerPath(),
			Ledgers:     tripwire.LedgerPaths(),
		}
		if body.AI {
			set, err := loadAISettings(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			p, usable := providerFromSettings(set)
			if !usable {
				// Asked for the judge with nothing that can judge: the caller
				// would otherwise get a 200 carrying a stage-1-only report and
				// believe stage 2 ran and found nothing.
				writeError(w, http.StatusConflict, errNoProvider)
				return
			}
			// Same rule as Dragnet: a local model runs in place, a cloud one
			// needs this request's consent and the install's preview setting.
			if !p.Local && !(body.Consent && set.ConsentPreview) {
				writeError(w, http.StatusConflict, errNoConsent)
				return
			}
			opts.Client = ai.New(p)
			opts.Model = p.Model
		}

		ctx, cancel := context.WithTimeout(r.Context(), lineupTimeout)
		defer cancel()
		rep, err := lineup.Run(ctx, opts)
		if err != nil {
			writeLineupError(w, err)
			return
		}

		bus.Publish(events.Event{
			TS:      time.Now().UTC(),
			Session: "lineup",
			Kind:    events.KindScore,
			Path:    body.Suspect.URL,
			Risk:    rep.Verdict.Similarity,
			Reason: fmt.Sprintf("lineup: %s vs %s similarity %.2f, %d tripwire hit(s), copied=%t",
				target.Name, firstNonEmpty(body.Suspect.URL, body.Suspect.Root), rep.Verdict.Similarity, len(rep.Tripwire.Hits), rep.Verdict.Copied),
		})
		writeJSON(w, http.StatusOK, rep)
	})

	mux.HandleFunc("GET /api/lineup/reports", func(w http.ResponseWriter, r *http.Request) {
		appID, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		rows, err := st.ListLineupReports(r.Context(), appID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// The list carries the suspect and the numbers but not the screenshots,
		// so the screen can show every run without loading every report body.
		out := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			out = append(out, map[string]any{
				"id":         row.ID,
				"appId":      row.AppID,
				"suspect":    lineup.Suspect{URL: row.SuspectURL, Root: row.SuspectRoot},
				"created":    row.Created.UTC().Format(time.RFC3339),
				"similarity": row.Similarity,
				"hits":       row.Hits,
			})
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/lineup/report", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("id is required"))
			return
		}
		rep, err := lineupReport(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})

	mux.HandleFunc("GET /api/lineup/shot", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("id is required"))
			return
		}
		// The report must exist: a screenshot is served for a comparison this
		// install made, not for any number a caller guesses.
		if _, err := st.LoadLineupReport(r.Context(), id); err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		path, err := lineup.ShotPath(id, r.URL.Query().Get("name"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		f, err := os.Open(path)
		if err != nil {
			writeError(w, http.StatusNotFound, errors.New("no such screenshot"))
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "image/png")
		// The bytes are a screenshot this install captured, but a scanner that
		// sniffs them as HTML must not be able to make the browser run them.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		http.ServeContent(w, r, path, time.Time{}, f)
	})

	mux.HandleFunc("GET /api/lineup/export", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("id is required"))
			return
		}
		rep, err := lineupReport(r.Context(), id)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		pack, err := lineup.EvidencePack(r.Context(), rep, st)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("lineup-evidence-%d.zip", id)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pack)
	})

	// ---- Nightscope ----
	// The radar runs in Nucleus, not here: it sweeps on a schedule and one
	// scheduler is enough. The core reads the hits and runs from the shared
	// store (so the screen works with Nucleus down) and proxies only "run now"
	// and "test webhook", which need Nucleus' network.
	nucleusURL := func() *url.URL {
		raw := strings.TrimSpace(os.Getenv("SENTINEL_NUCLEUS_URL"))
		if raw == "" {
			raw = defaultNucleusURL
		}
		target, err := url.Parse(raw)
		if err != nil || target.Scheme == "" || target.Host == "" {
			target, _ = url.Parse(defaultNucleusURL)
		}
		return target
	}

	// nightscopeSettings is the stored configuration with defaults applied.
	nightscopeSettings := func(ctx context.Context) (nightscope.Settings, error) {
		return nightscope.LoadSettings(ctx, st)
	}

	mux.HandleFunc("GET /api/nightscope/hits", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		hits, err := st.ListNightscopeHits(r.Context(), id, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, hits)
	})

	mux.HandleFunc("GET /api/nightscope/runs", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("appId"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		runs, err := st.ListNightscopeRuns(r.Context(), id, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, runs)
	})

	// nightscopeStatus relays Nucleus' own view: which sources are enabled and
	// why not, plus each app's last run. The core could derive most of it, but
	// the answer must agree with the process that actually sweeps.
	mux.HandleFunc("GET /api/nightscope/status", func(w http.ResponseWriter, r *http.Request) {
		u := *nucleusURL()
		u.Path = "/nightscope/status"
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u.String(), nil)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			writeError(w, http.StatusBadGateway, fmt.Errorf("nucleus offline: %w", err))
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		if res.StatusCode != http.StatusOK {
			writeError(w, http.StatusBadGateway, errors.New(oneLineJSON(body)))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	mux.HandleFunc("POST /api/nightscope/run", func(w http.ResponseWriter, r *http.Request) {
		if err := nightscopeCheck(r.Context(), st, time.Now()); err != nil {
			if !writeLocked(w, err) {
				writeError(w, http.StatusInternalServerError, err)
			}
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if body.AppID == 0 {
			writeError(w, http.StatusBadRequest, errors.New("appId is required"))
			return
		}
		target, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}

		// The desktop app supervises a local Nucleus. If it crashed or was never
		// started, bring it up before spending a request on a dead port.
		if err := ensureNucleus(r.Context()); err != nil {
			writeError(w, http.StatusBadGateway, fmt.Errorf(
				"the radar service could not start: %w", err))
			return
		}
		u := *nucleusURL()
		u.Path = "/nightscope/run"
		payload, _ := json.Marshal(map[string]int64{"appId": body.AppID})
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, u.String(), bytes.NewReader(payload))
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		// The sweep itself is bounded in Nucleus; this only has to outlast a
		// slow source set, so it sits just above Nucleus' own limit.
		res, err := (&http.Client{Timeout: 6 * time.Minute}).Do(req)
		if err != nil {
			writeError(w, http.StatusBadGateway, fmt.Errorf("Nucleus is offline, so nothing was searched: %w", err))
			return
		}
		defer res.Body.Close()
		bodyBytes, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		if res.StatusCode != http.StatusOK {
			writeError(w, http.StatusBadGateway, errors.New(oneLineJSON(bodyBytes)))
			return
		}
		var result nightscope.RunResult
		if err := json.Unmarshal(bodyBytes, &result); err != nil {
			writeError(w, http.StatusBadGateway, fmt.Errorf("unreadable answer from Nucleus: %w", err))
			return
		}
		if len(result.Hits) > 0 {
			// A canary hit is a mark off this app, which is as close to a
			// confirmed copy as the radar gets; a lookalike is a lead. Risk says
			// which one the stream is reporting.
			risk := 0.5
			for _, h := range result.Hits {
				if h.Kind == nightscope.KindCanary {
					risk = 1
				}
			}
			bus.Publish(events.Event{
				TS:      time.Now().UTC(),
				Session: "nightscope",
				Kind:    events.KindScore,
				Path:    firstNonEmpty(result.Hits[0].URL),
				Risk:    risk,
				Reason:  fmt.Sprintf("nightscope: %s run %d found %d new hit(s)", target.Name, result.RunID, len(result.Hits)),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bodyBytes)
	})

	// saveNightscope writes every field the one row owns. Keeping it in one
	// place is what stops a settings save from dropping the trial or watch list.
	saveNightscope := func(ctx context.Context, set nightscope.Settings) error {
		return st.SaveNightscopeSettings(ctx, store.NightscopeSettings{
			WebhookURL:    set.WebhookURL,
			IgnoreRepos:   nightscope.JoinList(set.IgnoreRepos),
			WatchRepos:    nightscope.JoinList(set.WatchRepos),
			OwnListings:   nightscope.JoinList(set.OwnListings),
			Sources:       nightscope.JoinList(set.Enabled),
			IntervalHours: set.IntervalHours,
			TrialStarted:  set.TrialStarted,
		})
	}

	// nightscopeView is what GET/PUT /api/nightscope/settings answer. The
	// webhook and source tokens are credentials, so they are never returned:
	// the screen gets whether one is set and, for the webhook, its host.
	type nightscopeView struct {
		WebhookHost        string   `json:"webhookHost"`
		HasWebhook         bool     `json:"hasWebhook"`
		IgnoreRepos        []string `json:"ignoreRepos"`
		WatchRepos         []string `json:"watchRepos"`
		OwnListings        []string `json:"ownListings"`
		Sources            []string `json:"sources"`
		IntervalHours      int      `json:"intervalHours"`
		HasGitHubToken     bool     `json:"hasGitHubToken"`
		HasBraveKey        bool     `json:"hasBraveKey"`
		GitHubTokenFromEnv bool     `json:"githubTokenFromEnv"`
		BraveKeyFromEnv    bool     `json:"braveKeyFromEnv"`
		Entitled           bool     `json:"entitled"`
		TrialActive        bool     `json:"trialActive"`
		TrialAvailable     bool     `json:"trialAvailable"`
		TrialEndsAt        string   `json:"trialEndsAt,omitempty"`
		TrialDays          int      `json:"trialDays"`
		TrialDaysLeft      int      `json:"trialDaysLeft"`
	}
	renderNightscope := func(ctx context.Context, set nightscope.Settings) (nightscopeView, error) {
		_, credState, err := nightscope.LoadCredentials()
		if err != nil {
			return nightscopeView{}, err
		}
		now := time.Now()
		entitled, err := nightscopeEntitled(ctx, st, now)
		if err != nil {
			return nightscopeView{}, err
		}
		trialActive := nightscope.TrialActive(set.TrialStarted, now)
		view := nightscopeView{
			WebhookHost:        nightscope.MaskWebhookURL(set.WebhookURL),
			HasWebhook:         strings.TrimSpace(set.WebhookURL) != "",
			IgnoreRepos:        set.IgnoreRepos,
			WatchRepos:         set.WatchRepos,
			OwnListings:        set.OwnListings,
			Sources:            set.Enabled,
			IntervalHours:      set.IntervalHours,
			HasGitHubToken:     credState.HasGitHubToken,
			HasBraveKey:        credState.HasBraveKey,
			GitHubTokenFromEnv: credState.GitHubFromEnv,
			BraveKeyFromEnv:    credState.BraveFromEnv,
			Entitled:           entitled,
			TrialActive:        trialActive,
			TrialAvailable:     set.TrialStarted.IsZero() && !entitled,
			TrialDays:          nightscope.TrialDays,
			TrialDaysLeft:      nightscope.TrialDaysLeft(set.TrialStarted, now),
		}
		if !set.TrialStarted.IsZero() {
			view.TrialEndsAt = set.TrialStarted.Add(
				time.Duration(nightscope.TrialDays) * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
		return view, nil
	}

	mux.HandleFunc("GET /api/nightscope/settings", func(w http.ResponseWriter, r *http.Request) {
		set, err := nightscopeSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		view, err := renderNightscope(r.Context(), set)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})

	mux.HandleFunc("PUT /api/nightscope/settings", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var body struct {
			// WebhookURL and the source tokens are write-only: absent or empty
			// keeps the stored value, because the screen never has the old one
			// to send back. To clear one, send its clear flag.
			WebhookURL       string    `json:"webhookURL"`
			ClearWebhook     bool      `json:"clearWebhook"`
			IgnoreRepos      *[]string `json:"ignoreRepos"`
			WatchRepos       *[]string `json:"watchRepos"`
			OwnListings      *[]string `json:"ownListings"`
			Sources          *[]string `json:"sources"`
			IntervalHours    *int      `json:"intervalHours"`
			GitHubToken      string    `json:"githubToken"`
			ClearGitHubToken bool      `json:"clearGitHubToken"`
			BraveKey         string    `json:"braveKey"`
			ClearBraveKey    bool      `json:"clearBraveKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		current, err := nightscopeSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		next := nightscope.Settings{
			WebhookURL:    current.WebhookURL,
			IgnoreRepos:   current.IgnoreRepos,
			WatchRepos:    current.WatchRepos,
			OwnListings:   current.OwnListings,
			Enabled:       current.Enabled,
			IntervalHours: current.IntervalHours,
			TrialStarted:  current.TrialStarted,
		}
		switch {
		case body.ClearWebhook:
			next.WebhookURL = ""
		case strings.TrimSpace(body.WebhookURL) != "":
			if err := validWebhookURL(body.WebhookURL); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			next.WebhookURL = strings.TrimSpace(body.WebhookURL)
		}
		if body.IgnoreRepos != nil {
			for _, repo := range *body.IgnoreRepos {
				if err := validRepoName(repo); err != nil {
					writeError(w, http.StatusBadRequest, err)
					return
				}
			}
			next.IgnoreRepos = *body.IgnoreRepos
		}
		if body.WatchRepos != nil {
			for _, repo := range *body.WatchRepos {
				if err := validRepoName(repo); err != nil {
					writeError(w, http.StatusBadRequest, err)
					return
				}
			}
			next.WatchRepos = *body.WatchRepos
		}
		if body.OwnListings != nil {
			next.OwnListings = *body.OwnListings
		}
		if body.Sources != nil {
			// A source name is a contract, not a label: an unknown one would be
			// stored and never match a source, so it is refused here. An empty
			// list would fall back to the defaults on read, which is not what
			// "disable everything" means.
			if len(*body.Sources) == 0 {
				writeError(w, http.StatusBadRequest, errors.New("keep at least one source enabled"))
				return
			}
			for _, name := range *body.Sources {
				switch name {
				case nightscope.SourceGitHub, nightscope.SourceGitHubRepos, nightscope.SourceITunes, nightscope.SourceWeb:
				default:
					writeError(w, http.StatusBadRequest, fmt.Errorf("unknown source %q", name))
					return
				}
			}
			next.Enabled = *body.Sources
		}
		if body.IntervalHours != nil {
			if *body.IntervalHours < 1 || *body.IntervalHours > nightscope.MaxIntervalHours {
				writeError(w, http.StatusBadRequest, fmt.Errorf(
					"intervalHours must be between 1 and %d", nightscope.MaxIntervalHours))
				return
			}
			next.IntervalHours = *body.IntervalHours
		}

		// Patch the credentials file, not the merged view: an environment key
		// must not be copied into the file just because another field was saved.
		storedCreds, err := nightscope.LoadStoredCredentials()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		credsChanged := false
		switch {
		case body.ClearGitHubToken:
			storedCreds.GitHubToken = ""
			credsChanged = true
		case strings.TrimSpace(body.GitHubToken) != "":
			storedCreds.GitHubToken = strings.TrimSpace(body.GitHubToken)
			credsChanged = true
		}
		switch {
		case body.ClearBraveKey:
			storedCreds.BraveKey = ""
			credsChanged = true
		case strings.TrimSpace(body.BraveKey) != "":
			storedCreds.BraveKey = strings.TrimSpace(body.BraveKey)
			credsChanged = true
		}
		if credsChanged {
			if err := nightscope.SaveCredentials(storedCreds); err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
		}
		if err := saveNightscope(r.Context(), next); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		stored, err := nightscopeSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		view, err := renderNightscope(r.Context(), stored)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})

	// The trial is a local state, not a signed claim. One start per install;
	// the settings row is the record, so the UI and Nucleus agree on it.
	mux.HandleFunc("POST /api/nightscope/trial", func(w http.ResponseWriter, r *http.Request) {
		current, err := nightscopeSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if current.TrialStarted.IsZero() {
			current.TrialStarted = time.Now().UTC().Truncate(time.Second)
			if err := saveNightscope(r.Context(), current); err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
		}
		stored, err := nightscopeSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		view, err := renderNightscope(r.Context(), stored)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})

	mux.HandleFunc("POST /api/nightscope/test-webhook", func(w http.ResponseWriter, r *http.Request) {
		set, err := nightscopeSettings(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if strings.TrimSpace(set.WebhookURL) == "" {
			writeError(w, http.StatusConflict, nightscope.ErrNoWebhook)
			return
		}
		appName := "Sentinel"
		if apps, err := st.ListApps(r.Context()); err == nil && len(apps) > 0 {
			appName = apps[0].Name
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		n := nightscope.NewWebhook(set.WebhookURL)
		if err := n.NotifyText(ctx, fmt.Sprintf("Nightscope test alert for %s — delivery works.", appName)); err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webhookHost": nightscope.MaskWebhookURL(set.WebhookURL)})
	})

	// openInLineup clones a GitHub hit shallowly and answers the suspect
	// Lineup takes: a folder for a repo, a URL for anything else.
	mux.HandleFunc("POST /api/nightscope/open-in-lineup", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var body struct {
			HitID int64 `json:"hitId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		hit, err := st.GetNightscopeHit(r.Context(), body.HitID)
		if err != nil {
			writeError(w, appErrorStatus(err), err)
			return
		}
		if (hit.Source != nightscope.SourceGitHub && hit.Source != nightscope.SourceGitHubRepos) || strings.TrimSpace(hit.Repo) == "" {
			writeJSON(w, http.StatusOK, map[string]any{"suspect": map[string]string{"url": hit.URL}})
			return
		}
		root, err := cloneSuspect(r.Context(), hit.Repo)
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"suspect": map[string]string{"root": root}})
	})

	// ---- Carbon ----
	// Hardening only earns its place when it is measured. Every row this screen
	// shows is aggregated from the JSON run logs on disk, so a rerun adds to the
	// table instead of replacing it and the numbers survive a restart.
	carbonResp := func(dir string, logs []carbon.RunLog, loadErr error) map[string]any {
		rows := carbon.Summarize(logs)
		if rows == nil {
			rows = []carbon.Row{}
		}
		runs := carbon.Briefs(logs)
		if len(runs) > 50 {
			runs = runs[:50]
		}
		body := map[string]any{
			"dir":    dir,
			"rows":   rows,
			"runs":   runs,
			"logs":   len(logs),
			"errors": carbon.CountErrors(logs),
		}
		if loadErr != nil {
			body["warning"] = loadErr.Error()
		}
		return body
	}

	mux.HandleFunc("GET /api/carbon/results", func(w http.ResponseWriter, r *http.Request) {
		dir := carbon.ResultsDir(carbonRepoRoot())
		logs, loadErr := carbon.LoadLogs(dir)
		writeJSON(w, http.StatusOK, carbonResp(dir, logs, loadErr))
	})

	// carbonRun builds both variants for one run batch, writes the logs and
	// answers the table the whole directory now produces. One measurement at a
	// time: two builds racing over the same out dir and results dir would
	// interleave their artifacts. A JS batch sends the shipped bundle to a model,
	// so it goes through the same provider and consent decision as Lineup: a cloud
	// model needs this request's consent and the install's consentPreview; a local
	// one needs neither.
	mux.HandleFunc("POST /api/carbon/run", func(w http.ResponseWriter, r *http.Request) {
		if !carbonRunMu.TryLock() {
			writeError(w, http.StatusConflict, errors.New("carbon: a measurement is already running"))
			return
		}
		defer carbonRunMu.Unlock()

		r.Body = http.MaxBytesReader(w, r.Body, 1<<15)
		var body struct {
			Kind    string `json:"kind"`
			Target  string `json:"target"`
			Pkg     string `json:"pkg"`
			Runs    int    `json:"runs"`
			Model   string `json:"model"`
			Consent bool   `json:"consent"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		root := carbonRepoRoot()
		dir := carbon.ResultsDir(root)
		runs := clampCarbonRuns(body.Runs)
		var (
			logs []carbon.RunLog
			err  error
		)
		switch strings.TrimSpace(body.Kind) {
		case "go":
			opts := carbon.GoOpts{
				Pkg:    strings.TrimSpace(body.Pkg),
				Target: strings.TrimSpace(body.Target),
				Runs:   runs,
			}
			// The screen sends one field: a target that is the package path.
			if opts.Pkg == "" {
				opts.Pkg, opts.Target = strings.TrimSpace(body.Target), ""
			}
			if opts.Pkg == "" {
				opts.Pkg = defaultCarbonPkg
			}
			if !validCarbonPkg(opts.Pkg) {
				writeError(w, http.StatusBadRequest, errors.New("carbon: pkg must be a package path like ./cmd/sentinel-perimeter"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), carbonGoTimeout)
			defer cancel()
			logs, err = carbon.RunGo(ctx, root, opts)
		case "js":
			set, serr := loadAISettings(r.Context())
			if serr != nil {
				writeError(w, http.StatusInternalServerError, serr)
				return
			}
			p, usable := providerFromSettings(set)
			if !usable {
				writeError(w, http.StatusConflict, errNoProvider)
				return
			}
			if !p.Local && !(body.Consent && set.ConsentPreview) {
				writeError(w, http.StatusConflict, errNoConsent)
				return
			}
			model := strings.TrimSpace(body.Model)
			if model == "" {
				model = p.Model
			}
			ctx, cancel := context.WithTimeout(r.Context(), carbonJSTimeout)
			defer cancel()
			logs, err = carbon.RunJS(ctx, root, ai.New(p), model, carbon.JSOpts{Runs: runs, Model: model})
		default:
			writeError(w, http.StatusBadRequest, errors.New(`kind must be "go" or "js"`))
			return
		}
		// Keep whatever the batch measured, even when the batch also failed: a
		// later run must not lose the runs that did complete.
		writeErr := carbon.WriteLogs(dir, logs)
		if err != nil {
			if writeErr != nil {
				writeError(w, http.StatusInternalServerError, fmt.Errorf("%v (storing the runs also failed: %v)", err, writeErr))
				return
			}
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if writeErr != nil {
			writeError(w, http.StatusInternalServerError, writeErr)
			return
		}
		all, loadErr := carbon.LoadLogs(dir)
		resp := carbonResp(dir, all, loadErr)
		resp["added"] = len(logs)
		writeJSON(w, http.StatusOK, resp)
	})

	// Carbon v2 works on the selected app: scan writes the hardening plan, the
	// before measurement scores what it ships, and verify proves an agent's
	// commits. Every one is a long job the screen polls, so the registration
	// carries no build timeout of its own.
	registerCarbonV2Routes(mux, st, loadAISettings)

	mux.Handle("/", uiHandler{ui: ui})

	return mux
}

// coreAddr is the address the core binds: $SENTINEL_CORE_ADDR or the default.
func coreAddr() string {
	if addr := os.Getenv("SENTINEL_CORE_ADDR"); addr != "" {
		return addr
	}
	return defaultCoreAddr
}

// startCore serves the Vantage core API and the built UI on $SENTINEL_CORE_ADDR (default "127.0.0.1:7710"). It returns once listening; serve errors are logged.
func startCore(st *store.Store, bus *events.Bus, ui fs.FS) (*http.Server, error) {
	addr := coreAddr()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("vantage: core: invalid addr %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); !ip.IsLoopback() {
		return nil, fmt.Errorf("vantage: core must bind loopback, got %s", addr)
	}

	bridge := newPerimeterBridge(st, bus)
	handler := coreHandlerWithPerimeter(st, bus, ui, bridge)
	bridge.start()

	srv := &http.Server{Addr: addr, Handler: guard(port, handler)}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return nil, err
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("vantage: core: %v", err)
		}
	}()
	return srv, nil
}

// allowOrigin reports whether origin may call the core.
//
// Only the exact origins in allowedOrigins are trusted. Loopback is the
// machine, not the app: any other local process that opens a port could point
// a page at it, so being served from 127.0.0.1 is not a reason to answer.
// The list carries both spellings the webviews pick for the same window
// (WKWebView says 127.0.0.1, Chromium says localhost), so nothing is lost.
//
// Matching is exact on the whole origin string, which is why a host that merely
// contains a loopback name ("localhost.evil.com") gets nothing, and why
// "null" (file://, a sandboxed frame) is refused.
func allowOrigin(origin string) bool {
	if origin == "" {
		return false // no Origin header: not a cross-origin call this guards
	}
	return allowedOrigins[origin]
}

// ollamaDefaultModel is the model dragnet's env default uses, repeated here so a
// settings row with no model behaves like SENTINEL_AI_PROVIDER=ollama alone.
const ollamaDefaultModel = "qwen2.5:3b"

// The Ollama probe asks whatever serves $OLLAMA_URL, with a timeout short enough
// that a settings screen never waits on it: the app has to open on a machine that
// has never installed Ollama.
const (
	defaultOllamaURL   = "http://localhost:11434"
	ollamaProbeTimeout = 1500 * time.Millisecond
)

// ollamaClient is separate from ai's shared client: a probe is a courtesy, and a
// 120s timeout would hang the whole settings reply on a filtered port.
var ollamaClient = &http.Client{Timeout: ollamaProbeTimeout}

// ollamaStatus is the "can I use a local model?" half of GET /api/settings.
type ollamaStatus struct {
	Detected bool     `json:"detected"`
	Models   []string `json:"models"`
}

// aiSettingsView is the AI half of GET /api/settings. It exists so the key can
// never be serialised by accident: the store struct has no JSON tags and this
// view has no key field, only hasKey.
type aiSettingsView struct {
	Provider       string `json:"provider"`
	BaseURL        string `json:"baseURL"`
	Model          string `json:"model"`
	VisionModel    string `json:"visionModel"`
	ConsentPreview bool   `json:"consentPreview"`
	HasKey         bool   `json:"hasKey"`
}

// settingsResponse is the whole GET/PUT /api/settings body.
type settingsResponse struct {
	AI     aiSettingsView `json:"ai"`
	Ollama ollamaStatus   `json:"ollama"`
}

// settingsRequest is the PUT body: {"ai":{...}}.
type settingsRequest struct {
	AI aiSettingsPatch `json:"ai"`
}

// aiSettingsPatch is the writable half of the settings screen. ConsentPreview is
// a pointer so a client that omits it keeps the stored choice instead of silently
// turning cloud previews off.
type aiSettingsPatch struct {
	Provider       string `json:"provider"`
	BaseURL        string `json:"baseURL"`
	APIKey         string `json:"apiKey"`
	Model          string `json:"model"`
	VisionModel    string `json:"visionModel"`
	ConsentPreview *bool  `json:"consentPreview"`
}

// aiSettingsFromEnv derives the settings a scan used before this feature
// existed: cloud when SENTINEL_AI_KEY is set, ollama when
// SENTINEL_AI_PROVIDER=ollama, otherwise nothing configured. It reads through
// dragnet.ProviderFromEnv so the settings screen cannot promise a provider a scan
// would not use.
func aiSettingsFromEnv() store.AISettings {
	p := dragnet.ProviderFromEnv()
	set := store.AISettings{ConsentPreview: true}
	switch {
	case p.Local:
		set.Provider = store.AIProviderOllama
		set.Model = p.Model
	case p.APIKey != "":
		set.Provider = store.AIProviderCloud
		set.BaseURL = p.BaseURL
		set.Model = p.Model
		set.VisionModel = strings.TrimSpace(os.Getenv("SENTINEL_AI_VISION_MODEL"))
	}
	return set
}

// resolveAISettings decides what both a scan and the settings screen believe: a
// stored row wins outright, and with no row the environment is the truth. It is
// one function so the two answers can never drift apart.
func resolveAISettings(stored store.AISettings, found bool) store.AISettings {
	if found {
		return normalizeAISettings(stored)
	}
	return normalizeAISettings(aiSettingsFromEnv())
}

// normalizeAISettings fills in the defaults the client would actually use, so the
// form shows the endpoint and model a scan will call instead of empty fields whose
// meaning the user has to guess.
func normalizeAISettings(set store.AISettings) store.AISettings {
	switch set.Provider {
	case store.AIProviderCloud:
		cloud := ai.SentinelCloud() // carries the same env defaults the client applies
		if set.BaseURL == "" {
			set.BaseURL = cloud.BaseURL
		}
		if set.Model == "" {
			set.Model = cloud.Model
		}
		if set.VisionModel == "" {
			set.VisionModel = strings.TrimSpace(os.Getenv("SENTINEL_AI_VISION_MODEL"))
		}
	case store.AIProviderOllama:
		if set.Model == "" {
			set.Model = ollamaDefaultModel
		}
		if set.BaseURL == "" {
			set.BaseURL = ai.Ollama(set.Model).BaseURL
		}
	case store.AIProviderBYO:
		// Nothing to default: PUT validation requires both the endpoint and the
		// model, so an empty one here means a hand-edited row, which simply does
		// not run.
	}
	return set
}

// providerFromSettings turns settings into the client a scan would call, and
// reports whether there is a usable one. A local model needs nothing; a hosted
// provider without a key cannot run.
func providerFromSettings(set store.AISettings) (ai.Provider, bool) {
	switch set.Provider {
	case store.AIProviderCloud:
		key := effectiveKey(set)
		if key == "" {
			return ai.Provider{}, false
		}
		return ai.Provider{Name: "Sentinel Cloud", BaseURL: set.BaseURL, Model: set.Model, APIKey: key}, true
	case store.AIProviderBYO:
		if set.BaseURL == "" || set.Model == "" {
			return ai.Provider{}, false
		}
		return ai.BYO(set.BaseURL, effectiveKey(set), set.Model), true
	case store.AIProviderOllama:
		p := ai.Ollama(set.Model)
		if set.BaseURL != "" {
			p.BaseURL = set.BaseURL
		}
		return p, true
	}
	return ai.Provider{}, false
}

// effectiveKey is the key a call would send, and the only thing hasKey exposes.
// Only the cloud preset falls back to the env key; a BYO endpoint without one
// may be a local server, and it must never be handed the Sentinel Cloud key by
// accident.
func effectiveKey(set store.AISettings) string {
	if k := strings.TrimSpace(set.APIKey); k != "" {
		return k
	}
	if set.Provider == store.AIProviderCloud {
		return strings.TrimSpace(os.Getenv("SENTINEL_AI_KEY"))
	}
	return ""
}

// viewOfSettings renders resolved settings for the wire. hasKey is everything the
// UI learns about the key; the key itself never leaves the machine.
func viewOfSettings(set store.AISettings) aiSettingsView {
	return aiSettingsView{
		Provider:       set.Provider,
		BaseURL:        set.BaseURL,
		Model:          set.Model,
		VisionModel:    set.VisionModel,
		ConsentPreview: set.ConsentPreview,
		HasKey:         effectiveKey(set) != "",
	}
}

// validatedSettings applies patch to current and checks the result could work.
// The error text is shown to the user as-is, so each one is a sentence naming the
// field that has to change.
func validatedSettings(current store.AISettings, patch aiSettingsPatch) (store.AISettings, error) {
	next := store.AISettings{
		Provider:       strings.TrimSpace(patch.Provider),
		BaseURL:        strings.TrimSpace(patch.BaseURL),
		APIKey:         strings.TrimSpace(patch.APIKey),
		Model:          strings.TrimSpace(patch.Model),
		VisionModel:    strings.TrimSpace(patch.VisionModel),
		ConsentPreview: current.ConsentPreview,
	}
	if patch.ConsentPreview != nil {
		next.ConsentPreview = *patch.ConsentPreview
	}
	if next.APIKey == "" {
		// Empty means "keep the stored key" (the UI never sees it). Merging here
		// as well as in the store keeps validation and the saved row in agreement.
		next.APIKey = current.APIKey
	}

	switch next.Provider {
	case store.AIProviderCloud:
		// The key may already be stored or come from the environment, so an empty
		// field is not "no key".
		if effectiveKey(next) == "" {
			return store.AISettings{}, errors.New("cloud needs an API key: paste one in, or set SENTINEL_AI_KEY")
		}
	case store.AIProviderBYO:
		if next.BaseURL == "" {
			return store.AISettings{}, errors.New("byo needs a baseURL, for example https://api.example.com/v1")
		}
		if next.Model == "" {
			return store.AISettings{}, errors.New("byo needs a model name, for example gpt-4o-mini")
		}
	case store.AIProviderOllama:
		// A local model needs no key: that is the point of running one.
	default:
		return store.AISettings{}, fmt.Errorf("provider must be cloud, byo or ollama, got %q", next.Provider)
	}
	return normalizeAISettings(next), nil
}

// probeOllama reports whether a local Ollama answers and which models it serves.
// A failed probe is "not detected", never an endpoint error: a missing local
// model is a normal install, not a broken request.
func probeOllama(ctx context.Context) ollamaStatus {
	out := ollamaStatus{Models: []string{}} // never null: the UI maps over it

	base := strings.TrimSpace(os.Getenv("OLLAMA_URL"))
	if base == "" {
		base = defaultOllamaURL
	}
	ctx, cancel := context.WithTimeout(ctx, ollamaProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/api/tags", nil)
	if err != nil {
		return out
	}
	res, err := ollamaClient.Do(req)
	if err != nil {
		return out
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return out
	}

	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	// A local server is trusted, but a cap keeps a stuck stream from filling
	// memory on a machine that is already short of it.
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tags); err != nil {
		return out
	}
	for _, m := range tags.Models {
		if name := strings.TrimSpace(m.Name); name != "" {
			out.Models = append(out.Models, name)
		}
	}
	out.Detected = true
	return out
}

// bundleFileName turns an app name into one path segment. Names are user input:
// "research/../../etc" must not be able to write outside the bundle directory,
// and the result must not contain a parent segment even without a separator.
func bundleFileName(name string, appID int64) string {
	var b strings.Builder
	dash := false
	for _, r := range name {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '_' || r == '.':
			b.WriteRune(r)
			dash = false
		case r == '-':
			b.WriteRune(r)
			dash = false
		default:
			if !dash {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	out := strings.Trim(strings.TrimSpace(b.String()), ".-")
	out = strings.ReplaceAll(out, "..", "-")
	out = strings.Trim(out, ".-")
	if out == "" {
		return fmt.Sprintf("app-%d", appID)
	}
	return out
}

// scanOptions decides whether a scan may use a model. Cloud providers are used
// only when the request carries consent and the install still previews cloud
// calls (consent_preview); a local provider needs none. With nothing configured
// the scan stays rules-only, which is the default.
func scanOptions(want, consent bool, set store.AISettings) dragnet.Options {
	if !want {
		return dragnet.Options{}
	}
	p, ok := providerFromSettings(set)
	if !ok {
		return dragnet.Options{}
	}
	// Local and Consent come from one provider decision, so /api/ai/status, the
	// consent preview and the scan itself can never disagree about them. The
	// preview setting can only withhold consent, never add it.
	return dragnet.Options{AI: ai.New(p), Local: p.Local, Consent: p.Local || (consent && set.ConsentPreview)}
}

// scanTimeout bounds one scan, whether counted from the HTTP request or from the
// consent preview that runs the same scan without a provider.
const scanTimeout = 2 * time.Minute

// scanApp runs one Dragnet scan of app, choosing the mode from its kind.
func scanApp(ctx context.Context, app store.App, opts dragnet.Options) (dragnet.Report, error) {
	if app.Kind == "web" {
		if strings.TrimSpace(app.URL) == "" {
			return dragnet.Report{}, errAppNoURL
		}
		return dragnet.ScanURLWith(ctx, app.URL, opts)
	}
	if strings.TrimSpace(app.Root) == "" {
		return dragnet.Report{}, errAppNoRoot
	}
	return dragnet.ScanFolderWith(ctx, app.Root, opts)
}

// The app is misconfigured when the scan has no target: that is the caller's
// problem (400), not a failing upstream (502).
var (
	errAppNoURL  = errors.New("app has no url")
	errAppNoRoot = errors.New("app has no root")
)

// writeScanError answers a failed scan with the status its cause deserves.
func writeScanError(w http.ResponseWriter, err error) {
	if errors.Is(err, errAppNoURL) || errors.Is(err, errAppNoRoot) {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeError(w, http.StatusBadGateway, err)
}

// licenseReason turns a Verify error into the word the activation screen shows.
// The UI branches on this instead of on prose, so the messages stay editable.
func licenseReason(err error) string {
	switch {
	case errors.Is(err, overclock.ErrExpired):
		return "expired"
	case errors.Is(err, overclock.ErrSignature):
		return "signature"
	case errors.Is(err, overclock.ErrMalformed):
		return "malformed"
	case errors.Is(err, overclock.ErrPlan):
		return "plan"
	default:
		return "invalid"
	}
}

// consentPreview is what POST /api/dragnet/consent returns: the redacted chunks
// a cloud call would carry, in the order the scan prepared them. ChunksTotal is
// stated separately so a future cap on the preview cannot make the UI claim the
// call is smaller than it is.
type consentPreview struct {
	Chunks      []dragnet.ConsentChunk `json:"chunks"`
	Redactions  int                    `json:"redactions"`
	Local       bool                   `json:"local"`
	ChunksTotal int                    `json:"chunksTotal"`
}

// lineupTimeout bounds one comparison: two flows on two apps plus the judge.
// It matches the CLI's deadline so a run that works in a script also works on
// the screen.
const lineupTimeout = 6 * time.Minute

// writeLineupError maps a failed comparison to its status: a missing target is
// the caller's fault, a browser that could not be driven is the machine's.
func writeLineupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, lineup.ErrNoURL), errors.Is(err, lineup.ErrSuspectNoURL), errors.Is(err, lineup.ErrSameOrigin):
		writeError(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err)
	default:
		writeError(w, http.StatusBadGateway, err)
	}
}

// firstNonEmpty is the one-line answer for "which target is this", used in the
// event a run publishes.
func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

// errUnknownApp is the one message every route gives for an id that names no
// app; the id itself is not worth echoing back.
var errUnknownApp = errors.New("unknown app")

// fixBody is the body fix preview and apply share. Preview ignores Branch;
// apply reads it as "land this patch on its own branch".
type fixBody struct {
	AppID     int64  `json:"appId"`
	FindingID string `json:"findingId"`
	Branch    bool   `json:"branch"`
}

// appErrorStatus maps a store error to its HTTP status: an invalid value is the
// caller's fault (400), a missing row is a 404, anything else is ours (500).
func appErrorStatus(err error) int {
	var invalid store.InvalidError
	switch {
	case errors.As(err, &invalid):
		return http.StatusBadRequest
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

// maxAppNameRunes is the longest app name the core keeps.
const maxAppNameRunes = 80

// validateApp checks an app the way the core stores it: a name, a kind, and the
// address or folder that kind needs. Each message is a plain sentence, because
// the add dialog shows it as it is.
func validateApp(a store.App) error {
	name := strings.TrimSpace(a.Name)
	if name == "" {
		return store.InvalidError("give the app a name")
	}
	if utf8.RuneCountInString(name) > maxAppNameRunes {
		return store.InvalidError(fmt.Sprintf("the name is longer than %d characters", maxAppNameRunes))
	}
	if a.Kind != "web" && a.Kind != "desktop" {
		return store.InvalidError("kind must be web or desktop")
	}
	root := strings.TrimSpace(a.Root)
	if root != "" {
		if err := checkAppFolder(root); err != nil {
			return err
		}
	}
	address := strings.TrimSpace(a.URL)
	if address != "" && !isWebAddress(address) {
		return store.InvalidError("that is not a web address (use http:// or https://)")
	}
	if a.Kind == "web" && address == "" {
		return store.InvalidError("a web app needs a web address")
	}
	if a.Kind == "desktop" && root == "" {
		return store.InvalidError("a desktop app needs a folder")
	}
	return nil
}

// checkAppFolder accepts an absolute path to an existing folder.
func checkAppFolder(root string) error {
	if !filepath.IsAbs(root) {
		return store.InvalidError("the folder must be an absolute path: " + root)
	}
	info, err := os.Stat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return store.InvalidError("that folder does not exist: " + root)
	case err != nil:
		return store.InvalidError("that folder cannot be read: " + root)
	case !info.IsDir():
		return store.InvalidError("that is a file, not a folder: " + root)
	}
	return nil
}

// isWebAddress reports whether raw is an http or https URL with a host name.
func isWebAddress(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

// badRequest marks an error the fix routes refuse on their own terms: a URL
// app, an unscanned one, a finding without a patch. That is the caller's fault
// (400), unlike a store failure, which is ours.
type badRequest struct{ error }

func (e badRequest) Error() string { return e.error.Error() }
func (e badRequest) Unwrap() error { return e.error }

// fixErrorStatus maps a fix-route error to its status: a refused request is a
// 400, a missing app is a 404, and a store failure is a 500 — reporting a
// database error as 400 would blame the caller for our bug.
func fixErrorStatus(err error) int {
	var bad badRequest
	var invalid store.InvalidError
	switch {
	case errors.As(err, &bad), errors.As(err, &invalid):
		return http.StatusBadRequest
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

// writeTripwireError maps a Tripwire failure to its status. A patch refused on
// its own terms — a URL app, an already-planted mark, a stale preview — is a
// 409: the request was fine, the app's state was not. A missing app or a broken
// patch is handled by the caller.
func writeTripwireError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tripwire.ErrNoSource), errors.Is(err, tripwire.ErrPlanted), errors.Is(err, tripwire.ErrStale):
		writeError(w, http.StatusConflict, err)
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err)
	default:
		writeError(w, http.StatusBadRequest, err)
	}
}

// tripwireGenerateTimeout bounds one /api/tripwire/generate call. Proposing a
// set is one model round trip; the templates answer instantly, so the budget is
// only ever spent on the model.
const tripwireGenerateTimeout = 2 * time.Minute

// tripwireCheckTimeout bounds one /api/tripwire/check call. A build is the
// project's own build script on a throwaway copy (five minutes inside
// dragnet.VerifyBuild) plus up to three minutes for a Go server, so the route
// budget covers both paths without ever cutting a real build in half.
const tripwireCheckTimeout = 8 * time.Minute

// generateResponse is the shape POST /api/tripwire/generate answers: the set,
// how it was made, why the model did not make it, and how many marks the model
// actually wrote. Origin is "ai" only when no mark came from a template, so the
// count is what lets the screen say "7 of 12 written by AI" instead of claiming
// the whole set.
func generateResponse(cans []tripwire.Canary, aiError string) map[string]any {
	aiCount := 0
	for _, c := range cans {
		if c.Origin == tripwire.OriginAI {
			aiCount++
		}
	}
	origin := tripwire.OriginTemplate
	if aiCount > 0 {
		origin = tripwire.OriginAI
	}
	out := map[string]any{
		"canaries": cans,
		"origin":   origin,
		"aiCount":  aiCount,
		"total":    len(cans),
	}
	if aiError != "" {
		out["aiError"] = aiError
	}
	return out
}

// errNoProvider is the answer when AI triage is asked for but nothing can run
// it. It is a 409: the core is fine, the configuration is missing.
var errNoProvider = errors.New("no AI provider configured")

// errNoConsent is the answer when the caller asked for a cloud judge without
// this request's consent or the install's preview setting: the same refusal
// Dragnet's gate gives, so one rule covers both.
var errNoConsent = errors.New("no consent for a cloud AI provider")

// guard rejects DNS-rebinding hosts, then adds the CORS headers allowed origins
// need and answers their preflights.
func guard(port string, next http.Handler) http.Handler {
	loopback := "127.0.0.1:" + port
	local := "localhost:" + port
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != loopback && r.Host != local {
			writeError(w, http.StatusForbidden, errors.New("forbidden host"))
			return
		}
		origin := r.Header.Get("Origin")
		if allowOrigin(origin) {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Add("Vary", "Origin")
			if r.Method == http.MethodOptions {
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Content-Type")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		// Writes must be JSON: a cross-site form POST (text/plain, no preflight)
		// can't set this header, so no page on the web can trigger a write.
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, errors.New("content-type must be application/json"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// uiHandler serves the built UI and falls back to index.html for SPA routes.
type uiHandler struct{ ui fs.FS }

func (h uiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	if f, err := h.ui.Open(name); err == nil {
		info, statErr := f.Stat()
		_ = f.Close()
		if statErr == nil && !info.IsDir() {
			http.FileServerFS(h.ui).ServeHTTP(w, r)
			return
		}
	}
	b, err := fs.ReadFile(h.ui, "index.html")
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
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
