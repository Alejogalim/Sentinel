package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/maze"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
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
	"wails://wails":                true,
	"http://wails.localhost":       true,
	"http://wails.localhost:34115": true,
	"http://localhost:34115":       true,
	"http://localhost:5173":        true,
	"http://127.0.0.1:7710":        true,
	"http://localhost:7710":        true,
}

// perimeterProxy reversely proxies /api/perimeter/ to the Perimeter admin API, $SENTINEL_PERIMETER_ADMIN (default "http://127.0.0.1:7701"), stripping the prefix.
func perimeterProxy() http.Handler {
	raw := strings.TrimSpace(os.Getenv("SENTINEL_PERIMETER_ADMIN"))
	if raw == "" {
		raw = defaultPerimeterAdmin
	}
	target, err := url.Parse(raw)
	if err != nil || target.Scheme == "" || target.Host == "" {
		target, _ = url.Parse(defaultPerimeterAdmin)
	}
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
func startCore(st *store.Store, bus *events.Bus, ui fs.FS) (*http.Server, error) {
	addr := os.Getenv("SENTINEL_CORE_ADDR")
	if addr == "" {
		addr = defaultCoreAddr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("vantage: core: invalid addr %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); !ip.IsLoopback() {
		return nil, fmt.Errorf("vantage: core must bind loopback, got %s", addr)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": version})
	})
	mux.HandleFunc("GET /api/apps", func(w http.ResponseWriter, r *http.Request) {
		apps, err := st.ListApps(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, apps)
	})
	mux.HandleFunc("POST /api/apps", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
			Root string `json:"root"`
			URL  string `json:"url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.CreateApp(r.Context(), store.App{
			Name: body.Name,
			Kind: body.Kind,
			Root: body.Root,
			URL:  body.URL,
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusCreated, app)
	})
	mux.HandleFunc("DELETE /api/apps/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("app id is required"))
			return
		}
		if err := st.DeleteApp(r.Context(), id); err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// PATCH corrects a mistyped app without deleting it. Every field is optional;
	// omitting one leaves it as it was.
	mux.HandleFunc("PATCH /api/apps/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, errors.New("app id is required"))
			return
		}
		var body struct {
			Name *string `json:"name"`
			Kind *string `json:"kind"`
			URL  *string `json:"url"`
			Root *string `json:"root"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, err := st.UpdateApp(r.Context(), id, body.Name, body.Kind, body.Root, body.URL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, app)
	})

	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		events.ServeSSE(w, r, bus)
	})

	// ---- Overclock ----
	// Activation is checked here, with the public key compiled into this build
	// and the local clock. There is no network call, ever: the app has to keep
	// working with the laptop offline, which is most of why a licence is a
	// signature instead of a server check.

	// licenseStatus reads what the license row says and describes it at now.
	// Free is the absence of a row, not an error.
	licenseStatus := func(ctx context.Context, now time.Time) (overclock.Status, error) {
		token, claims, found, err := st.LoadLicense(ctx)
		if err != nil {
			return overclock.Status{}, err
		}
		if !found {
			return overclock.Describe(overclock.Claims{Plan: overclock.PlanFree}, now), nil
		}
		// The row is a cache, not the source of truth: describe what the signed
		// token says. An expired token keeps its stored claims so Describe can
		// show the date and lock the features; anything else that does not
		// verify (a hand-edited row, a token from another product) degrades to
		// Free rather than unlocking gated features.
		verified, err := overclock.Verify(overclock.PublicKey, token, now)
		switch {
		case err == nil:
			claims = verified
		case errors.Is(err, overclock.ErrExpired):
			// keep claims; Describe reports them as expired
		default:
			claims = overclock.Claims{Plan: overclock.PlanFree}
		}
		return overclock.Describe(claims, now), nil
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
		claims, err := overclock.Verify(overclock.PublicKey, token, now)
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

	// Package self-hosting files; registered explicitly so it wins over the reverse proxy below.
	mux.HandleFunc("POST /api/perimeter/package", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Dir      string `json:"dir"`
			Upstream string `json:"upstream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if !filepath.IsAbs(body.Dir) {
			writeError(w, http.StatusBadRequest, errors.New("dir must be an absolute path"))
			return
		}
		if body.Upstream == "" {
			writeError(w, http.StatusBadRequest, errors.New("upstream is required"))
			return
		}
		cfg := perimeter.DefaultConfig()
		cfg.Upstream = body.Upstream
		if err := perimeter.WritePackage(body.Dir, cfg); err != nil {
			if errors.Is(err, fs.ErrExist) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "package files already exist in dir"})
				return
			}
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"dir":   body.Dir,
			"files": []string{"perimeter.yaml", "Dockerfile", "docker-compose.yml"},
		})
	})

	mux.Handle("/api/perimeter/", perimeterProxy())

	// Dragnet reports are kept in memory for the session. Persisting them needs
	// the findings table's id to become (app_id, id): every scan numbers from
	// F-001, so two apps collide on the current primary key.
	var (
		reportsMu sync.Mutex
		reports   = map[int64]dragnet.Report{}
	)

	// lookupApp resolves appId against the store for both Dragnet scan handlers,
	// so a consent preview can only describe an app a real scan could run on.
	lookupApp := func(w http.ResponseWriter, r *http.Request, id int64) (*store.App, bool) {
		apps, err := st.ListApps(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return nil, false
		}
		for i := range apps {
			if apps[i].ID == id {
				return &apps[i], true
			}
		}
		writeError(w, http.StatusNotFound, errors.New("unknown app"))
		return nil, false
	}

	// ---- Witness ----
	// A snapshot is hashes + a digest + two external proofs. Nothing about the
	// user's code leaves the machine.

	// witnessView is the timeline row; the full bundle stays in the store.
	type witnessView struct {
		ID          int64    `json:"id"`
		Digest      string   `json:"digest"`
		Created     string   `json:"created"`
		SubjectName string   `json:"subjectName"`
		Kind        string   `json:"kind"`
		FileCount   int      `json:"fileCount"`
		TSA         bool     `json:"tsa"`
		Rekor       bool     `json:"rekor"`
		Warnings    []string `json:"warnings,omitempty"`
	}

	viewOf := func(id int64, b witness.Bundle, warnings []string) witnessView {
		return witnessView{
			ID:          id,
			Digest:      b.Digest,
			Created:     b.Created,
			SubjectName: b.Subject.Name,
			Kind:        b.Subject.Kind,
			FileCount:   len(b.Subject.Files),
			TSA:         b.TSA != nil,
			Rekor:       b.Rekor != nil,
			Warnings:    warnings,
		}
	}

	// takeWitness snapshots the app and asks for both proofs. A failing proof is
	// a warning, not a failure: an offline machine must still produce a bundle
	// that says "FreeTSA pending" rather than refusing to witness anything.
	takeWitness := func(ctx context.Context, app store.App) (witness.Bundle, []string, error) {
		var subj witness.Subject
		var err error
		if app.Kind == "web" {
			if strings.TrimSpace(app.URL) == "" {
				return witness.Bundle{}, nil, errAppNoURL
			}
			subj, err = witness.SnapshotURL(ctx, app.URL)
		} else {
			if strings.TrimSpace(app.Root) == "" {
				return witness.Bundle{}, nil, errAppNoRoot
			}
			subj, err = witness.SnapshotFolder(ctx, app.Root)
		}
		if err != nil {
			return witness.Bundle{}, nil, err
		}

		// Canaries come from Tripwire (L2). Until it lands the list is empty,
		// which is honest: we have no marks to include yet.
		b, err := witness.New(subj, nil, time.Now())
		if err != nil {
			return witness.Bundle{}, nil, err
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
		return b, warnings, nil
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
		target, ok := lookupApp(w, r, body.AppID)
		if !ok {
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), scanTimeout)
		defer cancel()
		rep, err := scanApp(ctx, *target, scanOptions(body.AI, body.Consent))
		if err != nil {
			writeScanError(w, err)
			return
		}

		reportsMu.Lock()
		reports[target.ID] = rep
		reportsMu.Unlock()

		// Persist so a restart does not lose the scan, and so Lineup/Nightscope
		// can read history without re-scanning.
		if err := st.SaveFindings(r.Context(), target.ID, rep.Findings); err != nil {
			log.Printf("dragnet: saving findings for %s: %v", target.Name, err)
		}

		// The shell watches this stream; a scan is a score event.
		bus.Publish(events.Event{
			TS:      time.Now().UTC(),
			Session: "dragnet",
			Kind:    events.KindScore,
			Path:    target.URL,
			Risk:    float64(100-rep.Score) / 100,
			Reason:  fmt.Sprintf("dragnet: %s scored %d/100 with %d findings", target.Name, rep.Score, len(rep.Findings)),
		})

		writeJSON(w, http.StatusOK, rep)

		// Auto-snapshot after every scan, in the background: FreeTSA and Rekor
		// take seconds, and a scan should not wait for a proof to be filed. A
		// failure is logged and shown in the Witness screen as a pending half.
		go func(app store.App) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			b, warnings, err := takeWitness(ctx, app)
			if err != nil {
				log.Printf("witness: auto-snapshot for %s failed: %v", app.Name, err)
				return
			}
			if _, err := saveWitness(ctx, app.ID, b, warnings); err != nil {
				log.Printf("witness: saving auto-snapshot for %s failed: %v", app.Name, err)
			}
		}(*target)
	})

	mux.HandleFunc("GET /api/ai/status", func(w http.ResponseWriter, r *http.Request) {
		p := dragnet.ProviderFromEnv()
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": dragnet.Configured(p),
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
		target, ok := lookupApp(w, r, body.AppID)
		if !ok {
			return
		}

		// Local comes from the same provider decision a scan would make, so the UI
		// can skip a preview exactly when a real scan would not need one.
		local := dragnet.ProviderFromEnv().Local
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
		if _, err := scanApp(ctx, *target, opts); err != nil {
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
		reportsMu.Lock()
		rep, ok := reports[id]
		reportsMu.Unlock()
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
			rep = dragnet.Report{Findings: findings, Score: dragnet.Score(findings)}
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
			if a.Kind != "desktop" || strings.TrimSpace(a.Root) == "" {
				return a, dragnet.Finding{}, body.Branch, errors.New("only folder apps can be patched")
			}
			reportsMu.Lock()
			rep, ok := reports[a.ID]
			reportsMu.Unlock()
			if !ok {
				return a, dragnet.Finding{}, body.Branch, errors.New("scan the app before fixing it")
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
		reportsMu.Lock()
		rep := reports[app.ID]
		reportsMu.Unlock()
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
		reportsMu.Lock()
		rep := reports[app.ID]
		reportsMu.Unlock()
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
				branch, err := dragnet.ApplyOnBranch(app.Root, fx)
				if err != nil {
					writeError(w, http.StatusConflict, err)
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"applied": true, "branch": branch, "path": fx.Path,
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
	mux.HandleFunc("POST /api/witness/snapshot", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		target, ok := lookupApp(w, r, body.AppID)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		b, warnings, err := takeWitness(ctx, *target)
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
		target, ok := lookupApp(w, r, body.AppID)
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
		// Re-read the subject now: verification is about whether the app still
		// matches what was witnessed, not whether the bundle parses.
		var current witness.Subject
		// The bundle records the SUBJECT kind ("url" | "folder"), which is not
		// the app kind ("web" | "desktop"). Getting this wrong silently hashed
		// the process working directory instead of the URL.
		if b.Subject.Kind == "url" {
			if strings.TrimSpace(target.URL) == "" {
				writeError(w, http.StatusBadRequest, errAppNoURL)
				return
			}
			current, err = witness.SnapshotURL(ctx, target.URL)
		} else {
			if strings.TrimSpace(target.Root) == "" {
				writeError(w, http.StatusBadRequest, errAppNoRoot)
				return
			}
			current, err = witness.SnapshotFolder(ctx, target.Root)
		}
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, witness.Verify(ctx, b, current))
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
		target, ok := lookupApp(w, r, body.AppID)
		if !ok {
			return
		}

		reportsMu.Lock()
		rep := reports[target.ID]
		reportsMu.Unlock()

		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()

		routes := mazeRoutes(rep)
		canaries := maze.PlaceholderCanaries(target.Name, 6)

		// Draft produces decoys; Build assembles the whole bundle (honest files,
		// rotation, version). Keeping them separate is the package's design, so
		// the caller must not forget the second step.
		var decoys []maze.Decoy
		draftProblems := []maze.Problem{}
		if p := dragnet.ProviderFromEnv(); dragnet.Configured(p) {
			b, err := maze.Draft(ctx, ai.New(p), target.Name, routes, canaries)
			if err != nil {
				decoys = maze.DraftFromTemplates(target.Name, routes, canaries).Decoys
				draftProblems = append(draftProblems, maze.Problem{
					Field: "ai", Rule: "ai-unavailable", Severity: maze.SeverityWarn,
					Detail: "AI drafting failed (" + err.Error() + "); this draft came from templates.",
				})
			} else {
				decoys = b.Decoys
			}
		} else {
			decoys = maze.DraftFromTemplates(target.Name, routes, canaries).Decoys
		}
		draft := maze.Build(target.Name, routes, decoys, mazeLicense, time.Now())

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
		target, ok := lookupApp(w, r, body.AppID)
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
		path := filepath.Join(dir, target.Name+".bundle.json")
		if err := maze.Save(path, approved); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// Perimeter verifies the signature before serving a decoy; it needs the
		// public half next to the bundle.
		pubPath := filepath.Join(dir, target.Name+".bundle.pub.pem")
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
			writeError(w, http.StatusNotFound, errors.New("no approved maze bundle for this app"))
			return
		}
		writeJSON(w, http.StatusOK, b)
	})

	mux.HandleFunc("GET /api/maze/stats", func(w http.ResponseWriter, r *http.Request) {
		// Decoys are served by Perimeter, not by this core. Until that wiring
		// exists, there are no honest numbers to show, so say so instead of
		// returning a zero that reads like "nothing was absorbed".
		writeError(w, http.StatusNotFound, errors.New("maze serving is wired through Perimeter; no counters yet"))
	})

	mux.Handle("/", uiHandler{ui: ui})

	srv := &http.Server{Addr: addr, Handler: guard(port, mux)}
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

// guard rejects DNS-rebinding hosts, then adds the CORS headers allowed origins need and answers their preflights.
// allowOrigin reports whether origin may call the core. Anything served from
// loopback is trusted: the core binds loopback only, so this cannot widen
// exposure beyond this machine, and it keeps the window working regardless of
// which spelling the webview picked for the same host.
func allowOrigin(origin string) bool {
	if allowedOrigins[origin] {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "wails") {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1", "wails.localhost":
		return true
	}
	return false
}

// scanOptions decides whether a scan may use a model. Cloud providers are used
// only when the request carries consent; a local provider needs none. With
// neither configured the scan stays rules-only, which is the default.
func scanOptions(want, consent bool) dragnet.Options {
	if !want {
		return dragnet.Options{}
	}
	p := dragnet.ProviderFromEnv()
	if !dragnet.Configured(p) {
		return dragnet.Options{}
	}
	// Local and Consent come from one provider decision, so /api/ai/status, the
	// consent preview and the scan itself can never disagree about them.
	return dragnet.Options{AI: ai.New(p), Local: p.Local, Consent: p.Local || consent}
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
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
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
