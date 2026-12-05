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
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
	"github.com/Alejogalim/sentinel/internal/dragnet"
	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
)

// version is reported by the core health endpoint.
const version = "0.1.0"

// defaultCoreAddr is where the Vantage core API listens when nothing overrides it.
const defaultCoreAddr = "127.0.0.1:7710"

// defaultPerimeterAdmin is where the Perimeter admin API listens when $SENTINEL_PERIMETER_ADMIN is unset.
const defaultPerimeterAdmin = "http://127.0.0.1:7701"

// allowedOrigins are the exact browser origins that may call the core API.
// Dev origins are listed under both "localhost" and "127.0.0.1" because WKWebView
// and Chromium disagree about which one the window's origin uses on the same port.
var allowedOrigins = map[string]bool{
	"wails://wails":                true,
	"http://wails.localhost":       true,
	"http://wails.localhost:34115": true,
	"http://localhost:34115":       true,
	"http://127.0.0.1:34115":       true,
	"http://localhost:5173":        true,
	"http://127.0.0.1:5173":        true,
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

// coreHandler builds the API routes. It is separate from startCore so a test
// can drive the real routes without opening a socket.
func coreHandler(st *store.Store, bus *events.Bus, ui fs.FS) http.Handler {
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
		// 204: the app and its findings are gone, so there is nothing to return.
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		events.ServeSSE(w, r, bus)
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

	mux.HandleFunc("POST /api/dragnet/consent", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AppID int64 `json:"appId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		app, ok := appByID(w, r, body.AppID)
		if !ok {
			return
		}

		// A preview is only worth showing when a scan could act on it: with no
		// usable provider the scan stays rules-only, and a consent dialog would
		// ask the user to approve bytes nothing would send.
		provider, ok := aiProvider()
		if !ok {
			writeError(w, http.StatusConflict, errNoProvider)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		var (
			consent dragnet.Consent
			err     error
		)
		if app.Kind == "web" {
			if strings.TrimSpace(app.URL) == "" {
				writeError(w, http.StatusBadRequest, errors.New("app has no url"))
				return
			}
			consent, err = dragnet.PreviewURL(ctx, app.URL)
		} else {
			if strings.TrimSpace(app.Root) == "" {
				writeError(w, http.StatusBadRequest, errors.New("app has no root"))
				return
			}
			consent, err = dragnet.PreviewFolder(ctx, app.Root)
		}
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		// Preview functions never call a model, so they cannot know the
		// provider; the core does, and this is the field that lets the screen
		// skip a consent dialog that would mean nothing for a local model.
		consent.Local = provider.Local
		writeJSON(w, http.StatusOK, consent)
	})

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

		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		opts := scanOptions(body.AI, body.Consent)
		var rep dragnet.Report
		var err error
		if target.Kind == "web" {
			if strings.TrimSpace(target.URL) == "" {
				writeError(w, http.StatusBadRequest, errors.New("app has no url"))
				return
			}
			rep, err = dragnet.ScanURLWith(ctx, target.URL, opts)
		} else {
			if strings.TrimSpace(target.Root) == "" {
				writeError(w, http.StatusBadRequest, errors.New("app has no root"))
				return
			}
			rep, err = dragnet.ScanFolderWith(ctx, target.Root, opts)
		}
		if err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}

		// Persist before answering: the report the UI renders is the one the
		// next request reads back, and it survives a restart.
		// r.Context(), not the scan's: persisting is quick, and a report should
		// not be dropped because the scan used up its own deadline.
		if err := st.SaveReport(r.Context(), target.ID, rep); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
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
			writeError(w, http.StatusNotFound, errors.New("no scan for this app yet"))
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})

	// fixTarget reads the body and resolves the app, the finding and the report
	// it belongs to. A fix comes from the last scan of a folder app, never from
	// a hand-typed id, so a stale id cannot patch an unrelated file.
	fixTarget := func(w http.ResponseWriter, r *http.Request) (store.App, dragnet.Finding, dragnet.Report, fixBody, error) {
		body := fixBody{}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			return store.App{}, dragnet.Finding{}, dragnet.Report{}, body, badRequest{err}
		}
		a, err := st.GetApp(r.Context(), body.AppID)
		if err != nil {
			return store.App{}, dragnet.Finding{}, dragnet.Report{}, body, err
		}
		if a.Kind != "desktop" || strings.TrimSpace(a.Root) == "" {
			return a, dragnet.Finding{}, dragnet.Report{}, body, badRequest{errors.New("only folder apps can be patched")}
		}
		rep, ok, err := st.LoadReport(r.Context(), a.ID)
		if err != nil {
			return a, dragnet.Finding{}, dragnet.Report{}, body, err
		}
		if !ok {
			return a, dragnet.Finding{}, dragnet.Report{}, body, badRequest{errors.New("scan the app before fixing it")}
		}
		for _, f := range rep.Findings {
			if f.ID != body.FindingID {
				continue
			}
			if !f.Autofix {
				return a, f, rep, body, badRequest{errors.New("this finding has no automatic fix")}
			}
			return a, f, rep, body, nil
		}
		return a, dragnet.Finding{}, rep, body, badRequest{errors.New("unknown finding")}
	}

	mux.HandleFunc("POST /api/dragnet/fix/preview", func(w http.ResponseWriter, r *http.Request) {
		app, finding, rep, _, err := fixTarget(w, r)
		if err != nil {
			writeError(w, fixErrorStatus(err), err)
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
		app, finding, rep, body, err := fixTarget(w, r)
		if err != nil {
			writeError(w, fixErrorStatus(err), err)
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
			// With branch set the patch is committed on sentinel/fix-<id> and
			// the user is left on the branch they were on, so review and undo
			// are git's job rather than Sentinel's.
			if body.Branch {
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
	mux.Handle("/", uiHandler{ui: ui})

	return mux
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

	handler := coreHandler(st, bus, ui)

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

// errNoProvider is the answer when AI triage is asked for but nothing can run
// it. It is a 409: the core is fine, the configuration is missing.
var errNoProvider = errors.New("no AI provider configured")

// aiProvider is the one place the provider is chosen, so a consent preview and
// the scan it precedes can never disagree about which model will run (or that
// none will). ok is false when nothing is usable: with no provider the scan
// stays rules-only, which is the default.
func aiProvider() (ai.Provider, bool) {
	if os.Getenv("SENTINEL_AI_PROVIDER") == "ollama" {
		model := os.Getenv("SENTINEL_AI_MODEL")
		if model == "" {
			model = "qwen2.5:3b"
		}
		return ai.Ollama(model), true
	}
	p := ai.SentinelCloud()
	if strings.TrimSpace(p.APIKey) == "" {
		return ai.Provider{}, false
	}
	return p, true
}

// scanOptions decides whether a scan may use a model. Cloud providers are used
// only when the request carries consent; a local provider needs none. With no
// provider configured the scan stays rules-only.
func scanOptions(want, consent bool) dragnet.Options {
	if !want {
		return dragnet.Options{}
	}
	p, ok := aiProvider()
	if !ok {
		return dragnet.Options{}
	}
	return dragnet.Options{AI: ai.New(p), Local: p.Local, Consent: consent}
}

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
				h.Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Content-Type")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		// Writes must be JSON: a cross-site form POST (text/plain, no preflight)
		// can't set this header, so no page on the web can trigger a write.
		// DELETE carries no body, so it has no content type to check; the Origin
		// and Host guards above are what protect it, and the browser can only
		// send it after a preflight this core answers to allowed origins only.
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
