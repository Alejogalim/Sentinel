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
	"github.com/Alejogalim/sentinel/internal/perimeter"
	"github.com/Alejogalim/sentinel/internal/store"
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

	// Dragnet reports are kept in memory for the session. Persisting them needs
	// the findings table's id to become (app_id, id): every scan numbers from
	// F-001, so two apps collide on the current primary key.
	var (
		reportsMu sync.Mutex
		reports   = map[int64]dragnet.Report{}
	)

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
		apps, err := st.ListApps(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		var target *store.App
		for i := range apps {
			if apps[i].ID == body.AppID {
				target = &apps[i]
				break
			}
		}
		if target == nil {
			writeError(w, http.StatusNotFound, errors.New("unknown app"))
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		opts := scanOptions(body.AI, body.Consent)
		var rep dragnet.Report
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

		reportsMu.Lock()
		reports[target.ID] = rep
		reportsMu.Unlock()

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
		reportsMu.Lock()
		rep, ok := reports[id]
		reportsMu.Unlock()
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("no scan for this app yet"))
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})

	// Fix preview and apply share this lookup: a fix always belongs to a finding
	// from the last scan of a folder app, never to a hand-typed id.
	fixTarget := func(w http.ResponseWriter, r *http.Request) (store.App, dragnet.Finding, error) {
		var body struct {
			AppID     int64  `json:"appId"`
			FindingID string `json:"findingId"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<15)).Decode(&body); err != nil {
			return store.App{}, dragnet.Finding{}, err
		}
		apps, err := st.ListApps(r.Context())
		if err != nil {
			return store.App{}, dragnet.Finding{}, err
		}
		for _, a := range apps {
			if a.ID != body.AppID {
				continue
			}
			if a.Kind != "desktop" || strings.TrimSpace(a.Root) == "" {
				return a, dragnet.Finding{}, errors.New("only folder apps can be patched")
			}
			reportsMu.Lock()
			rep, ok := reports[a.ID]
			reportsMu.Unlock()
			if !ok {
				return a, dragnet.Finding{}, errors.New("scan the app before fixing it")
			}
			for _, f := range rep.Findings {
				if f.ID == body.FindingID {
					if !f.Autofix {
						return a, f, errors.New("this finding has no automatic fix")
					}
					return a, f, nil
				}
			}
			return a, dragnet.Finding{}, errors.New("unknown finding")
		}
		return store.App{}, dragnet.Finding{}, errors.New("unknown app")
	}

	mux.HandleFunc("POST /api/dragnet/fix/preview", func(w http.ResponseWriter, r *http.Request) {
		app, finding, err := fixTarget(w, r)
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
		app, finding, err := fixTarget(w, r)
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
	if os.Getenv("SENTINEL_AI_PROVIDER") == "ollama" {
		model := os.Getenv("SENTINEL_AI_MODEL")
		if model == "" {
			model = "qwen2.5:3b"
		}
		p := ai.Ollama(model)
		return dragnet.Options{AI: ai.New(p), Local: true, Consent: true}
	}
	p := ai.SentinelCloud()
	if p.APIKey == "" {
		return dragnet.Options{}
	}
	return dragnet.Options{AI: ai.New(p), Local: p.Local, Consent: consent}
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
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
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
