package main

import (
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
	"strings"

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

// allowedOrigins are the only browser origins allowed to call the core API.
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
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			writeError(w, http.StatusUnsupportedMediaType, errors.New("content-type must be application/json"))
			return
		}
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
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			writeError(w, http.StatusUnsupportedMediaType, errors.New("content-type must be application/json"))
			return
		}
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
func guard(port string, next http.Handler) http.Handler {
	loopback := "127.0.0.1:" + port
	local := "localhost:" + port
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != loopback && r.Host != local {
			writeError(w, http.StatusForbidden, errors.New("forbidden host"))
			return
		}
		origin := r.Header.Get("Origin")
		if allowedOrigins[origin] {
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
