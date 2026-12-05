// Command sentinel-perimeter runs the Sentinel gateway: a reverse proxy in
// front of the protected app plus an admin API for health and, later,
// detection events and the response ladder.
package main

import (
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"

	"github.com/Alejogalim/sentinel/internal/events"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	listen := env("PERIMETER_LISTEN", ":8000")
	upstream := env("PERIMETER_UPSTREAM", "http://localhost:8080")
	admin := env("PERIMETER_ADMIN", ":7701")

	target, err := url.Parse(upstream)
	if err != nil {
		log.Fatalf("perimeter: bad upstream %q: %v", upstream, err)
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	bus := events.NewBus()

	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	adminMux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		events.ServeSSE(w, r, bus)
	})

	proxySrv := &http.Server{Addr: listen, Handler: proxy}
	adminSrv := &http.Server{Addr: admin, Handler: adminMux}

	log.Printf("perimeter: proxying %s -> %s", listen, upstream)
	log.Printf("perimeter: admin on %s", admin)

	errc := make(chan error, 2)
	go func() { errc <- proxySrv.ListenAndServe() }()
	go func() { errc <- adminSrv.ListenAndServe() }()
	log.Fatalf("perimeter: %v", <-errc)
}
