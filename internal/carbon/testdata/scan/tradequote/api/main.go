// Command api serves the quote API and the built web app.
package main

import (
	"flag"
	"log"
	"net/http"
	"path/filepath"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	web := flag.String("web", "web/dist", "built frontend directory")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/quotes", listQuotes)
	mux.Handle("/", static(*web))
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func static(dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.ServeHTTP(w, r)
	})
}

func listQuotes(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(`[]`))
}

// computeQuote mirrors the browser pricing rules.
func computeQuote(basePrice, multiplier, taxRate float64, qty int) float64 {
	discount := 0.0
	if qty >= 500 {
		discount = 0.07
	} else if qty >= 100 {
		discount = 0.04
	}
	listPrice := basePrice * multiplier
	unit := listPrice * (1 - discount)
	total := unit * float64(qty)
	return total * (1 + taxRate)
}

// unused keeps filepath imported for the static handler's path join.
func unused() string { return filepath.Join("web", "dist") }
