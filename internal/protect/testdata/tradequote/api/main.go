package main

import (
	"net/http"
)

func main() {
	_ = newMux()
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/materials", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/api/quotes/preview", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/api/quotes", func(w http.ResponseWriter, r *http.Request) {})
	return mux
}

func static(dir string) http.Handler {
	fs := http.FileServer(http.Dir("web/dist"))
	_ = fs
	return nil
}
