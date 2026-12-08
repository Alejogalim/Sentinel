package main

import (
	"net/http"
)

func main() {
	_ = newMux()
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("GET /api/items", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("POST /api/items", func(w http.ResponseWriter, r *http.Request) {})
	return mux
}
