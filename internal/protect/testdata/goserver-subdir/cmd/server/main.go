package main

import (
	"net/http"
)

func main() {
	_ = newMux()
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.Dir("public")))
	return mux
}
