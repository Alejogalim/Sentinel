package adversary

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// edgeServer answers the shapes a real server sends that used to be able to
// crash a parser: empty bodies, numbers that overflow int64, null fields, cookies
// without a name, and JWT-shaped strings with the wrong number of parts.
func edgeServer() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/empty", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("/api/weird", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":1e309,"email":null,"role":[1,2]}`)
	})
	mux.HandleFunc("/api/array", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[{"id":"abc"},{"id":9223372036854775807}]`)
	})
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":0,"email":"x"}`)
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(400)
			return
		}
		fmt.Fprint(w, `{"data":null}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "", Value: ""})
		http.SetCookie(w, &http.Cookie{Name: "jwt", Value: "a.b"})
		http.SetCookie(w, &http.Cookie{Name: "t2", Value: "....."})
		http.SetCookie(w, &http.Cookie{Name: "t3", Value: "eyJhbGciOiJIUzI1NiJ9.e30.x"})
		fmt.Fprint(w, `<html><form method="post" action="/api/empty"></form><a href="/api/weird?url=http://x&file=y">x</a></html>`)
	})
	return mux
}

func TestEdgeCasesNoPanic(t *testing.T) {
	srv := httptest.NewServer(edgeServer())
	defer srv.Close()
	for _, opts := range []Options{{}, {Deep: true}, {Deep: true, Intrusive: true}} {
		rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, opts)
		if err != nil {
			t.Fatalf("Run(%+v): %v", opts, err)
		}
		t.Logf("opts=%+v score=%d findings=%d req=%d", opts, rep.Score, len(rep.Findings), rep.Requests)
	}
}
