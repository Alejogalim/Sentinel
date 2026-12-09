package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestListenAddr(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://127.0.0.1:7700", "127.0.0.1:7700"},
		{"http://localhost:7710", "127.0.0.1:7710"},
		{"http://127.0.0.1", "127.0.0.1:7700"},
		{"not a url", "127.0.0.1:7700"},
	}
	for _, c := range cases {
		if got := listenAddr(c.in); got != c.want {
			t.Errorf("listenAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFindNucleusBinaryFromEnv(t *testing.T) {
	name := "sentinel-nucleus"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SENTINEL_NUCLEUS_BIN", path)
	got, err := findNucleusBinary()
	if err != nil {
		t.Fatalf("findNucleusBinary: %v", err)
	}
	if got != path {
		t.Fatalf("got %q, want %q", got, path)
	}
}

func TestFindNucleusBinaryRejectsMissingOverride(t *testing.T) {
	t.Setenv("SENTINEL_NUCLEUS_BIN", filepath.Join(t.TempDir(), "nope"))
	if _, err := findNucleusBinary(); err == nil {
		t.Fatal("a missing SENTINEL_NUCLEUS_BIN was accepted")
	}
}

func TestSupervisorHealth(t *testing.T) {
	var ok bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		if !ok {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := &nucleusSupervisor{url: srv.URL}
	if s.healthy(context.Background()) {
		t.Fatal("healthy before ready")
	}
	ok = true
	if !s.healthy(context.Background()) {
		t.Fatal("not healthy after ready")
	}
	if err := s.waitHealthy(context.Background(), 200*time.Millisecond); err != nil {
		t.Fatalf("waitHealthy: %v", err)
	}
}

func TestNewSupervisorDoesNotClaimRemote(t *testing.T) {
	t.Setenv("SENTINEL_NUCLEUS_URL", "https://nucleus.example.com")
	if got := newNucleusSupervisor(); got != nil {
		t.Fatalf("remote nucleus got a local supervisor: %+v", got)
	}
	t.Setenv("SENTINEL_NUCLEUS_URL", "http://127.0.0.1:7700")
	if got := newNucleusSupervisor(); got == nil {
		t.Fatal("loopback nucleus did not get a supervisor")
	}
}
