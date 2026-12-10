package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
)

// TestMain opens the entitlement gate for the whole package, so the tests that
// are not about licensing (lineup, nightscope) keep reaching their handlers on a
// fresh store. Tests that are about licensing put the real gate back with
// useRealGate.
func TestMain(m *testing.M) {
	entitlementCheck = func(context.Context, *store.Store, overclock.Feature) error { return nil }
	// No test may reach the user's real Perimeter gateway on 127.0.0.1:7701. A
	// closed httptest address refuses immediately, so every core route sees "not
	// connected" instead of reading or mutating a live gateway.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	_ = os.Setenv("SENTINEL_PERIMETER_ADMIN", dead.URL)
	// The core opens the credential vault while building its handler. A macOS
	// test process would otherwise block on a Keychain prompt; the file backend
	// is the same vault without the UI.
	_ = os.Setenv("SENTINEL_VAULT_BACKEND", "file")
	// Never read or write the operator's real Nightscope secrets from a test.
	dir, err := os.MkdirTemp("", "sentinel-nightscope-test-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("SENTINEL_NIGHTSCOPE_SECRETS", filepath.Join(dir, "secrets.json"))
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
