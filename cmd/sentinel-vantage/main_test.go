package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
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
	os.Exit(m.Run())
}
