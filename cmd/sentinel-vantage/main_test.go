package main

import (
	"context"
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
	os.Exit(m.Run())
}
