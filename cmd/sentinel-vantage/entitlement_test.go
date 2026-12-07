package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/overclock"
)

// useRealGate puts the real entitlement gate back for one test; TestMain opens it
// for the package.
func useRealGate(t *testing.T) {
	t.Helper()
	prev := entitlementCheck
	entitlementCheck = requireFeature
	t.Cleanup(func() { entitlementCheck = prev })
}

// testLicense mints a token with a key this test holds, and makes the core verify
// against that key instead of the shipped one. Nothing is written to disk.
func testLicense(t *testing.T, plan string, exp time.Time) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	prev := licenseKey
	licenseKey = pub
	t.Cleanup(func() { licenseKey = prev })

	token, err := overclock.Issue(priv, overclock.Claims{Email: "gate@test.invalid", Plan: plan, Exp: exp.Unix()})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return token
}

// assertLocked checks a gated route answers 402 with the feature and plan named.
// It returns true when the route answered 402.
func assertLocked(t *testing.T, base, path string, feature overclock.Feature) bool {
	t.Helper()
	code, body := doJSON(t, http.MethodPost, base+path, `{}`)
	if code != http.StatusPaymentRequired {
		return false
	}
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode 402 body %s: %v", body, err)
	}
	if got["feature"] != string(feature) {
		t.Fatalf("402 feature = %q, want %q; body: %s", got["feature"], feature, body)
	}
	if got["plan"] != overclock.PlanFree {
		t.Fatalf("402 plan = %q, want free; body: %s", got["plan"], body)
	}
	if got["error"] == "" {
		t.Fatalf("402 body %s has no error message", body)
	}
	return true
}

func TestLineupLockedOnFree(t *testing.T) {
	useRealGate(t)
	base := startTestCore(t)
	if !assertLocked(t, base, "/api/lineup/run", overclock.FeatureLineup) {
		t.Fatal("POST /api/lineup/run on a free install did not answer 402")
	}
}

func TestNightscopeLockedOnFree(t *testing.T) {
	useRealGate(t)
	base := startTestCore(t)
	if !assertLocked(t, base, "/api/nightscope/run", overclock.FeatureNightscope) {
		t.Fatal("POST /api/nightscope/run on a free install did not answer 402")
	}
}

// TestGatedRoutesMeasure is the demo number: how many gated routes lock on a fresh install.
func TestGatedRoutesMeasure(t *testing.T) {
	useRealGate(t)
	base := startTestCore(t)
	n := 0
	if assertLocked(t, base, "/api/lineup/run", overclock.FeatureLineup) {
		n++
	}
	if assertLocked(t, base, "/api/nightscope/run", overclock.FeatureNightscope) {
		n++
	}
	t.Logf("MEASURE: gated routes answering 402 on a free install: %d of 2", n)
	if n != 2 {
		t.Fatalf("gated routes answering 402 = %d, want 2", n)
	}
}

func TestLineupUnlockedWithLicence(t *testing.T) {
	useRealGate(t)
	base := startTestCore(t)
	token := testLicense(t, overclock.PlanOverclock, time.Now().Add(time.Hour))

	code, body := doJSON(t, http.MethodPost, base+"/api/license", `{"token":"`+token+`"}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/license = %d, want 200; body: %s", code, body)
	}
	// The body is invalid on purpose: the point is that the gate let it through.
	code, body = doJSON(t, http.MethodPost, base+"/api/lineup/run", `{}`)
	if code == http.StatusPaymentRequired {
		t.Fatalf("POST /api/lineup/run with a licence = 402; body: %s", body)
	}
}

func TestExpiredLicenceLocks(t *testing.T) {
	useRealGate(t)
	base := startTestCore(t)
	token := testLicense(t, overclock.PlanOverclock, time.Now().Add(-time.Hour))

	code, body := doJSON(t, http.MethodPost, base+"/api/license", `{"token":"`+token+`"}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("POST expired licence = %d, want 422; body: %s", code, body)
	}
	if !strings.Contains(string(body), `"reason":"expired"`) {
		t.Fatalf("expired body = %s, want reason expired", body)
	}
	if !assertLocked(t, base, "/api/lineup/run", overclock.FeatureLineup) {
		t.Fatal("lineup did not stay locked after an expired licence was refused")
	}
}
