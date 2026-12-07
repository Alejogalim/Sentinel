package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/overclock"
)

// postLicense sends body to POST /license through the real mux, as the admin.
func postLicense(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	t.Setenv("NUCLEUS_ADMIN_TOKEN", "test-admin")
	return postLicenseAs(t, "Bearer test-admin", body)
}

// postLicenseAs sends body with the given Authorization header; "" sends none.
func postLicenseAs(t *testing.T, auth, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/license", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	routes(nil, nil).ServeHTTP(rec, req)
	return rec
}

// TestLicenseNeedsAdminToken: POST /license signs for the operator only. Unset
// means off (503), a missing or wrong token is refused (401), the right one signs.
func TestLicenseNeedsAdminToken(t *testing.T) {
	writeKeyFile(t)
	body := `{"email":"a@b.c","plan":"overclock"}`

	t.Setenv("NUCLEUS_ADMIN_TOKEN", "")
	if rec := postLicenseAs(t, "Bearer anything", body); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("env unset: status = %d, want 503; body: %s", rec.Code, rec.Body)
	}

	t.Setenv("NUCLEUS_ADMIN_TOKEN", "test-admin")
	if rec := postLicenseAs(t, "", body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no header: status = %d, want 401; body: %s", rec.Code, rec.Body)
	}
	if rec := postLicenseAs(t, "Bearer wrong", body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: status = %d, want 401; body: %s", rec.Code, rec.Body)
	}
	if rec := postLicenseAs(t, "Bearer test-admin", body); rec.Code != http.StatusOK {
		t.Fatalf("right token: status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
}

// writeKeyFile writes a fresh Ed25519 key where SENTINEL_LICENSE_KEY points, so
// tests do not need the machine's real signing key.
func writeKeyFile(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	path := filepath.Join(t.TempDir(), "license.key")
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	t.Setenv("SENTINEL_LICENSE_KEY", path)
	return path, pub
}

// TestIssueLicenseVerifiesWithEmbeddedKey is the contract that makes activation
// work offline: Nucleus signs with the private key on this machine, and a token
// it returns verifies with the public key compiled into Vantage.
func TestIssueLicenseVerifiesWithEmbeddedKey(t *testing.T) {
	if _, err := overclock.LoadPrivateKey(licenseKeyPath()); err != nil {
		t.Skipf("no signing key at %s: %v", licenseKeyPath(), err)
	}

	rec := postLicense(t, `{"email":"a@b.c","plan":"overclock","days":365}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}

	var resp licenseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Email != "a@b.c" || resp.Plan != overclock.PlanOverclock {
		t.Fatalf("response = %+v, want email a@b.c and plan overclock", resp)
	}

	claims, err := overclock.Verify(overclock.PublicKey, resp.Token, time.Now())
	if err != nil {
		t.Fatalf("Verify(embedded key): %v", err)
	}
	if claims.Email != "a@b.c" {
		t.Fatalf("claims.email = %q, want a@b.c", claims.Email)
	}
	if claims.Plan != overclock.PlanOverclock {
		t.Fatalf("claims.plan = %q, want overclock", claims.Plan)
	}
	if claims.Exp != resp.Exp {
		t.Fatalf("claims.exp = %d, response exp = %d; want the same instant", claims.Exp, resp.Exp)
	}
	want := time.Now().Add(365 * 24 * time.Hour).Unix()
	if diff := resp.Exp - want; diff < -60 || diff > 60 {
		t.Fatalf("exp = %d, want about %d (365 days from now)", resp.Exp, want)
	}
}

func TestIssueLicenseDefaultsAndCapsExpiry(t *testing.T) {
	writeKeyFile(t)

	// No days: the default is a year.
	rec := postLicense(t, `{"email":"a@b.c","plan":"overclock"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	var resp licenseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	want := time.Now().Add(defaultLicenseDays * 24 * time.Hour).Unix()
	if diff := resp.Exp - want; diff < -60 || diff > 60 {
		t.Fatalf("exp = %d, want about %d (default %d days)", resp.Exp, want, defaultLicenseDays)
	}

	// A huge days value is capped rather than refused, so the demo can ask for
	// "as long as possible" and get a sane licence.
	rec = postLicense(t, `{"email":"a@b.c","plan":"overclock","days":36500}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("capped status = %d, want 200; body: %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode capped response: %v", err)
	}
	want = time.Now().Add(maxLicenseDays * 24 * time.Hour).Unix()
	if diff := resp.Exp - want; diff < -60 || diff > 60 {
		t.Fatalf("capped exp = %d, want about %d (%d days)", resp.Exp, want, maxLicenseDays)
	}
}

func TestIssueLicenseBadPlan(t *testing.T) {
	writeKeyFile(t)

	rec := postLicense(t, `{"email":"a@b.c","plan":"platinum"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "platinum") {
		t.Fatalf("body = %s, want it to name the rejected plan", rec.Body)
	}
}

func TestIssueLicenseMissingKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent", "license.key")
	t.Setenv("SENTINEL_LICENSE_KEY", path)

	rec := postLicense(t, `{"email":"a@b.c","plan":"overclock"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, path) {
		t.Fatalf("body = %s, want it to name the missing path %s", body, path)
	}
	if !strings.Contains(body, "openssl") {
		t.Fatalf("body = %s, want instructions for creating a key", body)
	}
}

func TestIssueLicenseOversizedBody(t *testing.T) {
	writeKeyFile(t)

	body := `{"email":"` + strings.Repeat("a", 1<<17) + `"}`
	rec := postLicense(t, body)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 400 or 413; body: %s", rec.Code, rec.Body)
	}
}

func TestHealthzStillWorks(t *testing.T) {
	rec := httptest.NewRecorder()
	routes(nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "ok" {
		t.Fatalf("body = %q, want ok", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/plain; charset=utf-8", ct)
	}
}
