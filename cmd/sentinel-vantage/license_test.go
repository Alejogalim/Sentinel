package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/overclock"
	"github.com/Alejogalim/sentinel/internal/store"
)

// devLicenseKey loads Nucleus's signing key so the test can mint tokens the
// shipped public key accepts. Vantage itself never holds a private key.
func devLicenseKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	path := strings.TrimSpace(os.Getenv("SENTINEL_LICENSE_KEY"))
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Skipf("no home dir and no $SENTINEL_LICENSE_KEY: %v", err)
		}
		path = filepath.Join(home, ".config", "sentinel", "license.key")
	}
	priv, err := overclock.LoadPrivateKey(path)
	if err != nil {
		t.Skipf("no signing key at %s: %v", path, err)
	}
	return priv
}

// freePort reserves an ephemeral port and releases it, so startCore can bind a
// known address: guard compares Host against the port it was configured with.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	return port
}

// startTestCore runs the real core server against an in-memory store.
func startTestCore(t *testing.T) string {
	t.Helper()
	port := freePort(t)
	t.Setenv("SENTINEL_CORE_ADDR", "127.0.0.1:"+port)

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	ui := fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html>")}}
	srv, err := startCore(st, events.NewBus(), ui)
	if err != nil {
		t.Fatalf("startCore: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = st.Close()
	})
	return "http://127.0.0.1:" + port
}

// doJSON sends one request and returns the status and body.
func doJSON(t *testing.T, method, url, body string) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read body: %v", method, url, err)
	}
	return resp.StatusCode, b
}

func statusOf(t *testing.T, b []byte) overclock.Status {
	t.Helper()
	var st overclock.Status
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("decode status %s: %v", b, err)
	}
	return st
}

// tamper flips one byte of the signature, keeping the token well formed so
// Verify reaches the signature check instead of failing on the base64.
func tamper(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q is not a three-part token", token)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	sig[0] ^= 0xff
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	return strings.Join(parts, ".")
}

// TestLicenseActivation walks the activation state machine end to end. Tokens
// are minted locally with overclock.Issue and checked by the running core with
// the embedded public key: nothing here touches the network, which is the point
// — activation has to work offline.
func TestLicenseActivation(t *testing.T) {
	priv := devLicenseKey(t)
	base := startTestCore(t)

	// Fresh install: Free, every gated feature locked.
	code, body := doJSON(t, http.MethodGet, base+"/api/license", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/license = %d, want 200; body: %s", code, body)
	}
	free := statusOf(t, body)
	// Note: overclock.Describe treats exp==0 as "never expires", so a Free
	// status reports Active:true. The UI should read Plan, not Active, for
	// "is this a paid licence"; the gated lists are what drive locking.
	if free.Plan != overclock.PlanFree {
		t.Fatalf("fresh status = %+v, want plan free", free)
	}
	if len(free.Unlocked) != 0 || len(free.Locked) != len(overclock.Gated) {
		t.Fatalf("fresh status unlocked=%v locked=%v, want all locked", free.Unlocked, free.Locked)
	}

	// Expired: 422 with expired wording, and nothing is stored.
	expired, err := overclock.Issue(priv, overclock.Claims{
		Email: "a@b.c", Plan: overclock.PlanOverclock, Exp: time.Now().Add(-time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("Issue expired: %v", err)
	}
	code, body = doJSON(t, http.MethodPost, base+"/api/license", `{"token":"`+expired+`"}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("POST expired = %d, want 422; body: %s", code, body)
	}
	if !strings.Contains(strings.ToLower(string(body)), "expired") {
		t.Fatalf("expired body = %s, want it to mention expiry", body)
	}
	if !strings.Contains(string(body), `"reason":"expired"`) {
		t.Fatalf("expired body = %s, want reason expired", body)
	}

	// Tampered: 422 with signature wording, and nothing is stored.
	valid, err := overclock.Issue(priv, overclock.Claims{
		Email: "a@b.c", Plan: overclock.PlanOverclock, Exp: time.Now().Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("Issue valid: %v", err)
	}
	code, body = doJSON(t, http.MethodPost, base+"/api/license", `{"token":"`+tamper(t, valid)+`"}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("POST tampered = %d, want 422; body: %s", code, body)
	}
	if !strings.Contains(strings.ToLower(string(body)), "signature") {
		t.Fatalf("tampered body = %s, want it to mention the signature", body)
	}
	_, body = doJSON(t, http.MethodGet, base+"/api/license", "")
	if st := statusOf(t, body); st.Plan != overclock.PlanFree {
		t.Fatalf("status after rejected activations = %+v, want free", st)
	}

	// Valid: stored, and every gated feature unlocks.
	code, body = doJSON(t, http.MethodPost, base+"/api/license", `{"token":"`+valid+`"}`)
	if code != http.StatusOK {
		t.Fatalf("POST valid = %d, want 200; body: %s", code, body)
	}
	activated := statusOf(t, body)
	if activated.Plan != overclock.PlanOverclock || !activated.Active {
		t.Fatalf("activated status = %+v, want an active overclock licence", activated)
	}
	if len(activated.Unlocked) != len(overclock.Gated) || len(activated.Locked) != 0 {
		t.Fatalf("activated unlocked=%v locked=%v, want everything unlocked", activated.Unlocked, activated.Locked)
	}

	// The status survives a separate request: it came from the store.
	code, body = doJSON(t, http.MethodGet, base+"/api/license", "")
	if code != http.StatusOK {
		t.Fatalf("GET after activation = %d, want 200; body: %s", code, body)
	}
	got := statusOf(t, body)
	if got.Plan != overclock.PlanOverclock || got.Email != "a@b.c" || !got.Active {
		t.Fatalf("stored status = %+v, want overclock for a@b.c", got)
	}

	// DELETE deactivates: Free again, everything locked.
	code, body = doJSON(t, http.MethodDelete, base+"/api/license", "")
	if code != http.StatusOK {
		t.Fatalf("DELETE /api/license = %d, want 200; body: %s", code, body)
	}
	deactivated := statusOf(t, body)
	if deactivated.Plan != overclock.PlanFree {
		t.Fatalf("deactivated status = %+v, want plan free", deactivated)
	}
	if len(deactivated.Unlocked) != 0 || len(deactivated.Locked) != len(overclock.Gated) {
		t.Fatalf("deactivated unlocked=%v locked=%v, want all locked", deactivated.Unlocked, deactivated.Locked)
	}
	_, body = doJSON(t, http.MethodGet, base+"/api/license", "")
	if st := statusOf(t, body); st.Plan != overclock.PlanFree {
		t.Fatalf("status after DELETE = %+v, want free", st)
	}
}

func TestLicenseReason(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{overclock.ErrExpired, "expired"},
		{overclock.ErrSignature, "signature"},
		{overclock.ErrMalformed, "malformed"},
		{overclock.ErrPlan, "plan"},
		{io.EOF, "invalid"},
	}
	for _, c := range cases {
		if got := licenseReason(c.err); got != c.want {
			t.Fatalf("licenseReason(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
