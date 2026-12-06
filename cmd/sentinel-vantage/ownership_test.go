package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/store"
)

// A loopback app needs no proof: reaching it already means being on that machine.
func TestOwnershipNotNeededForLoopback(t *testing.T) {
	core, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "l", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, core, http.MethodGet, "/api/vantage/ownership/"+itoa64(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d (%s)", res.StatusCode, payload)
	}
	var v ownershipView
	if err := json.Unmarshal(payload, &v); err != nil {
		t.Fatal(err)
	}
	if !v.Verified {
		t.Errorf("a loopback app was not considered proven: %+v", v)
	}
	if v.NeedsProof {
		t.Error("a loopback app was asked for a proof")
	}
}

// Minting returns the instructions a person can follow: the exact file, the
// exact body, the exact DNS record.
func TestOwnershipMintReturnsInstructions(t *testing.T) {
	core, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "p", Kind: "web", URL: "http://127.0.0.1:8091"})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/vantage/ownership/" + itoa64(app.ID)
	res, payload := call(t, core, http.MethodPost, path, map[string]any{})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("mint = %d (%s)", res.StatusCode, payload)
	}
	var v ownershipView
	if err := json.Unmarshal(payload, &v); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v.Token, "sv-") {
		t.Errorf("token = %q", v.Token)
	}
	if v.FilePath != "/.well-known/sentinel-vantage.txt" {
		t.Errorf("file path = %q", v.FilePath)
	}
	if !strings.Contains(v.FileBody, v.Token) {
		t.Errorf("the file body does not carry the token: %q", v.FileBody)
	}
	if v.DNSName != "_sentinel-vantage.127.0.0.1" {
		t.Errorf("dns name = %q", v.DNSName)
	}

	// Minting twice returns the same token: a reinstall must not invalidate a
	// published proof.
	res, payload2 := call(t, core, http.MethodPost, path, map[string]any{})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("second mint = %d", res.StatusCode)
	}
	var again ownershipView
	if err := json.Unmarshal(payload2, &again); err != nil {
		t.Fatal(err)
	}
	if again.Token != v.Token {
		t.Errorf("the token changed: %q -> %q", v.Token, again.Token)
	}
}

// A public address without a published proof is refused, and the refusal says
// what to publish. This is what stands between the tool and a stranger's site.
func TestPublicTargetIsRefusedWithoutProof(t *testing.T) {
	core, st := newCore(t)
	// A name that resolves to a public address, so the scope guard lets it
	// through and ownership is what stops it.
	app, err := st.CreateApp(context.Background(), store.App{Name: "pub", Kind: "web", URL: "http://one.one.one.one"})
	if err != nil {
		t.Fatal(err)
	}
	token := "sv-deadbeefdeadbeefdeadbeefdeadbeef"
	if _, err := st.UpdateApp(context.Background(), app.ID, store.AppPatch{OwnershipToken: &token}); err != nil {
		t.Fatal(err)
	}

	// The env var is what lets this install try a public target at all; the
	// token is what proves ownership. Without a published proof the run stops.
	t.Setenv("SENTINEL_VANTAGE_ALLOW_REMOTE", "1")
	res, payload := call(t, core, http.MethodPost, "/api/vantage/run",
		map[string]any{"appId": app.ID, "consent": true})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("run against a public target = %d, want 403 (%s)", res.StatusCode, payload)
	}
	if !strings.Contains(string(payload), "ownership") && !strings.Contains(string(payload), "proof") {
		t.Errorf("the refusal does not explain the missing proof: %s", payload)
	}
}

// A private target needs nothing: the scope guard already allows it.
func TestOwnershipNotNeededForPrivateRange(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.20", "::1"} {
		if NeedsProofForTest(t, host) {
			t.Errorf("%s was asked for a proof", host)
		}
	}
}

// NeedsProofForTest avoids exporting a helper only a test uses.
func NeedsProofForTest(t *testing.T, host string) bool {
	t.Helper()
	core, st := newCore(t)
	app, err := st.CreateApp(context.Background(), store.App{Name: "x" + host, Kind: "web", URL: "http://" + host + "/"})
	if err != nil {
		t.Fatal(err)
	}
	res, payload := call(t, core, http.MethodGet, "/api/vantage/ownership/"+itoa64(app.ID), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: status = %d (%s)", host, res.StatusCode, payload)
	}
	var v ownershipView
	if err := json.Unmarshal(payload, &v); err != nil {
		t.Fatal(err)
	}
	return v.NeedsProof
}
