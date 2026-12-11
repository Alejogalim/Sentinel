package maze

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	return pub, priv
}

func testDecoys() []Decoy {
	return DraftFromTemplates("Tradequote", tradequoteRoutes(), []string{"resolveTenantLedgerAliasV7"}).Decoys
}

func TestBundleBuildSaveLoadApprove(t *testing.T) {
	pub, priv := testKey(t)
	now := time.Date(2026, 12, 6, 21, 30, 0, 0, time.UTC)

	b := Build("Tradequote", tradequoteRoutes(), testDecoys(), "Free tier - copying not permitted", now)
	if b.V != 1 || b.App != "Tradequote" {
		t.Fatalf("Build header = v%d app %q", b.V, b.App)
	}
	if b.Rotation != "2026-12-06" {
		t.Errorf("rotation = %q, want 2026-12-06", b.Rotation)
	}
	if len(b.Files) == 0 {
		t.Fatal("Build produced no honest files")
	}
	if b.Signature != "" {
		t.Error("Build signed the bundle; signing belongs to Approve")
	}

	signed, err := Approve(b, priv)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if signed.Signature == "" {
		t.Fatal("Approve returned an unsigned bundle")
	}
	if err := VerifyBundle(signed, pub); err != nil {
		t.Fatalf("VerifyBundle after Approve: %v", err)
	}

	path := filepath.Join(t.TempDir(), "maze.bundle.json")
	if err := Save(path, signed); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Errorf("bundle mode = %o, want 644", perm)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\n  \"v\": 1") {
		t.Errorf("bundle is not indented JSON:\n%s", raw)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Signature != signed.Signature || loaded.App != signed.App || loaded.Rotation != signed.Rotation {
		t.Errorf("Load changed the bundle: %+v", loaded)
	}
	if signed.SignedAt == "" {
		t.Error("Approve did not record the real signing time")
	}
	if _, err := time.Parse(time.RFC3339, signed.SignedAt); err != nil {
		t.Errorf("signedAt = %q, want RFC3339: %v", signed.SignedAt, err)
	}
	if loaded.SignedAt != signed.SignedAt {
		t.Errorf("Load lost signedAt: %q vs %q", loaded.SignedAt, signed.SignedAt)
	}
	if err := VerifyBundle(loaded, pub); err != nil {
		t.Fatalf("VerifyBundle after round trip: %v", err)
	}
}

func TestBundleLoadRejectsBadShape(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		body string
		want string
	}{
		{"wrong version", `{"v":2,"app":"tradequote","signature":"c2ln"}`, "v=2"},
		{"missing signature", `{"v":1,"app":"tradequote"}`, "unsigned"},
		{"not json", `{`, "parsing bundle"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestBundleVerifyRejectsTamperedDecoy(t *testing.T) {
	pub, priv := testKey(t)
	b, err := Approve(Build("Tradequote", tradequoteRoutes(), testDecoys(), "license", time.Now()), priv)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if err := VerifyBundle(b, pub); err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}

	b.Decoys[0].Body += " tampered"
	if err := VerifyBundle(b, pub); err == nil {
		t.Fatal("VerifyBundle accepted a tampered decoy")
	}
}

func TestBundleSigning(t *testing.T) {
	pub, priv := testKey(t)
	_, otherPriv := testKey(t)
	unsigned := Build("Tradequote", tradequoteRoutes(), testDecoys(), "license", time.Now())

	t.Run("unsigned fails", func(t *testing.T) {
		if err := VerifyBundle(unsigned, pub); err == nil {
			t.Fatal("VerifyBundle accepted an unsigned bundle")
		}
	})

	t.Run("wrong key fails", func(t *testing.T) {
		wrong, err := Approve(unsigned, otherPriv)
		if err != nil {
			t.Fatalf("Approve with wrong key: %v", err)
		}
		if err := VerifyBundle(wrong, pub); err == nil {
			t.Fatal("VerifyBundle accepted a bundle signed by another key")
		}
	})

	t.Run("correct key passes", func(t *testing.T) {
		good, err := Approve(unsigned, priv)
		if err != nil {
			t.Fatalf("Approve: %v", err)
		}
		if err := VerifyBundle(good, pub); err != nil {
			t.Fatalf("VerifyBundle: %v", err)
		}
	})
}

func TestBundleApproveRejectsUnusableDrafts(t *testing.T) {
	_, priv := testKey(t)
	cases := []struct {
		name string
		b    Bundle
		want string
	}{
		{"no version", Bundle{App: "x", Files: map[string]string{"AGENTS.md": "x"}}, "v=0"},
		{"no app", Bundle{V: 1, Files: map[string]string{"AGENTS.md": "x"}}, "without an app"},
		{"no honest files", Bundle{V: 1, App: "x"}, "without honest files"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Approve(tc.b, priv)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Approve error = %v, want %q", err, tc.want)
			}
		})
	}

	badKey := make([]byte, ed25519.PrivateKeySize-1)
	if _, err := Approve(Build("x", nil, testDecoys(), "l", time.Now()), badKey); err == nil {
		t.Fatal("Approve accepted a short private key")
	}
}

func TestBundleSaveErrorIsWrapped(t *testing.T) {
	err := Save(filepath.Join(t.TempDir(), "missing", "maze.bundle.json"), Bundle{})
	if err == nil || !strings.Contains(err.Error(), "writing bundle") {
		t.Fatalf("Save error = %v, want a wrapped write error", err)
	}
}

// TestBundleJSONShape keeps us honest about the docs/archive/WORKFLOW.md contract: keys and types
// the other side reads must not drift.
func TestBundleJSONShape(t *testing.T) {
	b := Bundle{V: 1, App: "tradequote", Rotation: "2026-12-06", Files: map[string]string{"AGENTS.md": "x"}, Decoys: []Decoy{{Route: "/api/x", Kind: "endpoint", Body: "b", Canary: "c"}}}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"v", "app", "rotation", "files", "decoys", "signature"} {
		if _, ok := got[key]; !ok {
			t.Errorf("bundle JSON lacks %q: %s", key, raw)
		}
	}
}

// The bundle served by Perimeter uses the same honest-file generator Fortify
// writes into the app: the canonical address is the public one, robots.txt names
// no private path, and both carry the visible footer a later run can recognise.
func TestBuildUsesTheFortifyHonestGenerator(t *testing.T) {
	b := BuildWithHome("Tradequote", tradequoteRoutes(), nil,
		"All rights reserved.", "legal@tradequote.example.org",
		"https://tradequote.example.org/app", time.Now())

	if len(b.Files) != 3 {
		t.Fatalf("honest files = %d, want 3", len(b.Files))
	}
	robots := b.Files["robots.txt"]
	for _, private := range []string{"/admin", "/debug", "/internal"} {
		if strings.Contains(robots, private) {
			t.Errorf("robots.txt names the private path %s:\n%s", private, robots)
		}
	}
	if !strings.Contains(robots, "# "+GeneratedFooter("Tradequote")) {
		t.Errorf("robots.txt has no generated footer:\n%s", robots)
	}
	llms := b.Files["llms.txt"]
	if !strings.Contains(llms, "https://tradequote.example.org/app/") {
		t.Errorf("llms.txt does not name the public canonical address:\n%s", llms)
	}
	if !strings.Contains(llms, GeneratedFooter("Tradequote")) {
		t.Errorf("llms.txt has no generated footer:\n%s", llms)
	}
	if !strings.Contains(b.Files["AGENTS.md"], "<legal@tradequote.example.org>") {
		t.Errorf("AGENTS.md does not name the contact:\n%s", b.Files["AGENTS.md"])
	}
}
