package perimeter

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/maze"
)

// writeReloadBundle writes one signed bundle and its public key, stamped with a
// modification time so the watcher sees a newer file than the last one.
func writeReloadBundle(t *testing.T, dir, name, app string, priv ed25519.PrivateKey, canary string, mod time.Time) string {
	t.Helper()
	build := maze.Build(app, nil, []maze.Decoy{{
		Route:  "/api/_v7/ledger-alias",
		Kind:   maze.DecoyEndpoint,
		Body:   `{"alias":"` + canary + `"}`,
		Canary: canary,
	}}, "All rights reserved.", mod)
	signed, err := maze.Approve(build, priv)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	out := Bundle{
		V: signed.V, App: signed.App, Rotation: signed.Rotation, SignedAt: signed.SignedAt,
		Files: signed.Files, Signature: signed.Signature,
		Decoys: []Decoy{{
			Route: signed.Decoys[0].Route, Kind: signed.Decoys[0].Kind,
			Body: signed.Decoys[0].Body, Canary: signed.Decoys[0].Canary,
		}},
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".bundle.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strings.TrimSuffix(path, ".json")+".pub.pem", maze.PublicKeyPEM(priv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
	return path
}

// breakSignature rewrites a valid bundle with a signature that cannot verify,
// newest by modification time.
func breakSignature(t *testing.T, path string, mod time.Time) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Signature = "AAAA"
	broken, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, broken, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

func waitBundle(t *testing.T, g *Gateway, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if g.servedBundle().Signature == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("served signature = %q, want %q", g.servedBundle().Signature, want)
}

// A republished bundle replaces the served one without a restart, and a file
// whose signature does not verify never replaces it.
func TestBundleReloadSwapsAndKeepsTheOldOneOnBadSignature(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	app := "tradequote"
	base := time.Now().Add(-time.Minute)

	first := writeReloadBundle(t, dir, "first", app, priv, "canaryFirst1", base)
	firstBundle, err := LoadBundle(first)
	if err != nil {
		t.Fatalf("LoadBundle first: %v", err)
	}

	g, err := NewGateway(testConfig("http://up.example"), DefaultModel(),
		NewKeyer([]byte("test-secret")), events.NewBus(), HonestOnlyBundle(app, ""), nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.WatchBundle(ctx, dir, "", app, 10*time.Millisecond)

	waitBundle(t, g, firstBundle.Signature)

	second := writeReloadBundle(t, dir, "second", app, priv, "canarySecond2", base.Add(time.Second))
	secondBundle, err := LoadBundle(second)
	if err != nil {
		t.Fatalf("LoadBundle second: %v", err)
	}
	waitBundle(t, g, secondBundle.Signature)

	breakSignature(t, second, base.Add(2*time.Second))
	time.Sleep(120 * time.Millisecond)
	if got := g.servedBundle().Signature; got != secondBundle.Signature {
		t.Fatalf("a bad signature replaced the served bundle: got %q, want the previous %q", got, secondBundle.Signature)
	}
	if len(g.servedBundle().Decoys) != 1 || g.servedBundle().Decoys[0].Canary != "canarySecond2" {
		t.Fatalf("kept bundle = %+v, want the second bundle's decoy", g.servedBundle())
	}
}
