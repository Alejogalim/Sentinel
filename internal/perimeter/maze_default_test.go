package perimeter

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
	"github.com/Alejogalim/sentinel/internal/maze"
)

// writeSignedBundle writes an approved bundle the way Vantage's approve route
// does: <name>.bundle.json signed by a fresh key, with <name>.bundle.pub.pem
// beside it. The file's modification time is set so discovery order is known.
func writeSignedBundle(t *testing.T, dir, name, app string, mod time.Time) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	decoys := []maze.Decoy{{
		Route:  "/api/_v7/ledger-alias",
		Kind:   maze.DecoyEndpoint,
		Body:   `{"alias":"mark-` + name + `"}`,
		Canary: "mark-" + name,
	}}
	draft := maze.Build(app, nil, decoys, "All rights reserved.", mod)
	signed, err := maze.Approve(draft, priv)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	path := filepath.Join(dir, name+".bundle.json")
	if err := maze.Save(path, signed); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".bundle.pub.pem"), maze.PublicKeyPEM(priv), 0o644); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	return path
}

func TestDiscoverBundlePicksNewestVerifying(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeSignedBundle(t, dir, "old", "Tradequote", now.Add(-2*time.Hour))
	want := writeSignedBundle(t, dir, "mid", "Tradequote", now.Add(-time.Hour))

	// Newest of all, but it cannot be proven: an unsigned bundle with a key beside it.
	_, strayPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := filepath.Join(dir, "unsigned.bundle.json")
	if err := maze.Save(unsigned, maze.Build("Tradequote", nil, nil, "l", now)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unsigned.bundle.pub.pem"), maze.PublicKeyPEM(strayPriv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unsigned, now, now); err != nil {
		t.Fatal(err)
	}
	// And a file that is not JSON at all, newer still.
	garbage := filepath.Join(dir, "garbage.bundle.json")
	if err := os.WriteFile(garbage, []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(garbage, now.Add(time.Minute), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	b, path, err := DiscoverBundle(dir, "Tradequote")
	if err != nil {
		t.Fatalf("DiscoverBundle: %v", err)
	}
	if path != want {
		t.Fatalf("path = %s, want the newest verifying bundle %s", path, want)
	}
	if b.App != "Tradequote" || len(b.Decoys) != 1 {
		t.Fatalf("bundle = app %q with %d decoys, want Tradequote with 1", b.App, len(b.Decoys))
	}
}

func TestDiscoverBundlePrefersApp(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	tradequote := writeSignedBundle(t, dir, "tq", "Tradequote", now.Add(-2*time.Hour))
	writeSignedBundle(t, dir, "other", "Otherapp", now.Add(-time.Hour))

	_, path, err := DiscoverBundle(dir, "tradequote")
	if err != nil {
		t.Fatalf("DiscoverBundle(tradequote): %v", err)
	}
	if path != tradequote {
		t.Fatalf("app match path = %s, want %s even though it is older", path, tradequote)
	}

	// An app with no bundle of its own gets none: another app's decoys would
	// carry the wrong canaries and the wrong slug.
	if _, _, err := DiscoverBundle(dir, "unknown"); !errors.Is(err, ErrNoBundle) {
		t.Fatalf("DiscoverBundle(unknown) error = %v, want ErrNoBundle", err)
	}
	// Neither does an install that never said which app it protects.
	if _, _, err := DiscoverBundle(dir, ""); !errors.Is(err, ErrNoApp) {
		t.Fatalf("DiscoverBundle(\"\") error = %v, want ErrNoApp", err)
	}
}

func TestDiscoverBundleEmptyDir(t *testing.T) {
	if _, _, err := DiscoverBundle(t.TempDir(), "x"); !errors.Is(err, ErrNoBundle) {
		t.Fatalf("empty dir error = %v, want ErrNoBundle", err)
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, _, err := DiscoverBundle(missing, ""); !errors.Is(err, ErrNoBundle) {
		t.Fatalf("missing dir error = %v, want ErrNoBundle", err)
	}
}

// A fresh machine with no approved bundle serves notices and nothing else: no
// decoy is served, and no stub canary reaches a reader or a crawler.
func TestHonestOnlyBundleServesNoticesNoDecoys(t *testing.T) {
	t.Setenv("SENTINEL_AI_KEY", "")
	b := HonestOnlyBundle("Tradequote", "")
	if len(b.Decoys) != 0 {
		t.Fatalf("honest-only bundle has %d decoys, want none", len(b.Decoys))
	}

	stubCount := 0
	for name, body := range b.Files {
		stubCount += strings.Count(body, "stub-canary")
		if strings.Contains(body, "stub-canary") {
			t.Errorf("%s carries a stub canary", name)
		}
	}
	t.Logf("MEASURE: default install decoys served: %d (stub canaries: %d)", len(b.Decoys), stubCount)

	g, err := NewGateway(testConfig(testUpstream(t).URL), &Model{B: -10}, NewKeyer([]byte("test-secret")), events.NewBus(), b, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	g.tarpitDelay = time.Millisecond

	rec := do(g, "GET", "http://gw/llms.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /llms.txt: status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Tradequote") {
		t.Fatalf("/llms.txt does not name the app: %q", rec.Body.String())
	}

	rec = do(g, "GET", "http://gw/api/_v7/ledger-alias")
	if strings.Contains(rec.Body.String(), "stub-canary") || strings.Contains(rec.Body.String(), "ledger-alias") {
		t.Fatalf("ledger-alias answered with decoy content: %q", rec.Body.String())
	}
}

func TestHonestOnlyBundleDefaults(t *testing.T) {
	b := HonestOnlyBundle("  ", "")
	if b.App != "this app" {
		t.Fatalf("app = %q, want %q", b.App, "this app")
	}
	if !strings.Contains(b.Files["llms.txt"], maze.Contact) {
		t.Fatal("empty contact did not fall back to the placeholder")
	}
}
