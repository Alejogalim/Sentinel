package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyCreateReload(t *testing.T) {
	db := filepath.Join(t.TempDir(), "sentinel.db")
	t.Setenv("SENTINEL_DB", db)

	path := KeyPath()
	if want := filepath.Join(filepath.Dir(db), "witness.key"); path != want {
		t.Fatalf("KeyPath = %q, want %q", path, want)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("key file before first use: %v, want not exist", err)
	}

	first, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey first: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat key: %v", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		t.Fatalf("key mode = %04o, want 0600", mode)
	}

	second, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey second: %v", err)
	}
	if !first.Equal(second) {
		t.Fatal("second LoadOrCreateKey returned a different key")
	}

	// A second process has no memory, only the file: decoding it independently
	// must yield the same public key.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile key: %v", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("key file is not a PKCS#8 PRIVATE KEY PEM: %+v", block)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	reloaded, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("key file holds %T, want ed25519.PrivateKey", parsed)
	}
	if !bytes.Equal(PublicKeyPEM(reloaded), PublicKeyPEM(first)) {
		t.Fatal("reloaded key has a different public key")
	}

	if got := PublicKeyPEM(ed25519.PrivateKey("short")); got != nil {
		t.Fatalf("PublicKeyPEM(short key) = %q, want nil", got)
	}
}

func TestKeyLoosePermissionsWarnButLoad(t *testing.T) {
	db := filepath.Join(t.TempDir(), "sentinel.db")
	t.Setenv("SENTINEL_DB", db)

	key, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	if err := os.Chmod(KeyPath(), 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}

	// The mode is wrong but the key is still the user's own: warn, do not fail.
	again, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey on loose permissions: %v", err)
	}
	if !key.Equal(again) {
		t.Fatal("loose permissions changed the key")
	}
}

func TestKeyRejectsGarbageFile(t *testing.T) {
	db := filepath.Join(t.TempDir(), "sentinel.db")
	t.Setenv("SENTINEL_DB", db)
	if err := os.WriteFile(KeyPath(), []byte("not a key\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := LoadOrCreateKey(); err == nil {
		t.Fatal("garbage key file accepted, want error")
	}
}
