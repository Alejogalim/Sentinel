package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The cookie secret has to survive a restart. A fresh random one every start
// re-keys every visitor as a stranger, which is exactly what the reputation
// memory exists to prevent.
func TestSecretIsCreatedOnceAndReused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "perimeter.key")
	t.Setenv("PERIMETER_SECRET", "")
	t.Setenv("PERIMETER_SECRET_FILE", path)

	first, from, err := loadSecret()
	if err != nil {
		t.Fatalf("first loadSecret: %v", err)
	}
	if from != path {
		t.Fatalf("source = %q, want %q", from, path)
	}
	if len(first) < 32 {
		t.Fatalf("secret is %d bytes, want at least 32", len(first))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("key file not written: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file mode = %o, want 600", perm)
	}

	second, _, err := loadSecret()
	if err != nil {
		t.Fatalf("second loadSecret: %v", err)
	}
	if string(second) != string(first) {
		t.Fatal("a restart generated a different secret; every cookie would be invalidated")
	}
}

func TestEnvSecretWins(t *testing.T) {
	t.Setenv("PERIMETER_SECRET", "from-the-environment")
	t.Setenv("PERIMETER_SECRET_FILE", filepath.Join(t.TempDir(), "unused.key"))
	secret, from, err := loadSecret()
	if err != nil {
		t.Fatal(err)
	}
	if string(secret) != "from-the-environment" || from != "PERIMETER_SECRET" {
		t.Fatalf("secret from %q = %q, want the environment value", from, secret)
	}
}

func TestEmptySecretFileIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.key")
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PERIMETER_SECRET", "")
	t.Setenv("PERIMETER_SECRET_FILE", path)
	if _, _, err := loadSecret(); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty key file accepted: %v", err)
	}
}
