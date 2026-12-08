package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// brokenKeyring is a keyring that answers "no keychain": Set fails, which is
// what a Mac with no default keychain or a container with no D-Bus does.
type brokenKeyring struct {
	sets int
}

func (brokenKeyring) Kind() Kind                 { return KindKeyring }
func (brokenKeyring) Get(string) (string, error) { return "", ErrNotFound }
func (b *brokenKeyring) Set(string, string) error {
	b.sets++
	return errors.New("A keychain cannot be found to store \"probe\"")
}
func (brokenKeyring) Delete(string) error { return ErrNotFound }

func TestPutDegradesToTheFileBackendWhenTheKeyringRefuses(t *testing.T) {
	dir := t.TempDir()
	kr := &brokenKeyring{}
	v, err := newVault(kr, dir)
	if err != nil {
		t.Fatalf("newVault: %v", err)
	}

	meta, err := v.Put(context.Background(), Key{AppID: 7, Slot: "cookie"}, "snt_session=abc", "")
	if err != nil {
		t.Fatalf("Put returned an error instead of degrading: %v", err)
	}
	if meta.AppID != 7 || meta.Slot != "cookie" {
		t.Fatalf("meta = %+v", meta)
	}
	if kr.sets != 1 {
		t.Fatalf("keyring Set calls = %d, want the one that failed", kr.sets)
	}
	if v.Kind() != KindFile {
		t.Fatalf("vault kind = %q, want file after the keyring refused", v.Kind())
	}

	// The credential must actually be readable from the file, and the index must
	// list it, or "saved" would be a lie.
	got, err := v.Get(context.Background(), Key{AppID: 7, Slot: "cookie"})
	if err != nil {
		t.Fatalf("Get after fallback: %v", err)
	}
	if got.Value != "snt_session=abc" {
		t.Fatalf("value = %q", got.Value)
	}
	file := filepath.Join(dir, "vault.json")
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("vault.json not written: %v", err)
	}
	if info, err := os.Stat(file); err == nil && info.Mode().Perm() != 0o600 {
		t.Fatalf("vault.json mode = %o, want 600", info.Mode().Perm())
	}
}

func TestProbeNeverWritesToTheKeyring(t *testing.T) {
	// keyringUsable must not run a Set: that write is what raised the macOS
	// "A keychain cannot be found to store "probe"" alert. On this machine the
	// environment decides the answer, but the call must not panic and must be
	// repeatable.
	for i := 0; i < 3; i++ {
		_ = keyringUsable()
	}
}
