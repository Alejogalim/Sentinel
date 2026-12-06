package vouch

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Alejogalim/sentinel/internal/store"
)

// The signing key sits beside the SQLite store, not in the repo: the repo is
// public, and a committed key would let anyone mint a "verified client" token.
const (
	keyFile = "vouch.key"
	pubFile = "vouch.pub.pem"
)

// KeyPath is the Vouch signing key path: <data dir>/vouch.key, which is
// ~/.local/share/sentinel/vouch.key unless XDG_DATA_HOME overrides it.
func KeyPath() string {
	return filepath.Join(filepath.Dir(store.DefaultPath()), keyFile)
}

// PublicKeyPath is where the matching public half is published, so Perimeter
// can verify Vouch tokens without ever holding the private key.
func PublicKeyPath() string {
	return filepath.Join(filepath.Dir(KeyPath()), pubFile)
}

// LoadOrCreateKey returns the Vouch Ed25519 key, generating it and publishing
// its public half the first time. Reloading an existing key never rewrites the
// private half, so tokens issued earlier keep verifying.
func LoadOrCreateKey() (ed25519.PrivateKey, error) {
	path := KeyPath()

	pemBytes, err := os.ReadFile(path)
	switch {
	case err == nil:
		checkKeyPerms(path)
		priv, parseErr := parseKey(pemBytes)
		if parseErr != nil {
			return nil, parseErr
		}
		// Publishing is idempotent; doing it on load repairs a public half that
		// was never written or was deleted, without touching the private key.
		if err := publishPublic(priv); err != nil {
			return nil, err
		}
		return priv, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("vouch: read key %s: %w", path, err)
	}

	return createKey(path)
}

// PublicKeyPEM is the PKIX PEM of priv's public key. It returns nil when priv
// is not a usable Ed25519 key.
func PublicKeyPEM(priv ed25519.PrivateKey) []byte {
	if len(priv) != ed25519.PrivateKeySize {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// createKey writes a fresh key with O_EXCL so two processes starting at the
// same moment cannot overwrite each other's key; the loser adopts the winner's.
func createKey(path string) (ed25519.PrivateKey, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("vouch: create key dir: %w", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("vouch: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("vouch: encode key: %w", err)
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		pemBytes, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, fmt.Errorf("vouch: read key after race: %w", readErr)
		}
		adopted, parseErr := parseKey(pemBytes)
		if parseErr != nil {
			return nil, parseErr
		}
		if pubErr := publishPublic(adopted); pubErr != nil {
			return nil, pubErr
		}
		return adopted, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vouch: create key %s: %w", path, err)
	}

	if _, err := f.Write(body); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("vouch: write key %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("vouch: close key %s: %w", path, err)
	}
	// O_CREATE's mode is filtered by the umask, so set 0600 explicitly.
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("vouch: chmod key %s: %w", path, err)
	}
	if err := publishPublic(priv); err != nil {
		return nil, err
	}
	return priv, nil
}

// publishPublic writes vouch.pub.pem beside the private key. The public half is
// deliberately world-readable (0644): it is copied to Perimeter, and its only
// job is to let other processes check a signature.
func publishPublic(priv ed25519.PrivateKey) error {
	body := PublicKeyPEM(priv)
	if body == nil {
		return errors.New("vouch: cannot encode public key")
	}
	path := PublicKeyPath()

	// Skip an identical rewrite so loading a key stays a read-only operation
	// whenever the published half is already correct.
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, body) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("vouch: create public key dir: %w", err)
	}
	if err := os.WriteFile(path, body, 0o644); err != nil {
		return fmt.Errorf("vouch: write public key %s: %w", path, err)
	}
	// The umask filters the mode above; Perimeter must be able to read this
	// file from another process, so set 0644 explicitly.
	if err := os.Chmod(path, 0o644); err != nil {
		return fmt.Errorf("vouch: chmod public key %s: %w", path, err)
	}
	return nil
}

// parseKey reads the PKCS#8 PEM form we write.
func parseKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("vouch: key file is not PEM")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("vouch: key file holds %q, want PKCS#8 PRIVATE KEY", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("vouch: parse key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("vouch: key file holds %T, want Ed25519", parsed)
	}
	return priv, nil
}

// checkKeyPerms warns when other users can read the key. Failing would break
// the demo over a mode bit, so warn loudly instead.
func checkKeyPerms(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "vouch: warning: %s is readable by other users (mode %04o), want 0600\n", path, mode)
	}
}
