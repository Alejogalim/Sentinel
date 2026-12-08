package witness

import (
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

// keyFile is the Ed25519 key that signs our Rekor entries. It sits beside the
// SQLite DB rather than in the repo: the repo is public, and a committed key
// would let anyone publish entries in our name.
const keyFile = "witness.key"

// KeyPath is the witness signing key path: <db dir>/witness.key.
func KeyPath() string {
	return filepath.Join(filepath.Dir(store.DefaultPath()), keyFile)
}

// LoadOrCreateKey returns the witness Ed25519 key, generating and saving a
// PKCS#8 PEM (mode 0600) the first time. The key is local and never logged.
func LoadOrCreateKey() (ed25519.PrivateKey, error) {
	path := KeyPath()

	pemBytes, err := os.ReadFile(path)
	switch {
	case err == nil:
		checkKeyPerms(path)
		return parseKey(pemBytes)
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("witness: read key %s: %w", path, err)
	}

	return createKey(path)
}

// loadKey reads the key without creating one, so verification never grows key
// material on a machine that has never witnessed anything.
func loadKey() (ed25519.PrivateKey, error) {
	path := KeyPath()
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("witness: read key %s: %w", path, err)
	}
	checkKeyPerms(path)
	return parseKey(pemBytes)
}

// PublicKeyPEM is the PKIX PEM of priv's public key, the form Rekor stores in
// an entry. It returns nil when priv is not a usable Ed25519 key.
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
		return nil, fmt.Errorf("witness: create key dir: %w", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("witness: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("witness: encode key: %w", err)
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		pemBytes, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, fmt.Errorf("witness: read key after race: %w", readErr)
		}
		return parseKey(pemBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("witness: create key %s: %w", path, err)
	}

	if _, err := f.Write(body); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("witness: write key %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("witness: close key %s: %w", path, err)
	}
	// O_CREATE's mode is filtered by the umask, so set 0600 explicitly.
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("witness: chmod key %s: %w", path, err)
	}
	return priv, nil
}

// parseKey reads the PKCS#8 PEM form we write.
func parseKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("witness: key file is not PEM")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("witness: key file holds %q, want PKCS#8 PRIVATE KEY", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("witness: parse key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("witness: key file holds %T, want Ed25519", parsed)
	}
	return priv, nil
}

// checkKeyPerms warns when other users can read the key. Failing would lock a
// user out of their own witness history over a mode bit, so warn loudly instead.
func checkKeyPerms(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "witness: warning: %s is readable by other users (mode %04o), want 0600\n", path, mode)
	}
}

// parseWitnessPublicKey reads the PEM public key a bundle names.
func parseWitnessPublicKey(pemBytes []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 public key")
	}
	return key, nil
}
