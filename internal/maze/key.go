package maze

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Alejogalim/sentinel/internal/store"
)

// KeyPath is where the Maze signing key lives: beside the database, never in the
// repository. A separate key from the Witness one on purpose — a bundle is
// published content, a witness is legal-ish evidence, and rotating one should
// not disturb the other.
func KeyPath() string {
	db := store.DefaultPath()
	dir := filepath.Dir(db)
	if dir == "" || dir == "." {
		home, err := os.UserHomeDir()
		if err != nil {
			return "maze.key"
		}
		dir = filepath.Join(home, ".local", "share", "sentinel")
	}
	return filepath.Join(dir, "maze.key")
}

// LoadOrCreateKey reads the signing key, generating one on first use.
func LoadOrCreateKey() (ed25519.PrivateKey, error) {
	if key, err := LoadKey(); err == nil {
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	path := KeyPath()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// 0600: the key signs published content; anyone who can read it can forge
	// Maze bundles for every app on this machine.
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return priv, nil
}

// LoadKey reads the signing key without creating one. A read path (a status
// screen, a verifier) must not put a private key in the user's home just because
// it was asked what is published.
func LoadKey() (ed25519.PrivateKey, error) {
	body, err := os.ReadFile(KeyPath())
	if err != nil {
		return nil, err
	}
	return parseKey(body)
}

func parseKey(body []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, fmt.Errorf("maze: key file is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("maze: key file is not an Ed25519 key")
	}
	return priv, nil
}

// PublicKeyPEM returns the public half for Perimeter or a verifier.
func PublicKeyPEM(priv ed25519.PrivateKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
