package overclock

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, name string, body []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func pemBytes(t *testing.T, blockType string, der []byte) []byte {
	t.Helper()
	out := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if out == nil {
		t.Fatalf("pem.EncodeToMemory(%q) returned nil", blockType)
	}
	return out
}

func TestLoadPrivateKeyPKCS8(t *testing.T) {
	pub, priv := newKeyPair(t)

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pemBody := pemBytes(t, "PRIVATE KEY", der)
	path := writeFile(t, "license.key", pemBody)

	loaded, err := LoadPrivateKey(path)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	if loaded == nil {
		t.Fatal("LoadPrivateKey returned a nil key and nil error")
	}
	if len(loaded) != ed25519.PrivateKeySize {
		t.Fatalf("loaded key length = %d, want %d", len(loaded), ed25519.PrivateKeySize)
	}
	if !bytes.Equal(loaded, priv) {
		t.Fatal("loaded key differs from the key that was written")
	}
	if !bytes.Equal(loaded.Public().(ed25519.PublicKey), pub) {
		t.Fatal("loaded key's public half differs from the original")
	}

	// The key it returns must actually sign licences that verify.
	tok, err := Issue(loaded, Claims{Email: "disk@example.com", Plan: PlanOverclock, Exp: futureExp()})
	if err != nil {
		t.Fatalf("Issue with loaded key: %v", err)
	}
	if _, err := Verify(pub, tok, testNow); err != nil {
		t.Fatalf("Verify token signed by loaded key: %v", err)
	}

	// Loading is read-only: the file on disk is untouched.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-read key file: %v", err)
	}
	if !bytes.Equal(after, pemBody) {
		t.Fatal("LoadPrivateKey modified the key file")
	}
}

func TestLoadPrivateKeyRejectsWrongKeyType(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal ECDSA key: %v", err)
	}
	path := writeFile(t, "ec.key", pemBytes(t, "PRIVATE KEY", der))

	key, err := LoadPrivateKey(path)
	if err == nil {
		t.Fatalf("LoadPrivateKey accepted an ECDSA key: %x", key)
	}
	if key != nil {
		t.Fatal("LoadPrivateKey returned a key alongside an error")
	}
	if !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("error = %v, want it to mention Ed25519", err)
	}
}

func TestLoadPrivateKeyRejectsNonPKCS8PEM(t *testing.T) {
	// A PKCS#8 *public* key under a private-key-looking label.
	_, priv := newKeyPair(t)
	pubDER, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}

	// PEM framing is fine, DER is not.
	badDER := writeFile(t, "bad-der.key", pemBytes(t, "PRIVATE KEY", []byte("not really DER")))

	cases := []struct {
		name string
		path string
	}{
		{"public key DER", writeFile(t, "pub.key", pemBytes(t, "PUBLIC KEY", pubDER))},
		{"garbage DER", badDER},
		{"pem header only", writeFile(t, "empty.key", pemBytes(t, "PRIVATE KEY", nil))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := LoadPrivateKey(tc.path)
			if err == nil {
				t.Fatalf("LoadPrivateKey accepted %s", tc.name)
			}
			if key != nil {
				t.Fatalf("LoadPrivateKey returned a key alongside error for %s", tc.name)
			}
		})
	}
}

func TestLoadPrivateKeyRejectsNonPEM(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"plain text", []byte("this is not a pem file\n")},
		{"json", []byte(`{"key":"ed25519"}`)},
		{"empty file", nil},
		{"truncated pem", []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n")},
		{"binary junk", []byte{0x00, 0x01, 0x02, 0xff, 0xfe}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, "input.key", tc.body)
			key, err := LoadPrivateKey(path)
			if err == nil {
				t.Fatalf("LoadPrivateKey accepted %s", tc.name)
			}
			if key != nil {
				t.Fatalf("LoadPrivateKey returned a key alongside error for %s", tc.name)
			}
			if got, readErr := os.ReadFile(path); readErr != nil || !bytes.Equal(got, tc.body) {
				t.Fatalf("LoadPrivateKey changed the input file for %s", tc.name)
			}
		})
	}
}

// A missing key must never be papered over with a freshly generated one: that
// would silently invalidate every licence already issued.
func TestLoadPrivateKeyMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.key")

	key, err := LoadPrivateKey(path)
	if err == nil {
		t.Fatalf("LoadPrivateKey accepted a missing file and returned %x", key)
	}
	if key != nil {
		t.Fatal("LoadPrivateKey returned a key alongside an error")
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("LoadPrivateKey created %s; it must never generate a key", path)
	}
}

func TestLoadPrivateKeyDirectory(t *testing.T) {
	key, err := LoadPrivateKey(t.TempDir())
	if err == nil {
		t.Fatalf("LoadPrivateKey accepted a directory and returned %x", key)
	}
	if key != nil {
		t.Fatal("LoadPrivateKey returned a key alongside an error")
	}
}

// Any failure mode leaves the caller with no key at all — never a usable or
// zero-length placeholder they might sign with.
func TestLoadPrivateKeyFailuresReturnNoKey(t *testing.T) {
	_, priv := newKeyPair(t)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	paths := []string{
		filepath.Join(t.TempDir(), "missing.key"),
		writeFile(t, "text.key", []byte("nope")),
		writeFile(t, "bad.key", pemBytes(t, "PRIVATE KEY", []byte("nope"))),
	}

	for _, p := range paths {
		key, err := LoadPrivateKey(p)
		if err == nil || key != nil {
			t.Fatalf("LoadPrivateKey(%q) = (%x, %v), want (nil, error)", p, key, err)
		}
	}

	// Sanity check the fixture: the same DER under a correct PEM label loads.
	if _, err := LoadPrivateKey(writeFile(t, "good.key", pemBytes(t, "PRIVATE KEY", der))); err != nil {
		t.Fatalf("control: valid key rejected: %v", err)
	}
}
