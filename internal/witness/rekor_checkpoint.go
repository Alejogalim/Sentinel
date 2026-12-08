package witness

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// RekorPublicKeyPEM is the public key of the public Rekor log, fetched from
// https://rekor.sigstore.dev/api/v1/log/publicKey on 2026-12-08. It is what makes
// a checkpoint verifiable by someone who does not trust the server they just
// talked to: the tree head must be signed by this key, not by whatever key the
// response happened to carry.
//
// A log key rotation is a real event and is handled with SENTINEL_REKOR_PUBKEY
// (PEM text) rather than by silently trusting the response's own key.
const RekorPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
`

// rekorPublicKey returns the key a checkpoint must be signed by.
func rekorPublicKey() (*ecdsa.PublicKey, error) {
	text := os.Getenv("SENTINEL_REKOR_PUBKEY")
	if strings.TrimSpace(text) == "" {
		text = RekorPublicKeyPEM
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("rekor public key is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rekor public key: %w", err)
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("rekor public key is not ECDSA")
	}
	return key, nil
}

// verifyCheckpoint checks a signed tree head in C2SP note form and returns the
// root and size it commits to.
//
// A checkpoint looks like:
//
//	rekor.sigstore.dev - 1193050959916656506
//	4178374416
//	gn3jfKHB2VQOWcJsnPhYDIT0k1aIONRuYD9VONCuh34=
//
//	— rekor.sigstore.dev wNI9ajBFAiEAhSr…
//
// The signed text is the three body lines including their final newline. The
// signature is four identifying bytes followed by an ASN.1 ECDSA signature over
// SHA-256 of that text, made with the log's key.
func verifyCheckpoint(note string) (rootHash string, treeSize int64, err error) {
	i := strings.Index(note, "\n\n— ")
	if i < 0 {
		return "", 0, errors.New("checkpoint has no signature block")
	}
	text := note[:i+1] // the newline that ends the last body line is signed
	sigBlock := note[i+2:]

	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 {
		return "", 0, errors.New("checkpoint body is incomplete")
	}
	size, err := strconv.ParseInt(strings.TrimSpace(lines[1]), 10, 64)
	if err != nil || size <= 0 {
		return "", 0, fmt.Errorf("checkpoint tree size %q is not a number", strings.TrimSpace(lines[1]))
	}
	root, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[2]))
	if err != nil || len(root) != sha256.Size {
		return "", 0, errors.New("checkpoint root hash is not a 32-byte base64 value")
	}

	key, err := rekorPublicKey()
	if err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256([]byte(text))
	verified := false
	for _, line := range strings.Split(strings.TrimSpace(sigBlock), "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(fields[len(fields)-1])
		if derr != nil || len(raw) < 5 {
			continue
		}
		// Four leading bytes identify the key; the signature follows.
		if ecdsa.VerifyASN1(key, sum[:], raw[4:]) {
			verified = true
			break
		}
	}
	if !verified {
		return "", 0, errors.New("checkpoint is not signed by the known Rekor log key")
	}
	return hex.EncodeToString(root), size, nil
}
