package vouch

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TierVerified is the only tier a Vouch token may carry. The tier is in the
// signed payload rather than implied by "the signature verified" so a future
// lower tier cannot be mistaken for the verified one.
const TierVerified = "verified"

// Claims is the signed payload. Exp is unix seconds and is required: a Vouch
// token is a short-lived badge, not a licence, so "never expires" is not a
// thing it can say.
type Claims struct {
	User    string `json:"user"`
	Tier    string `json:"tier"`
	Session string `json:"session"`
	Exp     int64  `json:"exp"`
}

// Errors callers branch on, so the UI and Perimeter can say why a client was
// turned away without parsing strings.
var (
	ErrMalformed = errors.New("vouch: token is not a valid vouch token")
	ErrSignature = errors.New("vouch: token signature does not verify")
	ErrExpired   = errors.New("vouch: token has expired")
	ErrTier      = errors.New("vouch: token tier is not " + TierVerified)
)

// tokenPrefix keeps a Vouch token from being mistaken for, or pasted in place
// of, a token from another Sentinel product.
const tokenPrefix = "vch1"

// Sign turns claims into vch1.<base64url payload>.<base64url signature>.
//
// Signing refuses claims this package would reject later: issuing a token that
// cannot verify would surface as a login failure, which is a worse bug than an
// error at the call site.
func Sign(priv ed25519.PrivateKey, c Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("vouch: private key has the wrong size")
	}
	if c.Tier != TierVerified {
		return "", ErrTier
	}
	if strings.TrimSpace(c.User) == "" {
		return "", fmt.Errorf("%w: token has no user", ErrMalformed)
	}
	if c.Exp == 0 {
		return "", fmt.Errorf("%w: token has no expiry", ErrExpired)
	}

	body, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("vouch: encode claims: %w", err)
	}
	signed := tokenPrefix + "." + base64.RawURLEncoding.EncodeToString(body)
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signed))), nil
}

// Verify checks shape, signature, tier and expiry, in that order. `now` is a
// parameter so callers are explicit about the clock and tests can move it.
//
// The signature is checked before the payload is parsed: bytes we have not
// authenticated are never handed to the JSON decoder, and a token edited in
// flight always fails as a signature error rather than an interesting parse
// error.
func Verify(pub ed25519.PublicKey, token string, now time.Time) (Claims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != tokenPrefix {
		return Claims{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	if len(pub) != ed25519.PublicKeySize {
		// A wrong-length key cannot be the key that signed this token, so this
		// is a signature failure and callers should treat it as such.
		return Claims{}, fmt.Errorf("%w: public key has the wrong size", ErrSignature)
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, ErrSignature
	}

	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	var c Claims
	if err := json.Unmarshal(body, &c); err != nil {
		return Claims{}, ErrMalformed
	}
	if c.Tier != TierVerified {
		return Claims{}, ErrTier
	}
	// Exp is required. A missing expiry reads as 0, which is also "expired in
	// 1970", so this one branch covers both without a special case callers
	// could forget.
	if c.Exp == 0 {
		return Claims{}, fmt.Errorf("%w: token has no expiry", ErrExpired)
	}
	// Inclusive boundary, like overclock: valid for the whole second it names.
	if now.Unix() > c.Exp {
		return Claims{}, ErrExpired
	}
	return c, nil
}
