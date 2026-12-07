package perimeter

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Vouch is the verified-client tier. A token is "vch1.<payload>.<sig>": payload
// is base64url JSON with an "exp" claim (Unix seconds or RFC 3339), sig is
// Ed25519 over exactly "vch1.<payload>" (JWT-style). Only VouchPath requires it —
// every other path, including the rest of /api, is untouched.
const (
	VouchCookie = "snt_vouch"
	VouchPath   = "/api/materials/export"

	vouchScheme = "vch1"
	vouchDenied = "verified client tier required"
	// vouchRetry is how often a missing key is re-checked, so a key created
	// while Perimeter runs is picked up without a restart.
	vouchRetry = 10 * time.Second
)

// DefaultVouchPub is where Vantage writes the verified-client public key.
func DefaultVouchPub() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "sentinel", "vouch.pub.pem")
}

// VouchGate returns middleware that requires a verified-client cookie on
// protectedPath and passes every other path through untouched. A missing public
// key disables the gate (logged once) rather than locking users out.
func VouchGate(pubPath, protectedPath string) func(http.Handler) http.Handler {
	return newVouchGate(pubPath, protectedPath).wrap
}

// vouchGate holds the lazily loaded key. The zero value is not usable; build it
// with newVouchGate.
type vouchGate struct {
	pubPath   string
	protected string

	mu      sync.Mutex
	key     ed25519.PublicKey
	checked time.Time // last failed or successful load
	noted   bool      // "gate disabled" has been logged
}

func newVouchGate(pubPath, protectedPath string) *vouchGate {
	return &vouchGate{pubPath: pubPath, protected: protectedPath}
}

// wrap is the http.Handler middleware form of the gate.
func (g *vouchGate) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.guards(r.URL.Path) && !g.allow(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": vouchDenied})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// guards reports whether p is the protected path, ignoring a trailing slash or a
// doubled segment so a cosmetic rewrite cannot slip past the tier.
func (g *vouchGate) guards(p string) bool {
	// Case-insensitive: an upstream (Express, IIS, some nginx rewrites) may serve
	// /API/MATERIALS/EXPORT from the same handler, so the gate must match it too.
	return strings.EqualFold(path.Clean(p), path.Clean(g.protected))
}

// allow reports whether r carries a valid verified-client cookie. No key means
// the gate is disabled, not that everyone is refused: Vouch is opt-in.
func (g *vouchGate) allow(r *http.Request) bool {
	pub := g.publicKey(time.Now())
	if pub == nil {
		return true
	}
	return g.verified(r)
}

// verified reports whether r carries a valid verified-client token. The gate
// uses it to tell "a known customer asked" from "a stranger asked": the
// anti-copy budgets exist to stop a copier, so a verified client must not then
// be refused the very data the tier grants it.
func (g *vouchGate) verified(r *http.Request) bool {
	pub := g.publicKey(time.Now())
	if pub == nil {
		return false
	}
	c, err := r.Cookie(VouchCookie)
	if err != nil {
		return false
	}
	return VerifyVouchToken(pub, c.Value, time.Now()) == nil
}

// session returns the session claim of r's verified-client token, or "" when r
// does not carry a valid one.
func (g *vouchGate) session(r *http.Request) string {
	if !g.verified(r) {
		return ""
	}
	c, err := r.Cookie(VouchCookie)
	if err != nil {
		return ""
	}
	return vouchSession(c.Value)
}

// publicKey returns the Ed25519 key, loading it at most once, with a retry every
// vouchRetry while it is missing. A successful load is cached for the process.
func (g *vouchGate) publicKey(now time.Time) ed25519.PublicKey {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.key != nil {
		return g.key
	}
	if now.Sub(g.checked) < vouchRetry {
		return nil
	}
	g.checked = now
	pub, err := loadVouchKey(g.pubPath)
	if err != nil {
		if !g.noted {
			g.noted = true
			log.Printf("perimeter: vouch gate disabled: %v", err)
		}
		return nil
	}
	g.key = pub
	log.Printf("perimeter: vouch gate on: %s requires %s", g.protected, VouchCookie)
	return pub
}

// loadVouchKey reads a PKIX PEM Ed25519 public key.
func loadVouchKey(path string) (ed25519.PublicKey, error) {
	if path == "" {
		return nil, errors.New("no public key path configured")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New(path + " is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New(path + " is not an Ed25519 key")
	}
	return pub, nil
}

// VerifyVouchToken checks a "vch1.<payload>.<sig>" token's signature and expiry.
func VerifyVouchToken(pub ed25519.PublicKey, token string, now time.Time) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != vouchScheme {
		return errors.New("malformed token")
	}
	sig, err := vouchBase64(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed signature")
	}
	if !ed25519.Verify(pub, []byte(vouchScheme+"."+parts[1]), sig) {
		return errors.New("bad signature")
	}

	body, err := vouchBase64(parts[1])
	if err != nil {
		return errors.New("malformed payload")
	}
	var claims struct {
		Exp  json.RawMessage `json:"exp"`
		Tier string          `json:"tier"`
	}
	if err := json.Unmarshal(body, &claims); err != nil {
		return errors.New("payload is not JSON")
	}
	// The tier is in the payload so a lower tier cannot be mistaken for the
	// verified one; internal/vouch enforces this, and this copy had drifted.
	if claims.Tier != "verified" {
		return errors.New("token is not for the verified tier")
	}
	exp, err := vouchExpiry(claims.Exp)
	if err != nil {
		return err
	}
	if !now.Before(exp) {
		return errors.New("token expired")
	}
	return nil
}

// vouchSession returns the "session" claim of a token whose signature has already
// been verified. It returns "" on any decode error, so callers fall back to keying
// on the token itself.
func vouchSession(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	body, err := vouchBase64(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Session string `json:"session"`
	}
	if err := json.Unmarshal(body, &claims); err != nil {
		return ""
	}
	return claims.Session
}

// vouchExpiry reads an "exp" claim as Unix seconds or an RFC 3339 string.
func vouchExpiry(raw json.RawMessage) (time.Time, error) {
	if len(raw) == 0 {
		return time.Time{}, errors.New("token has no exp")
	}
	var unix float64
	if err := json.Unmarshal(raw, &unix); err == nil {
		return time.Unix(int64(unix), 0), nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		if t, err := time.Parse(time.RFC3339, text); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("token exp is not a timestamp")
}

// vouchBase64 decodes base64url with or without padding.
func vouchBase64(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}
