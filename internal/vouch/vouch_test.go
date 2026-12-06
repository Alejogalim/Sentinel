package vouch

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testNow is a fixed clock so expiry assertions are deterministic.
var testNow = time.Date(2027, time.March, 4, 5, 6, 7, 0, time.UTC)

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func newKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return pub, priv
}

func futureExp() int64 { return testNow.Add(30 * 24 * time.Hour).Unix() }

func defaultClaims() Claims {
	return Claims{User: "ada", Tier: TierVerified, Session: "s_ab12", Exp: futureExp()}
}

func mustSign(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	tok, err := Sign(priv, c)
	if err != nil {
		t.Fatalf("Sign(%+v): unexpected error: %v", c, err)
	}
	if tok == "" {
		t.Fatalf("Sign(%+v): empty token, nil error", c)
	}
	return tok
}

// safeVerify turns a panic into an error so "must not panic" is asserted, not
// merely assumed (a panic would otherwise abort the whole test binary).
func safeVerify(pub ed25519.PublicKey, token string, now time.Time) (claims Claims, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic in Verify: %v", r)
		}
	}()
	return Verify(pub, token, now)
}

// craft signs an arbitrary payload under an arbitrary prefix, the way an
// attacker with the private key (or a hostile issuer) would.
func craft(priv ed25519.PrivateKey, prefix string, body []byte) string {
	payload := base64.RawURLEncoding.EncodeToString(body)
	signed := prefix + "." + payload
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signed)))
}

func craftClaims(t *testing.T, priv ed25519.PrivateKey, body string) string {
	t.Helper()
	return craft(priv, tokenPrefix, []byte(body))
}

// mustReject asserts Verify fails with want and leaks no claims.
func mustReject(t *testing.T, pub ed25519.PublicKey, token string, now time.Time, want error) {
	t.Helper()
	got, err := safeVerify(pub, token, now)
	if err == nil {
		t.Fatalf("Verify accepted token %q; claims=%+v, want %v", token, got, want)
	}
	if strings.HasPrefix(err.Error(), "panic in Verify") {
		t.Fatalf("Verify panicked on %q: %v", token, err)
	}
	if want != nil && !errors.Is(err, want) {
		t.Fatalf("Verify(%q) error = %v, want %v", token, err, want)
	}
	if got != (Claims{}) {
		t.Fatalf("Verify(%q) returned claims %+v alongside error %v", token, got, err)
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := newKeyPair(t)
	want := defaultClaims()

	tok := mustSign(t, priv, want)

	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d dot-separated parts, want 3: %q", len(parts), tok)
	}
	if parts[0] != tokenPrefix {
		t.Fatalf("token prefix = %q, want %q", parts[0], tokenPrefix)
	}
	if strings.Contains(tok, "=") {
		t.Fatalf("token uses base64 padding, want raw base64url: %q", tok)
	}
	for _, seg := range parts[1:] {
		for _, r := range seg {
			if !strings.ContainsRune(b64urlAlphabet, r) {
				t.Fatalf("segment %q contains non-base64url character %q", seg, r)
			}
		}
	}

	got, err := safeVerify(pub, tok, testNow)
	if err != nil {
		t.Fatalf("Verify of freshly signed token: %v", err)
	}
	if got != want {
		t.Fatalf("round trip claims = %+v, want %+v", got, want)
	}

	// Same token, same claims, later-but-still-valid clock.
	gotLater, err := safeVerify(pub, tok, testNow.Add(29*24*time.Hour))
	if err != nil {
		t.Fatalf("Verify near expiry: %v", err)
	}
	if gotLater != want {
		t.Fatalf("claims near expiry = %+v, want %+v", gotLater, want)
	}

	// Surrounding whitespace is the one thing a paste is allowed to add.
	if _, err := safeVerify(pub, "  "+tok+"\n", testNow); err != nil {
		t.Fatalf("token with surrounding whitespace rejected: %v", err)
	}
}

func TestSignRejectsUnusableKey(t *testing.T) {
	cases := []struct {
		name string
		priv ed25519.PrivateKey
	}{
		{"nil", nil},
		{"zero length", ed25519.PrivateKey{}},
		{"too short", ed25519.PrivateKey{1, 2, 3, 4, 5}},
		{"too long", make(ed25519.PrivateKey, ed25519.PrivateKeySize+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := Sign(tc.priv, defaultClaims())
			if err == nil {
				t.Fatalf("Sign with %s key succeeded: %q", tc.name, tok)
			}
			if tok != "" {
				t.Fatalf("Sign with %s key returned token %q alongside error", tc.name, tok)
			}
		})
	}
}

func TestSignRejectsBadClaims(t *testing.T) {
	_, priv := newKeyPair(t)

	for _, tier := range []string{"", "admin", "Verified", "VERIFIED", "free"} {
		tok, err := Sign(priv, Claims{User: "ada", Tier: tier, Exp: futureExp()})
		if !errors.Is(err, ErrTier) {
			t.Fatalf("Sign with tier %q error = %v, want ErrTier", tier, err)
		}
		if tok != "" {
			t.Fatalf("Sign with tier %q returned token %q", tier, tok)
		}
	}

	// A token without an expiry would be a permanent badge; refuse it at issue.
	if _, err := Sign(priv, Claims{User: "ada", Tier: TierVerified}); !errors.Is(err, ErrExpired) {
		t.Fatalf("Sign with no expiry error = %v, want ErrExpired", err)
	}

	// A token with no subject cannot answer "which client is this".
	for _, user := range []string{"", "   ", "\t\n"} {
		if _, err := Sign(priv, Claims{User: user, Tier: TierVerified, Exp: futureExp()}); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Sign with user %q error = %v, want ErrMalformed", user, err)
		}
	}
}

func TestTamperedPayload(t *testing.T) {
	pub, priv := newKeyPair(t)
	tok := mustSign(t, priv, defaultClaims())
	parts := strings.Split(tok, ".")

	for i := 0; i < len(parts[1]); i++ {
		orig := strings.IndexByte(b64urlAlphabet, parts[1][i])
		if orig < 0 {
			t.Fatalf("unexpected payload character %q", parts[1][i])
		}
		for _, delta := range []int{1, 2, 5} {
			mutated := []byte(parts[1])
			mutated[i] = b64urlAlphabet[(orig+delta)%len(b64urlAlphabet)]
			bad := parts[0] + "." + string(mutated) + "." + parts[2]
			got, err := safeVerify(pub, bad, testNow)
			if err == nil {
				t.Fatalf("accepted payload mutation at offset %d (delta %d): claims=%+v", i, delta, got)
			}
			if !errors.Is(err, ErrSignature) && !errors.Is(err, ErrMalformed) {
				t.Fatalf("payload mutation at offset %d: error = %v, want ErrSignature or ErrMalformed", i, err)
			}
			if got != (Claims{}) {
				t.Fatalf("payload mutation at offset %d returned claims %+v", i, got)
			}
		}
	}
}

// Upgrading a claim by hand must never work, even when the attacker leaves the
// signature bytes untouched: the signature covers the encoded text.
func TestCannotForgeClaimsWithoutSigning(t *testing.T) {
	pub, priv := newKeyPair(t)
	tok := mustSign(t, priv, Claims{User: "ada", Tier: TierVerified, Session: "s_ab12", Exp: futureExp()})

	rewrite := func(mut func(map[string]any)) string {
		parts := strings.Split(tok, ".")
		body, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		mut(m)
		newBody, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		return parts[0] + "." + base64.RawURLEncoding.EncodeToString(newBody) + "." + parts[2]
	}

	mustReject(t, pub, rewrite(func(m map[string]any) { m["user"] = "attacker" }), testNow, ErrSignature)
	mustReject(t, pub, rewrite(func(m map[string]any) { m["exp"] = float64(futureExp() + 100*365*24*3600) }), testNow, ErrSignature)
	mustReject(t, pub, rewrite(func(m map[string]any) { m["tier"] = "admin" }), testNow, ErrSignature)
}

func TestTamperedSignature(t *testing.T) {
	pub, priv := newKeyPair(t)
	tok := mustSign(t, priv, defaultClaims())
	parts := strings.Split(tok, ".")

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if len(sig) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(sig), ed25519.SignatureSize)
	}

	for i := 0; i < len(sig); i++ {
		for _, mask := range []byte{0x01, 0x80} {
			mutated := append([]byte(nil), sig...)
			mutated[i] ^= mask
			bad := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(mutated)
			mustReject(t, pub, bad, testNow, ErrSignature)
		}
	}

	// Truncated, extended and empty signatures must all fail closed.
	for _, n := range []int{0, 1, ed25519.SignatureSize - 1} {
		bad := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig[:n])
		mustReject(t, pub, bad, testNow, ErrSignature)
	}
	extended := append(append([]byte(nil), sig...), 0x00)
	mustReject(t, pub, parts[0]+"."+parts[1]+"."+base64.RawURLEncoding.EncodeToString(extended), testNow, ErrSignature)

	// Last segment removed entirely.
	mustReject(t, pub, parts[0]+"."+parts[1], testNow, ErrMalformed)
	// Signature of the payload alone, without the prefix segment.
	bodyOnly := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(parts[1])))
	mustReject(t, pub, parts[0]+"."+parts[1]+"."+bodyOnly, testNow, ErrSignature)

	// Splice a signature from another valid token.
	other := mustSign(t, priv, Claims{User: "grace", Tier: TierVerified, Session: "s_cd34", Exp: futureExp()})
	otherParts := strings.Split(other, ".")
	mustReject(t, pub, parts[0]+"."+parts[1]+"."+otherParts[2], testNow, ErrSignature)
}

func TestWrongKey(t *testing.T) {
	pubA, privA := newKeyPair(t)
	pubB, privB := newKeyPair(t)
	if bytes.Equal(pubA, pubB) {
		t.Fatal("generated keypairs are identical")
	}

	tokA := mustSign(t, privA, defaultClaims())
	tokB := mustSign(t, privB, defaultClaims())

	if _, err := safeVerify(pubA, tokA, testNow); err != nil {
		t.Fatalf("token A with key A: %v", err)
	}
	if _, err := safeVerify(pubB, tokB, testNow); err != nil {
		t.Fatalf("token B with key B: %v", err)
	}
	mustReject(t, pubB, tokA, testNow, ErrSignature)
	mustReject(t, pubA, tokB, testNow, ErrSignature)

	// Key-half confusion: the private key's first 32 bytes are the seed, not a
	// public key. Using it as one must not verify anything.
	mustReject(t, ed25519.PublicKey(privA[:32]), tokA, testNow, ErrSignature)
}

func TestVerifyRejectsUnusablePublicKey(t *testing.T) {
	_, priv := newKeyPair(t)
	tok := mustSign(t, priv, defaultClaims())

	for _, pub := range []ed25519.PublicKey{nil, {}, make(ed25519.PublicKey, 5), make(ed25519.PublicKey, 64)} {
		got, err := safeVerify(pub, tok, testNow)
		if err == nil {
			t.Fatalf("Verify with %d-byte public key accepted token: %+v", len(pub), got)
		}
		if strings.HasPrefix(err.Error(), "panic in Verify") {
			t.Fatalf("Verify panicked on %d-byte public key: %v", len(pub), err)
		}
		if !errors.Is(err, ErrSignature) {
			t.Fatalf("Verify with %d-byte public key error = %v, want ErrSignature", len(pub), err)
		}
		if got != (Claims{}) {
			t.Fatalf("Verify with %d-byte public key returned claims %+v", len(pub), got)
		}
	}
}

// Expiry is inclusive: a token is good up to and including the second it
// expires, and dead from the next second on.
func TestExpiryBoundary(t *testing.T) {
	pub, priv := newKeyPair(t)
	exp := testNow.Unix()
	c := Claims{User: "edge", Tier: TierVerified, Session: "s_ef56", Exp: exp}
	tok := mustSign(t, priv, c)

	for _, now := range []time.Time{
		time.Unix(exp-1, 0).UTC(),
		time.Unix(exp, 0).UTC(),
		time.Unix(exp, 999_999_999).UTC(),
	} {
		got, err := safeVerify(pub, tok, now)
		if err != nil {
			t.Fatalf("Verify at %s must succeed (inclusive boundary): %v", now, err)
		}
		if got != c {
			t.Fatalf("claims at %s = %+v, want %+v", now, got, c)
		}
	}

	mustReject(t, pub, tok, time.Unix(exp+1, 0).UTC(), ErrExpired)
	mustReject(t, pub, tok, testNow.Add(365*24*time.Hour), ErrExpired)
}

func TestExpiredLongAgo(t *testing.T) {
	pub, priv := newKeyPair(t)
	for _, exp := range []int64{
		testNow.Add(-time.Hour).Unix(),
		testNow.Add(-365 * 24 * time.Hour).Unix(),
		-1,
	} {
		c := Claims{User: "old", Tier: TierVerified, Session: "s_01", Exp: exp}
		mustReject(t, pub, mustSign(t, priv, c), testNow, ErrExpired)
	}
}

// A missing expiry is not "never expires" for a Vouch token: it is a token
// that cannot be used.
func TestMissingExpiryIsRejected(t *testing.T) {
	pub, priv := newKeyPair(t)
	body := fmt.Sprintf(`{"user":"ada","tier":%q,"session":"s_ab12"}`, TierVerified)
	mustReject(t, pub, craftClaims(t, priv, body), testNow, ErrExpired)

	body = fmt.Sprintf(`{"user":"ada","tier":%q,"session":"s_ab12","exp":0}`, TierVerified)
	mustReject(t, pub, craftClaims(t, priv, body), testNow, ErrExpired)
}

// A signed token whose tier is anything but "verified" is refused even though
// the signature is genuine.
func TestWrongTier(t *testing.T) {
	pub, priv := newKeyPair(t)
	future := futureExp()

	for _, tier := range []string{"", "admin", "Verified", "VERIFIED", "free", "verified "} {
		body := fmt.Sprintf(`{"user":"ada","tier":%q,"session":"s_ab12","exp":%d}`, tier, future)
		mustReject(t, pub, craftClaims(t, priv, body), testNow, ErrTier)
	}

	// Missing tier key entirely.
	mustReject(t, pub, craftClaims(t, priv, fmt.Sprintf(`{"user":"ada","exp":%d}`, future)), testNow, ErrTier)

	// The genuine verified tier still works, proving the probe is not simply
	// rejecting every hand-built payload.
	ok := craftClaims(t, priv, fmt.Sprintf(`{"user":"ada","tier":"verified","session":"s_ab12","exp":%d}`, future))
	if _, err := safeVerify(pub, ok, testNow); err != nil {
		t.Fatalf("hand-built verified token rejected: %v", err)
	}
}

func TestGarbageInputs(t *testing.T) {
	pub, priv := newKeyPair(t)
	valid := mustSign(t, priv, defaultClaims())
	validParts := strings.Split(valid, ".")
	future := futureExp()

	huge := make([]byte, 1<<20)
	for i := range huge {
		huge[i] = 'a'
	}

	tokens := []struct {
		name  string
		token string
		want  error
	}{
		{"empty", "", ErrMalformed},
		{"whitespace only", " \t\n\r ", ErrMalformed},
		{"prefix only", "vch1", ErrMalformed},
		{"prefix and dot", "vch1.", ErrMalformed},
		// An empty signature segment decodes to zero bytes, so this is a
		// signature failure rather than a shape failure.
		{"prefix and two dots", "vch1..", ErrSignature},
		{"prefix and payload only", validParts[0] + "." + validParts[1], ErrMalformed},
		{"three foreign segments", "a.b.c", ErrMalformed},
		{"four segments", valid + ".extra", ErrMalformed},
		{"bad base64 signature", "vch1." + validParts[1] + ".!!!", ErrMalformed},
		{"padded signature", "vch1." + validParts[1] + "." + validParts[2] + "==", ErrMalformed},
		// The signature is checked before the payload is parsed, so a junk
		// payload under a junk signature is a signature failure. That ordering
		// is deliberate: unauthenticated bytes are never parsed.
		{"bad base64 payload", "vch1.!!!.AAAA", ErrSignature},
		{"unicode payload", "vch1.ä." + validParts[2], ErrSignature},
		{"newline in signature", "vch1." + validParts[1] + ".AAA\nAAA", ErrSignature},
		{"huge garbage", "vch1." + string(huge) + ".AAAA", ErrSignature},
		{"huge valid-shaped payload", "vch1." + base64.RawURLEncoding.EncodeToString(huge) + ".AAAA", ErrSignature},
	}

	// Correctly signed but semantically broken payloads.
	signed := []struct {
		name string
		body string
		want error
	}{
		{"not json", "this is definitely not json", ErrMalformed},
		{"empty payload", "", ErrMalformed},
		{"json array", `["ada", "verified", 99]`, ErrMalformed},
		{"json string", `"verified"`, ErrMalformed},
		{"json number", `42`, ErrMalformed},
		{"null", `null`, ErrTier},
		{"empty object", `{}`, ErrTier},
		{"wrong user type", fmt.Sprintf(`{"user":42,"tier":"verified","exp":%d}`, future), ErrMalformed},
		{"wrong tier type", fmt.Sprintf(`{"user":"ada","tier":7,"exp":%d}`, future), ErrMalformed},
		{"wrong exp type", `{"user":"ada","tier":"verified","exp":"tomorrow"}`, ErrMalformed},
		{"fractional exp", `{"user":"ada","tier":"verified","exp":1.5}`, ErrMalformed},
		{"trailing json garbage", fmt.Sprintf(`{"user":"ada","tier":"verified","exp":%d} x`, future), ErrMalformed},
		{"nested nonsense", `{"user":{"tier":{"exp":[1,2,3]}},"tier":"verified","exp":99}`, ErrMalformed},
		{"huge non-json payload", strings.Repeat("x", 1<<20), ErrMalformed},
	}

	for _, tc := range tokens {
		t.Run(tc.name, func(t *testing.T) {
			mustReject(t, pub, tc.token, testNow, tc.want)
		})
	}
	for _, tc := range signed {
		t.Run(tc.name, func(t *testing.T) {
			mustReject(t, pub, craftClaims(t, priv, tc.body), testNow, tc.want)
		})
	}
}

// The prefix is checked before anything else, so tokens cannot be swapped
// between products — even if they were signed by the right key.
func TestForeignProductPrefix(t *testing.T) {
	pub, priv := newKeyPair(t)
	valid := mustSign(t, priv, defaultClaims())
	parts := strings.Split(valid, ".")

	for _, prefix := range []string{"ovc1", "jwt1", "VCH1", "vch1x", "vch2", ""} {
		mustReject(t, pub, prefix+"."+parts[1]+"."+parts[2], testNow, ErrMalformed)
	}

	// Correctly signed over the foreign prefix: still refused.
	body, err := json.Marshal(defaultClaims())
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	for _, prefix := range []string{"ovc1", "jwt1", "VCH1", ""} {
		mustReject(t, pub, craft(priv, prefix, body), testNow, ErrMalformed)
	}
}

func TestPublicKeyPEM(t *testing.T) {
	pub, priv := newKeyPair(t)
	body := PublicKeyPEM(priv)
	if body == nil {
		t.Fatal("PublicKeyPEM returned nil for a valid key")
	}
	block, _ := pem.Decode(body)
	if block == nil {
		t.Fatal("PublicKeyPEM is not PEM")
	}
	if block.Type != "PUBLIC KEY" {
		t.Fatalf("PEM block type = %q, want PUBLIC KEY", block.Type)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse public key PEM: %v", err)
	}
	got, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("PEM holds %T, want Ed25519", parsed)
	}
	if !bytes.Equal(got, pub) {
		t.Fatal("PEM public key differs from the keypair's public half")
	}

	for _, bad := range []ed25519.PrivateKey{nil, {}, make(ed25519.PrivateKey, 5)} {
		if pemBytes := PublicKeyPEM(bad); pemBytes != nil {
			t.Fatalf("PublicKeyPEM with %d-byte key returned %d bytes, want nil", len(bad), len(pemBytes))
		}
	}
}

// useTempDataDir points the key path at a throwaway data dir. SENTINEL_DB is
// the same switch store.DefaultPath honours, so KeyPath follows without a
// vouch-specific escape hatch.
func useTempDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SENTINEL_DB", filepath.Join(dir, "sentinel.db"))
	return dir
}

func TestKeyFilePermissionsAndReload(t *testing.T) {
	dir := useTempDataDir(t)

	priv, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("key length = %d, want %d", len(priv), ed25519.PrivateKeySize)
	}

	keyPath := KeyPath()
	if want := filepath.Join(dir, keyFile); keyPath != want {
		t.Fatalf("KeyPath = %q, want %q", keyPath, want)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("key mode = %04o, want 0600", mode)
	}

	pubPath := PublicKeyPath()
	pubInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatalf("stat public key: %v", err)
	}
	if mode := pubInfo.Mode().Perm(); mode != 0o644 {
		t.Fatalf("public key mode = %04o, want 0644", mode)
	}

	// The published PEM is the public half of the private key, and tokens it
	// signs verify against that PEM.
	block, _ := pem.Decode(mustRead(t, pubPath))
	if block == nil {
		t.Fatal("public key file is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse published public key: %v", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("published key holds %T, want Ed25519", parsed)
	}
	if !bytes.Equal(pub, priv.Public().(ed25519.PublicKey)) {
		t.Fatal("published public key is not the private key's public half")
	}
	tok := mustSign(t, priv, defaultClaims())
	if _, err := safeVerify(pub, tok, testNow); err != nil {
		t.Fatalf("token signed by loaded key does not verify against published PEM: %v", err)
	}

	// Reloading returns the same key and does not rewrite either file.
	keyBytes := mustRead(t, keyPath)
	pubBytes := mustRead(t, pubPath)

	again, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("second LoadOrCreateKey: %v", err)
	}
	if !bytes.Equal(again, priv) {
		t.Fatal("reload returned a different private key")
	}
	if !bytes.Equal(mustRead(t, keyPath), keyBytes) {
		t.Fatal("reload rewrote the private key file")
	}
	if !bytes.Equal(mustRead(t, pubPath), pubBytes) {
		t.Fatal("reload rewrote an already-correct public key file")
	}
}

// A published public half that was deleted is repaired on load, while the
// private key is left alone. Perimeter starts with only the PEM to go on.
func TestMissingPublicKeyIsRepublished(t *testing.T) {
	useTempDataDir(t)

	priv, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	if err := os.Remove(PublicKeyPath()); err != nil {
		t.Fatalf("remove public key: %v", err)
	}

	again, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey after removing public half: %v", err)
	}
	if !bytes.Equal(again, priv) {
		t.Fatal("private key changed while repairing the public half")
	}
	if _, err := os.Stat(PublicKeyPath()); err != nil {
		t.Fatalf("public key was not republished: %v", err)
	}
}

func TestKeyFileRoundTripsThroughDisk(t *testing.T) {
	useTempDataDir(t)

	priv, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}

	// A second, independent load must produce a key that verifies tokens made
	// by the first: that is the whole point of persisting it.
	tok := mustSign(t, priv, defaultClaims())
	loaded, err := LoadOrCreateKey()
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	if _, err := safeVerify(loaded.Public().(ed25519.PublicKey), tok, testNow); err != nil {
		t.Fatalf("Verify with reloaded key: %v", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return body
}
