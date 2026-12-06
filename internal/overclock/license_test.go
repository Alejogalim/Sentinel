package overclock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

func mustIssue(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	tok, err := Issue(priv, c)
	if err != nil {
		t.Fatalf("Issue(%+v): unexpected error: %v", c, err)
	}
	if tok == "" {
		t.Fatalf("Issue(%+v): empty token, nil error", c)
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

func futureExp() int64 { return testNow.Add(30 * 24 * time.Hour).Unix() }

func defaultClaims() Claims {
	return Claims{Email: "ada@example.com", Plan: PlanOverclock, Exp: futureExp()}
}

func TestIssueVerifyRoundTrip(t *testing.T) {
	pub, priv := newKeyPair(t)
	want := defaultClaims()

	tok := mustIssue(t, priv, want)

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
		t.Fatalf("Verify of freshly issued token: %v", err)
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
}

func TestIssueWithCorruptKeyFailsClosed(t *testing.T) {
	// A 64-byte blob whose halves do not belong together is exactly what a
	// corrupted key file could hand us. Issue must not panic, and anything it
	// returns must be unusable — never a licence that verifies.
	corrupt := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	for i := range corrupt {
		corrupt[i] = byte(i)
	}
	realPub := ed25519.NewKeyFromSeed(corrupt[:32]).Public().(ed25519.PublicKey)

	tok, err := Issue(corrupt, defaultClaims())
	if err != nil {
		if tok != "" {
			t.Fatalf("Issue returned token %q alongside error %v", tok, err)
		}
		return
	}
	if tok == "" {
		t.Fatal("Issue returned neither token nor error")
	}
	mustReject(t, realPub, tok, testNow, ErrSignature)
}

func TestIssueDefaultPlanIsOverclock(t *testing.T) {
	pub, priv := newKeyPair(t)
	tok := mustIssue(t, priv, Claims{Email: "no-plan@example.com"})
	got, err := safeVerify(pub, tok, testNow)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Plan != PlanOverclock {
		t.Fatalf("empty plan issued as %q, want %q", got.Plan, PlanOverclock)
	}
}

func TestIssueRejectsUnusableKey(t *testing.T) {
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
			tok, err := Issue(tc.priv, defaultClaims())
			if err == nil {
				t.Fatalf("Issue with %s key succeeded: %q", tc.name, tok)
			}
			if tok != "" {
				t.Fatalf("Issue with %s key returned token %q alongside error", tc.name, tok)
			}
		})
	}
}

// A token is signed over its own text, so any edit to the payload invalidates it.
func TestTamperedPayload(t *testing.T) {
	pub, priv := newKeyPair(t)
	tok := mustIssue(t, priv, defaultClaims())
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

// Non-canonical base64 must not buy an attacker anything. Go's decoder ignores
// the spare bits in a final base64 character, so several payload strings decode
// to the same JSON. The signature covers the encoded text, so a re-encoded
// payload with the original signature must still fail.
func TestNonCanonicalPayloadStillRequiresSignature(t *testing.T) {
	pub, priv := newKeyPair(t)

	// Try three body lengths so at least one ends with spare bits whatever the
	// JSON encoder does.
	found := 0
	for pad := 0; pad < 3; pad++ {
		body, err := json.Marshal(Claims{
			Email: "a" + strings.Repeat("x", pad) + "@b.c",
			Plan:  PlanOverclock,
			Exp:   futureExp(),
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		parts := strings.Split(craftClaims(t, priv, string(body)), ".")

		wantBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("decode payload: %v", err)
		}

		last := parts[1][len(parts[1])-1]
		for i := 0; i < len(b64urlAlphabet); i++ {
			if b64urlAlphabet[i] == last {
				continue
			}
			variant := parts[1][:len(parts[1])-1] + string(b64urlAlphabet[i])
			gotBytes, decErr := base64.RawURLEncoding.DecodeString(variant)
			if decErr != nil || !bytes.Equal(gotBytes, wantBytes) {
				continue
			}
			found++
			claims, verr := safeVerify(pub, parts[0]+"."+variant+"."+parts[2], testNow)
			if verr == nil {
				t.Fatalf("accepted non-canonical payload %q with the original signature: claims=%+v", variant, claims)
			}
			if !errors.Is(verr, ErrSignature) {
				t.Fatalf("non-canonical payload error = %v, want ErrSignature", verr)
			}
		}
	}
	if found == 0 {
		t.Fatal("probe found no malleable base64 variant; the test is not exercising the decoder")
	}
	t.Logf("rejected %d non-canonical payload variants", found)
}

func TestTamperedSignature(t *testing.T) {
	pub, priv := newKeyPair(t)
	tok := mustIssue(t, priv, defaultClaims())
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
}

func TestWrongKey(t *testing.T) {
	pubA, privA := newKeyPair(t)
	pubB, privB := newKeyPair(t)
	if bytes.Equal(pubA, pubB) {
		t.Fatal("generated keypairs are identical")
	}

	tokA := mustIssue(t, privA, defaultClaims())
	tokB := mustIssue(t, privB, defaultClaims())

	if _, err := safeVerify(pubA, tokA, testNow); err != nil {
		t.Fatalf("token A with key A: %v", err)
	}
	if _, err := safeVerify(pubB, tokB, testNow); err != nil {
		t.Fatalf("token B with key B: %v", err)
	}
	mustReject(t, pubB, tokA, testNow, ErrSignature)
	mustReject(t, pubA, tokB, testNow, ErrSignature)

	// Key-half confusion: the private key's first 32 bytes are the seed, which is
	// not a public key. Using it as one must not verify anything.
	tokA2 := mustIssue(t, privA, defaultClaims())
	mustReject(t, ed25519.PublicKey(privA[:32]), tokA2, testNow, ErrSignature)
}

func TestVerifyRejectsUnusablePublicKey(t *testing.T) {
	_, priv := newKeyPair(t)
	tok := mustIssue(t, priv, defaultClaims())

	for _, pub := range []ed25519.PublicKey{nil, {}, make(ed25519.PublicKey, 5), make(ed25519.PublicKey, 64)} {
		got, err := safeVerify(pub, tok, testNow)
		if err == nil {
			t.Fatalf("Verify with %d-byte public key accepted token: %+v", len(pub), got)
		}
		if strings.HasPrefix(err.Error(), "panic in Verify") {
			t.Fatalf("Verify panicked on %d-byte public key: %v", len(pub), err)
		}
		if got != (Claims{}) {
			t.Fatalf("Verify with %d-byte public key returned claims %+v", len(pub), got)
		}
	}
}

// Expiry is inclusive: a token is good up to and including the second it
// expires, and dead from the next second on. Verify and Describe must agree.
func TestExpiryBoundary(t *testing.T) {
	pub, priv := newKeyPair(t)
	exp := testNow.Unix()
	c := Claims{Email: "edge@example.com", Plan: PlanOverclock, Exp: exp}
	tok := mustIssue(t, priv, c)

	before := time.Unix(exp-1, 0).UTC()
	atExp := time.Unix(exp, 0).UTC()
	after := time.Unix(exp+1, 0).UTC()

	if got, err := safeVerify(pub, tok, before); err != nil {
		t.Fatalf("one second before expiry: %v", err)
	} else if got != c {
		t.Fatalf("claims before expiry = %+v, want %+v", got, c)
	}

	got, err := safeVerify(pub, tok, atExp)
	if err != nil {
		t.Fatalf("exactly at expiry must still verify (inclusive boundary): %v", err)
	}
	if got != c {
		t.Fatalf("claims at expiry = %+v, want %+v", got, c)
	}
	if st := Describe(c, atExp); !st.Active || st.Plan != PlanOverclock {
		t.Fatalf("Describe at exact expiry = %+v, want active overclock", st)
	}

	// Sub-second times are truncated to whole seconds, so the token is valid for
	// the whole of its expiry second. This is the documented inclusive boundary,
	// not an accident of the comparison.
	lastMoment := time.Unix(exp, 999_999_999).UTC()
	if _, err := safeVerify(pub, tok, lastMoment); err != nil {
		t.Fatalf("last nanosecond of the expiry second: %v", err)
	}
	if st := Describe(c, lastMoment); !st.Active {
		t.Fatalf("Describe at %s = %+v, want active", lastMoment, st)
	}

	mustReject(t, pub, tok, after, ErrExpired)
	if st := Describe(c, after); st.Active || len(st.Unlocked) != 0 || st.Plan != PlanOverclock {
		t.Fatalf("Describe one second after expiry = %+v, want inactive with the paid plan kept and nothing unlocked", st)
	}
}

func TestExpiredLongAgo(t *testing.T) {
	pub, priv := newKeyPair(t)
	c := Claims{Email: "old@example.com", Plan: PlanOverclock, Exp: testNow.Add(-365 * 24 * time.Hour).Unix()}
	tok := mustIssue(t, priv, c)
	mustReject(t, pub, tok, testNow, ErrExpired)

	// A negative expiry is even more expired, never "never".
	neg := Claims{Plan: PlanStudent, Exp: -1}
	mustReject(t, pub, mustIssue(t, priv, neg), testNow, ErrExpired)
}

func TestExpZeroNeverExpires(t *testing.T) {
	pub, priv := newKeyPair(t)
	c := Claims{Email: "forever@example.com", Plan: PlanStudent, Exp: 0}
	tok := mustIssue(t, priv, c)

	for _, now := range []time.Time{
		time.Unix(0, 0).UTC(),
		testNow,
		time.Date(3000, time.January, 1, 0, 0, 0, 0, time.UTC),
	} {
		got, err := safeVerify(pub, tok, now)
		if err != nil {
			t.Fatalf("exp=0 rejected at %s: %v", now, err)
		}
		if got != c {
			t.Fatalf("exp=0 claims at %s = %+v, want %+v", now, got, c)
		}
		st := Describe(got, now)
		if !st.Active || st.Plan != PlanStudent || st.Expires != "" {
			t.Fatalf("Describe(exp=0) at %s = %+v, want active student with no Expires", now, st)
		}
	}
}

func TestGarbageInputs(t *testing.T) {
	pub, priv := newKeyPair(t)
	valid := mustIssue(t, priv, defaultClaims())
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
		{"prefix only", "ovc1", ErrMalformed},
		{"prefix and dot", "ovc1.", ErrMalformed},
		// An empty signature segment decodes to zero bytes, so this is a
		// signature failure rather than a shape failure.
		{"prefix and two dots", "ovc1..", ErrSignature},
		{"prefix and payload only", validParts[0] + "." + validParts[1], ErrMalformed},
		{"three foreign segments", "a.b.c", ErrMalformed},
		{"four segments", valid + ".extra", ErrMalformed},
		{"bad base64 signature", "ovc1." + validParts[1] + ".!!!", ErrMalformed},
		{"padded signature", "ovc1." + validParts[1] + "." + validParts[2] + "==", ErrMalformed},
		// The signature is checked before the payload is touched, so a junk
		// payload under a junk signature is a signature failure. That ordering
		// is deliberate: unauthenticated bytes are never parsed.
		{"bad base64 payload", "ovc1.!!!.AAAA", ErrSignature},
		{"unicode payload", "ovc1.ä." + validParts[2], ErrSignature},
		// Go's base64 decoder ignores \r and \n, so this decodes to a short
		// signature and fails verification rather than the decode.
		{"newline in signature", "ovc1." + validParts[1] + ".AAA\nAAA", ErrSignature},
		{"huge garbage", "ovc1." + string(huge) + ".AAAA", ErrSignature},
		{"huge valid-shaped payload", "ovc1." + base64.RawURLEncoding.EncodeToString(huge) + ".AAAA", ErrSignature},
	}

	// Correctly signed but semantically broken payloads.
	signed := []struct {
		name string
		body string
		want error
	}{
		{"not json", "this is definitely not json", ErrMalformed},
		{"empty payload", "", ErrMalformed},
		{"json array", `["ada", "overclock", 99]`, ErrMalformed},
		{"json string", `"overclock"`, ErrMalformed},
		{"json number", `42`, ErrMalformed},
		{"null", `null`, ErrPlan},
		{"empty object", `{}`, ErrPlan},
		{"wrong email type", fmt.Sprintf(`{"email":42,"plan":"overclock","exp":%d}`, future), ErrMalformed},
		{"wrong plan type", fmt.Sprintf(`{"email":"a@b.c","plan":7,"exp":%d}`, future), ErrMalformed},
		{"wrong exp type", `{"email":"a@b.c","plan":"overclock","exp":"tomorrow"}`, ErrMalformed},
		{"fractional exp", `{"email":"a@b.c","plan":"overclock","exp":1.5}`, ErrMalformed},
		{"trailing json garbage", fmt.Sprintf(`{"email":"a@b.c","plan":"overclock","exp":%d} x`, future), ErrMalformed},
		{"nested nonsense", `{"email":{"plan":{"exp":[1,2,3]}},"plan":"overclock","exp":99}`, ErrMalformed},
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

	// Surrounding whitespace is the one thing a paste is allowed to add.
	got, err := safeVerify(pub, "  "+valid+"\n", testNow)
	if err != nil {
		t.Fatalf("token with surrounding whitespace rejected: %v", err)
	}
	if got != (Claims{Email: "ada@example.com", Plan: PlanOverclock, Exp: futureExp()}) {
		t.Fatalf("whitespace-trimmed token claims = %+v", got)
	}
}

// The prefix is checked before anything else, so tokens cannot be swapped
// between products — even if they were signed by the right key.
func TestForeignProductPrefix(t *testing.T) {
	pub, priv := newKeyPair(t)
	valid := mustIssue(t, priv, defaultClaims())
	parts := strings.Split(valid, ".")

	mustReject(t, pub, "jwt1."+parts[1]+"."+parts[2], testNow, ErrMalformed)
	mustReject(t, pub, "OVC1."+parts[1]+"."+parts[2], testNow, ErrMalformed)
	mustReject(t, pub, "ovc1x."+parts[1]+"."+parts[2], testNow, ErrMalformed)
	mustReject(t, pub, "ovc2."+parts[1]+"."+parts[2], testNow, ErrMalformed)

	// Correctly signed over the foreign prefix: still refused. The last one is
	// interesting: Verify trims surrounding whitespace from the whole token, so
	// a " ovc1" prefix is normalised to "ovc1" — but the signature was made over
	// " ovc1...", so it cannot verify.
	for _, prefix := range []string{"jwt1", "OVC1", "ovc1x", ""} {
		body, err := json.Marshal(defaultClaims())
		if err != nil {
			t.Fatalf("marshal claims: %v", err)
		}
		mustReject(t, pub, craft(priv, prefix, body), testNow, ErrMalformed)
	}

	body, err := json.Marshal(defaultClaims())
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	mustReject(t, pub, craft(priv, " ovc1", body), testNow, ErrSignature)
}

func TestUnknownPlanOnIssue(t *testing.T) {
	_, priv := newKeyPair(t)

	for _, plan := range []string{"enterprise", "pro", "Overclock", "OVERCLOCK", "Student", "free ", " free", ""} {
		if plan == "" {
			continue // empty defaults to overclock, covered separately
		}
		t.Run(plan, func(t *testing.T) {
			tok, err := Issue(priv, Claims{Email: "a@b.c", Plan: plan, Exp: futureExp()})
			if !errors.Is(err, ErrPlan) {
				t.Fatalf("Issue with plan %q error = %v, want ErrPlan", plan, err)
			}
			if tok != "" {
				t.Fatalf("Issue with plan %q returned token %q", plan, tok)
			}
		})
	}

	for _, plan := range []string{PlanFree, PlanOverclock, PlanStudent} {
		if _, err := Issue(priv, Claims{Plan: plan, Exp: futureExp()}); err != nil {
			t.Fatalf("Issue with known plan %q: %v", plan, err)
		}
	}
}

// Even a correctly signed token is useless if its plan is not one of ours:
// the check must happen at verification, not just at issuance.
func TestUnknownPlanOnVerify(t *testing.T) {
	pub, priv := newKeyPair(t)
	future := futureExp()

	for _, plan := range []string{"enterprise", "pro", "Overclock", "OVERCLOCK", "free ", ""} {
		body := fmt.Sprintf(`{"email":"a@b.c","plan":%q,"exp":%d}`, plan, future)
		mustReject(t, pub, craftClaims(t, priv, body), testNow, ErrPlan)
	}

	// Missing plan key entirely.
	mustReject(t, pub, craftClaims(t, priv, fmt.Sprintf(`{"email":"a@b.c","exp":%d}`, future)), testNow, ErrPlan)
}

// Editing the payload to grant more than was paid for must never work.
func TestCannotEscalateWithoutSigning(t *testing.T) {
	pub, priv := newKeyPair(t)

	free, err := Issue(priv, Claims{Email: "cheapskate@example.com", Plan: PlanFree, Exp: futureExp()})
	if err != nil {
		t.Fatalf("Issue free: %v", err)
	}
	paid, err := Issue(priv, Claims{Email: "payer@example.com", Plan: PlanOverclock, Exp: futureExp()})
	if err != nil {
		t.Fatalf("Issue paid: %v", err)
	}

	rewrite := func(tok string, mut func(map[string]any)) string {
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

	upgraded := rewrite(free, func(m map[string]any) { m["plan"] = PlanOverclock })
	mustReject(t, pub, upgraded, testNow, ErrSignature)

	// Self-upgrade of the plan field of a paid token to something unknown.
	mustReject(t, pub, rewrite(paid, func(m map[string]any) { m["plan"] = "enterprise" }), testNow, ErrSignature)

	// Push the expiry out by a century.
	mustReject(t, pub, rewrite(paid, func(m map[string]any) { m["exp"] = float64(futureExp() + 100*365*24*3600) }), testNow, ErrSignature)

	// Splice the signature of the free token onto the paid payload.
	paidParts := strings.Split(paid, ".")
	freeParts := strings.Split(free, ".")
	mustReject(t, pub, paidParts[0]+"."+paidParts[1]+"."+freeParts[2], testNow, ErrSignature)

	// And the reverse splice: free payload, paid signature.
	mustReject(t, pub, freeParts[0]+"."+freeParts[1]+"."+paidParts[2], testNow, ErrSignature)
}

// The embedded demo key must be the only thing that opens a shipped build:
// a perfectly valid licence from any other keypair is refused.
func TestEmbeddedPublicKeyCannotBeBypassed(t *testing.T) {
	if len(PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("embedded PublicKey length = %d, want %d", len(PublicKey), ed25519.PublicKeySize)
	}

	otherPub, otherPriv := newKeyPair(t)
	if bytes.Equal(otherPub, PublicKey) {
		t.Fatal("second keypair matches the embedded public key")
	}

	// A "beautiful" licence: correct shape, correct plan, far-future expiry,
	// genuinely signed — just by the wrong key.
	forged := mustIssue(t, otherPriv, Claims{
		Email: "attacker@example.com",
		Plan:  PlanOverclock,
		Exp:   time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC).Unix(),
	})
	mustReject(t, PublicKey, forged, testNow, ErrSignature)

	// Also forged by hand, in case Issue ever changes.
	body, err := json.Marshal(Claims{Email: "attacker@example.com", Plan: PlanOverclock, Exp: 4102444800})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	mustReject(t, PublicKey, craft(otherPriv, tokenPrefix, body), testNow, ErrSignature)

	// The same token is fine for the key that actually signed it, proving the
	// rejection above is about the key and not a malformed token.
	if got, err := safeVerify(otherPub, forged, testNow); err != nil {
		t.Fatalf("forged token did not verify against its own key: %v", err)
	} else if got.Plan != PlanOverclock {
		t.Fatalf("forged token claims = %+v", got)
	}

	// Replacing the embedded key with a wrong-length blob fails closed.
	if _, err := safeVerify(ed25519.PublicKey("short"), forged, testNow); err == nil {
		t.Fatal("Verify accepted a token with a 5-byte public key")
	}
}

func TestAllowed(t *testing.T) {
	if len(Gated) == 0 {
		t.Fatal("Gated is empty")
	}
	seen := map[Feature]bool{}
	for _, f := range Gated {
		if seen[f] {
			t.Fatalf("duplicate gated feature %q", f)
		}
		seen[f] = true
	}
	for _, f := range []Feature{FeatureHostedPerimeter, FeatureNightscope, FeatureLineup, FeatureCloudAI} {
		if !seen[f] {
			t.Fatalf("Gated is missing %q", f)
		}
	}

	for _, f := range Gated {
		for _, plan := range []string{"", "free", PlanFree, "Free", "Overclock", "OVERCLOCK", "enterprise", "pro", "free "} {
			if Allowed(plan, f) {
				t.Fatalf("Allowed(%q, %q) = true, want false", plan, f)
			}
		}
		for _, plan := range []string{PlanOverclock, PlanStudent} {
			if !Allowed(plan, f) {
				t.Fatalf("Allowed(%q, %q) = false, want true", plan, f)
			}
		}
	}

	// Unknown plans cannot unlock even an unknown feature.
	if Allowed("enterprise", Feature("made_up")) {
		t.Fatal("Allowed(\"enterprise\", \"made_up\") = true")
	}
}

func TestDescribeFree(t *testing.T) {
	st := Describe(Claims{Email: "free@example.com", Plan: PlanFree, Exp: futureExp()}, testNow)
	if st.Active {
		t.Fatalf("free status Active = true; a free install is not entitled: %+v", st)
	}
	if st.Plan != PlanFree {
		t.Fatalf("free status Plan = %q, want %q", st.Plan, PlanFree)
	}
	if len(st.Unlocked) != 0 {
		t.Fatalf("free status Unlocked = %v, want none", st.Unlocked)
	}
	if len(st.Locked) != len(Gated) {
		t.Fatalf("free status Locked = %v, want all %d features", st.Locked, len(Gated))
	}
	for i, f := range Gated {
		if st.Locked[i] != string(f) {
			t.Fatalf("free status Locked[%d] = %q, want %q", i, st.Locked[i], f)
		}
	}
}

func TestDescribePaid(t *testing.T) {
	for _, plan := range []string{PlanOverclock, PlanStudent} {
		t.Run(plan, func(t *testing.T) {
			st := Describe(Claims{Email: "paid@example.com", Plan: plan, Exp: futureExp()}, testNow)
			if !st.Active {
				t.Fatalf("%s status Active = false, want true: %+v", plan, st)
			}
			if st.Plan != plan {
				t.Fatalf("%s status Plan = %q", plan, st.Plan)
			}
			if len(st.Locked) != 0 {
				t.Fatalf("%s status Locked = %v, want none", plan, st.Locked)
			}
			if len(st.Unlocked) != len(Gated) {
				t.Fatalf("%s status Unlocked = %v, want all %d features", plan, st.Unlocked, len(Gated))
			}
			for i, f := range Gated {
				if st.Unlocked[i] != string(f) {
					t.Fatalf("%s status Unlocked[%d] = %q, want %q", plan, i, st.Unlocked[i], f)
				}
			}
		})
	}
}

// An expired pro licence degrades to free — it does not keep its features and
// it does not claim to be active.
func TestDescribeExpired(t *testing.T) {
	exp := testNow.Add(-24 * time.Hour).Unix()
	c := Claims{Email: "lapsed@example.com", Plan: PlanOverclock, Exp: exp}
	st := Describe(c, testNow)

	if st.Active {
		t.Fatalf("expired status Active = true, want false: %+v", st)
	}
	if st.Plan != PlanOverclock {
		t.Fatalf("expired status Plan = %q; keep the paid plan so the UI can say expired", st.Plan)
	}
	if len(st.Unlocked) != 0 {
		t.Fatalf("expired status Unlocked = %v, want none", st.Unlocked)
	}
	if len(st.Locked) != len(Gated) {
		t.Fatalf("expired status Locked = %v, want all %d features", st.Locked, len(Gated))
	}
	for _, f := range Gated {
		if Allowed(st.Plan, f) && st.Active {
			t.Fatalf("expired status allows %q", f)
		}
	}

	// The expiry itself is still reported, so the UI can say when it lapsed.
	want := time.Unix(exp, 0).UTC().Format(time.RFC3339)
	if st.Expires != want {
		t.Fatalf("expired status Expires = %q, want %q", st.Expires, want)
	}
	if _, err := time.Parse(time.RFC3339, st.Expires); err != nil {
		t.Fatalf("expired status Expires is not RFC3339: %v", err)
	}
}

func TestDescribeExpiresFormat(t *testing.T) {
	exp := time.Date(2028, time.January, 2, 3, 4, 5, 0, time.UTC).Unix()

	for _, now := range []time.Time{
		time.Date(2027, time.June, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2028, time.January, 2, 3, 4, 5, 0, time.FixedZone("PDT", -7*3600)),
	} {
		st := Describe(Claims{Plan: PlanOverclock, Exp: exp}, now)
		if want := "2028-01-02T03:04:05Z"; st.Expires != want {
			t.Fatalf("Expires = %q, want %q", st.Expires, want)
		}
		parsed, err := time.Parse(time.RFC3339, st.Expires)
		if err != nil {
			t.Fatalf("Expires %q is not RFC3339: %v", st.Expires, err)
		}
		if parsed.Unix() != exp {
			t.Fatalf("Expires parses to %d, want %d", parsed.Unix(), exp)
		}
		if parsed.Location() != time.UTC {
			t.Fatalf("Expires location = %v, want UTC", parsed.Location())
		}
		if strings.Contains(st.Expires, "+") || !strings.HasSuffix(st.Expires, "Z") {
			t.Fatalf("Expires = %q, want a UTC Z-suffixed timestamp", st.Expires)
		}
	}

	// No expiry → no Expires field to render.
	if st := Describe(Claims{Plan: PlanStudent, Exp: 0}, testNow); st.Expires != "" {
		t.Fatalf("Expires for exp=0 = %q, want empty", st.Expires)
	}
}

// Status is the payload the UI renders, so both feature lists must always be
// JSON arrays. A nil slice marshals to `null`, which breaks any client that
// maps over the field ("cannot read properties of null").
func TestDescribeListsAreAlwaysArrays(t *testing.T) {
	cases := []struct {
		name   string
		claims Claims
	}{
		{"free", Claims{Email: "free@example.com", Plan: PlanFree, Exp: futureExp()}},
		{"overclock", Claims{Email: "paid@example.com", Plan: PlanOverclock, Exp: futureExp()}},
		{"student never expires", Claims{Plan: PlanStudent, Exp: 0}},
		{"expired", Claims{Plan: PlanOverclock, Exp: testNow.Add(-time.Hour).Unix()}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(Describe(tc.claims, testNow))
			if err != nil {
				t.Fatalf("marshal status: %v", err)
			}

			var raw map[string]json.RawMessage
			if err := json.Unmarshal(body, &raw); err != nil {
				t.Fatalf("unmarshal status: %v", err)
			}
			for _, key := range []string{"unlocked", "locked"} {
				value, ok := raw[key]
				if !ok {
					t.Fatalf("status %s is missing %q: %s", tc.name, key, body)
				}
				if string(value) == "null" {
					t.Fatalf("status %s has %q: null, want an array: %s", tc.name, key, body)
				}
				var list []string
				if err := json.Unmarshal(value, &list); err != nil {
					t.Fatalf("status %s field %q is not an array of strings: %v (%s)", tc.name, key, err, body)
				}
			}
		})
	}

	// FreeStatus goes down the same path and must behave identically.
	body, err := json.Marshal(FreeStatus())
	if err != nil {
		t.Fatalf("marshal FreeStatus: %v", err)
	}
	if bytes.Contains(body, []byte(`"unlocked":null`)) || bytes.Contains(body, []byte(`"locked":null`)) {
		t.Fatalf("FreeStatus marshals a null list: %s", body)
	}
}

func TestFreeStatus(t *testing.T) {
	st := FreeStatus()
	if st.Plan != PlanFree {
		t.Fatalf("FreeStatus Plan = %q, want %q", st.Plan, PlanFree)
	}
	if st.Active {
		t.Fatal("FreeStatus Active = true; a free install has no entitlement")
	}
	if st.Expires != "" {
		t.Fatalf("FreeStatus Expires = %q, want empty", st.Expires)
	}
	if len(st.Unlocked) != 0 || len(st.Locked) != len(Gated) {
		t.Fatalf("FreeStatus Unlocked=%v Locked=%v, want none unlocked and all locked", st.Unlocked, st.Locked)
	}
}

// A full lifecycle: issue → verify → describe, then the same token after the
// clock passes the expiry, with no network involved anywhere.
func TestOfflineLifecycle(t *testing.T) {
	pub, priv := newKeyPair(t)
	c := Claims{Email: "offline@example.com", Plan: PlanStudent, Exp: testNow.Add(48 * time.Hour).Unix()}
	tok := mustIssue(t, priv, c)

	claims, err := safeVerify(pub, tok, testNow)
	if err != nil {
		t.Fatalf("Verify while valid: %v", err)
	}
	st := Describe(claims, testNow)
	if !st.Active || len(st.Unlocked) != len(Gated) || len(st.Locked) != 0 {
		t.Fatalf("valid licence status = %+v, want everything unlocked", st)
	}

	if _, err := safeVerify(pub, tok, testNow.Add(49*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("Verify after expiry error = %v, want ErrExpired", err)
	}
	st = Describe(claims, testNow.Add(49*time.Hour))
	if st.Active || len(st.Unlocked) != 0 || len(st.Locked) != len(Gated) {
		t.Fatalf("expired licence status = %+v, want everything locked", st)
	}
}
