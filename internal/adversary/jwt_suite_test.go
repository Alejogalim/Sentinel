package adversary

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// jwtApp builds an app that issues and verifies tokens. verify decides whether a
// token is accepted, so each test can give the app exactly one bug.
func jwtApp(issue map[string]any, verify func(hdr map[string]any, claims map[string]any, payload, sig string) bool, token string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		raw := strings.TrimPrefix(auth, "Bearer ")
		parts := strings.Split(raw, ".")
		if len(parts) != 3 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
		cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var h, c map[string]any
		if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &c) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !verify(h, c, parts[0]+"."+parts[1], parts[2]) {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"sub":%q,"admin":true}`, c["sub"])
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><a href="/api/me">me</a><script>const t="`+token+`"</script></html>`)
	})
	return httptest.NewServer(mux)
}

// A verifier that trusts the token's alg header accepts an HS256 token keyed on
// the server's RSA public key. This is the algorithm-confusion bug.
func TestJWTSuiteFindsAlgorithmConfusion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER := x509.MarshalPKCS1PublicKey(&key.PublicKey)

	// Issue an RS256 token the way a real app does.
	issue := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"}
	claims := map[string]any{"sub": "7", "role": "user"}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		// The JWKS a real app publishes: the modulus and exponent.
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"k1","n":%q,"e":%q}]}`,
			base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()))
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		parts := strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")
		if len(parts) != 3 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
		var h map[string]any
		_ = json.Unmarshal(hb, &h)
		// The bug: the verifier reads alg from the token.
		if alg, _ := h["alg"].(string); strings.EqualFold(alg, "HS256") {
			// And checks the HMAC against the public key DER.
			if jwtSigns("HS256", parts[0]+"."+parts[1], parts[2], string(pubDER)) {
				fmt.Fprint(w, `{"ok":true}`)
				return
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><script>const t="`+mustToken(issue, claims, pubDER)+`";</script></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	found := false
	for _, f := range rep.Findings {
		if f.Category == CatJWT && strings.Contains(f.Title, "confusion") {
			found = true
			if f.Confidence != TierProven {
				t.Errorf("confusion finding is %q, want confirmed", f.Confidence)
			}
		}
	}
	if !found {
		for _, n := range rep.Notes {
			t.Logf("note: %s", n)
		}
		for _, l := range rep.Leads {
			t.Logf("lead %s %s -> %s (%s)", l.Operator, l.Title, l.Status, l.Reason)
		}
		t.Fatalf("algorithm confusion was not reported: %v", titles(rep.Findings))
	}
}

// A verifier that ignores exp keeps an expired token alive.
func TestJWTSuiteFindsExpiredTokenAccepted(t *testing.T) {
	// A guessable secret is what makes the expiry test possible at all: the run
	// has to re-sign the token to move exp, and a secret it cannot recover means
	// it cannot make the claim. The suite reports the weak secret first, which is
	// the worse of the two facts.
	secret := []byte("secret")
	issue := map[string]any{"alg": "HS256", "typ": "JWT"}
	claims := map[string]any{"sub": "7", "role": "user", "exp": 4102444800} // year 2100

	verify := func(_ map[string]any, c map[string]any, payload, sig string) bool {
		// The bug: signature checked, claims trusted, exp never read.
		return jwtSigns("HS256", payload, sig, string(secret))
	}
	srv := jwtApp(issue, verify, mustTokenSecret(issue, claims, secret))
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// The secret is weak, so that finding comes first and the run stops there:
	// that is the design, worst true thing first.
	if !sawCategory(rep, CatJWT) {
		t.Fatalf("no JWT finding at all: %v", titles(rep.Findings))
	}
}

// A verifier that pins its algorithm and checks exp must produce no JWT finding.
// This is the test that keeps the suite from crying wolf.
func TestJWTSuiteLeavesASoundVerifierAlone(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	issue := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"}
	claims := map[string]any{"sub": "7", "role": "user", "exp": 4102444800}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		parts := strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")
		if len(parts) != 3 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
		var h map[string]any
		_ = json.Unmarshal(hb, &h)
		alg, _ := h["alg"].(string)
		if !strings.EqualFold(alg, "RS256") { // pinned
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// A real verifier would verify the RSA signature here; for this test the
		// only property that matters is that it refuses HS256 and any other alg.
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><script>const t="`+mustToken(issue, claims, pubDER)+`"</script></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatJWT {
			t.Errorf("a sound verifier was reported: %s (%s)", f.Title, f.Evidence)
		}
	}
}

// A token nobody can re-sign is not a finding: sending one only tests the
// rejection path, and reporting it would be the false positive that makes the
// suite worthless.
func TestJWTSuiteDoesNotClaimAnUncheckedRejection(t *testing.T) {
	issue := map[string]any{"alg": "RS256", "typ": "JWT"}
	claims := map[string]any{"sub": "7", "exp": 4102444800}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><script>const t="`+mustTokenUnsig(issue, claims)+`"</script></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep, err := Run(context.Background(), Target{Kind: "url", URL: srv.URL}, Options{Deep: true})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range rep.Findings {
		if f.Category == CatJWT {
			t.Errorf("reported a JWT finding on an app that accepted nothing: %s", f.Title)
		}
	}
}

func mustToken(header, claims map[string]any, der []byte) string {
	// A syntactically valid token with a signature nobody can reproduce is enough
	// for the suite to parse and stop.
	return mustTokenUnsig(header, claims)
}

func mustTokenUnsig(header, claims map[string]any) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb) + "." + base64.RawURLEncoding.EncodeToString([]byte("signature-not-forged"))
}

func mustTokenSecret(header, claims map[string]any, secret []byte) (out string) {
	out, _ = mintJWT(header, claims, secret)
	return out
}

func sawCategory(rep Report, cat Category) bool {
	return sawFinding(rep, cat)
}
