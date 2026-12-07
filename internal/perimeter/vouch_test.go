package perimeter

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alejogalim/sentinel/internal/events"
)

// vouchKeyPair writes a fresh Ed25519 public key as PEM and returns it with its
// private half and the file path.
func vouchKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "vouch.pub.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return pub, priv, path
}

// vouchToken mints a token for claims signed with priv.
func vouchToken(t *testing.T, priv ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	sig := ed25519.Sign(priv, []byte(vouchScheme+"."+payload))
	return vouchScheme + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// liveClaims is a token body that expires in an hour.
func liveClaims() map[string]any {
	return map[string]any{
		"email": "verified@sentinel.test",
		"tier":  "verified",
		"exp":   time.Now().Add(time.Hour).Unix(),
	}
}

// vouchNext is the handler behind the gate; it records that it was reached.
func vouchNext(reached *bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*reached = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream"))
	})
}

// gateRequest sends one request through the gate with an optional cookie.
func gateRequest(t *testing.T, h http.Handler, path, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://gw"+path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: VouchCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestVouchGateValidTokenPasses(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	for name, claims := range map[string]map[string]any{
		"unix exp":      liveClaims(),
		"rfc3339 exp":   {"email": "a@b.test", "tier": "verified", "exp": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		"extra claims":  {"email": "a@b.test", "tier": "verified", "iat": 1, "exp": time.Now().Add(time.Hour).Unix()},
		"padded base64": nil, // built below, same claims, padded signature
	} {
		if claims == nil {
			token := vouchToken(t, priv, liveClaims())
			token = strings.TrimSuffix(token, "=") + "=="
			if rec := gateRequest(t, h, VouchPath, token); rec.Code != http.StatusOK {
				t.Fatalf("%s: status %d, want 200", name, rec.Code)
			}
			continue
		}
		token := vouchToken(t, priv, claims)
		if rec := gateRequest(t, h, VouchPath, token); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200", name, rec.Code)
		}
	}
	if !reached {
		t.Fatal("a valid token did not reach the protected handler")
	}
}

func TestVouchGateMissingCookie(t *testing.T) {
	_, _, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	rec := gateRequest(t, h, VouchPath, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["error"] != vouchDenied {
		t.Fatalf("error %q, want %q", body["error"], vouchDenied)
	}
	if reached {
		t.Fatal("a refused request reached the protected handler")
	}
}

func TestVouchGateTamperedToken(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	token := vouchToken(t, priv, liveClaims())
	parts := strings.Split(token, ".")
	payload := []byte(parts[1])
	// Flip one payload character (keeping it base64url) so the JSON still parses
	// but the signed bytes changed.
	mid := len(payload) / 2
	if payload[mid] == 'A' {
		payload[mid] = 'B'
	} else {
		payload[mid] = 'A'
	}
	forged := parts[0] + "." + string(payload) + "." + parts[2]
	if rec := gateRequest(t, h, VouchPath, forged); rec.Code != http.StatusForbidden {
		t.Fatalf("tampered payload: status %d, want 403", rec.Code)
	}

	// A flipped signature byte must fail too.
	sig := []byte(parts[2])
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	if rec := gateRequest(t, h, VouchPath, parts[0]+"."+parts[1]+"."+string(sig)); rec.Code != http.StatusForbidden {
		t.Fatalf("tampered signature: status %d, want 403", rec.Code)
	}
	if reached {
		t.Fatal("a tampered token reached the protected handler")
	}
}

func TestVouchGateExpiredToken(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	expired := vouchToken(t, priv, map[string]any{"email": "a@b.test", "exp": time.Now().Add(-time.Minute).Unix()})
	if rec := gateRequest(t, h, VouchPath, expired); rec.Code != http.StatusForbidden {
		t.Fatalf("expired: status %d, want 403", rec.Code)
	}

	// A token without exp would be a permanent credential, so it is refused.
	noExp := vouchToken(t, priv, map[string]any{"email": "a@b.test"})
	if rec := gateRequest(t, h, VouchPath, noExp); rec.Code != http.StatusForbidden {
		t.Fatalf("no exp: status %d, want 403", rec.Code)
	}
	if reached {
		t.Fatal("an expired token reached the protected handler")
	}
}

func TestVouchGateWrongKey(t *testing.T) {
	_, _, path := vouchKeyPair(t)      // the gate's key
	_, otherPriv, _ := vouchKeyPair(t) // someone else's key
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	token := vouchToken(t, otherPriv, liveClaims())
	if rec := gateRequest(t, h, VouchPath, token); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong key: status %d, want 403", rec.Code)
	}
	if reached {
		t.Fatal("a token signed by another key reached the protected handler")
	}
}

func TestVouchGateOtherPathsUnaffected(t *testing.T) {
	_, _, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	for _, p := range []string{"/", "/api/materials", "/api/quotes", "/api/materials/export/extra"} {
		if rec := gateRequest(t, h, p, ""); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200 (untouched)", p, rec.Code)
		}
		if rec := gateRequest(t, h, p, "garbage.token.here"); rec.Code != http.StatusOK {
			t.Fatalf("%s with a bad cookie: status %d, want 200 (untouched)", p, rec.Code)
		}
	}
	// Cosmetic spellings of the protected path are gated too.
	for _, p := range []string{VouchPath + "/", "//api/materials/export"} {
		if rec := gateRequest(t, h, p, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: status %d, want 403", p, rec.Code)
		}
	}
	if !reached {
		t.Fatal("unprotected paths did not reach the handler")
	}
}

func TestVouchGateNoKeyIsDisabled(t *testing.T) {
	reached := false
	h := VouchGate(filepath.Join(t.TempDir(), "absent.pub.pem"), VouchPath)(vouchNext(&reached))

	if rec := gateRequest(t, h, VouchPath, ""); rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200 with no key (gate disabled)", rec.Code)
	}
	if !reached {
		t.Fatal("the gate refused traffic while disabled")
	}
}

// The gateway, not just the middleware, enforces the tier: the protected path is
// refused before the upstream is touched, and the neighbour API route is not.
func TestVouchGateGatewayIntegration(t *testing.T) {
	_, priv, path := vouchKeyPair(t)

	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"materials":["BM-7741-Q"]}`))
	}))
	t.Cleanup(up.Close)

	cfg := testConfig(up.URL)
	cfg.VouchPub = path
	g := testGateway(t, cfg, nil)

	// Refused: 403 JSON, upstream untouched.
	rec := do(g, "GET", "http://gw"+VouchPath)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no cookie: status %d, want 403", rec.Code)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("refused request reached the upstream %d times", got)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != vouchDenied {
		t.Fatalf("body %q (err %v)", rec.Body.String(), err)
	}

	// Allowed: the same path passes through with a valid cookie.
	req := httptest.NewRequest("GET", "http://gw"+VouchPath, nil)
	req.AddCookie(&http.Cookie{Name: VouchCookie, Value: vouchToken(t, priv, liveClaims())})
	rec = httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid cookie: status %d, want 200", rec.Code)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("upstream hits %d, want 1", got)
	}

	// The neighbouring /api route needs no token at all.
	if rec := do(g, "GET", "http://gw/api/materials"); rec.Code != http.StatusOK {
		t.Fatalf("/api/materials: status %d, want 200", rec.Code)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("upstream hits %d, want 2", got)
	}
}

func TestVouchConfigToggle(t *testing.T) {
	t.Setenv("PERIMETER_VOUCH_PUB", "/tmp/other.pub.pem")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.VouchPub != "/tmp/other.pub.pem" {
		t.Fatalf("vouch_pub %q, want the env value", cfg.VouchPub)
	}

	if err := os.Unsetenv("PERIMETER_VOUCH_PUB"); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.VouchPub != DefaultVouchPub() {
		t.Fatalf("default vouch_pub %q, want %q", cfg.VouchPub, DefaultVouchPub())
	}
}

// A verified client must not be refused by the anti-copy budgets it was just
// exempted from: the bulk export is by design thousands of records, far past
// the per-address daily budget, and the gate's whole point is that a known
// customer may have it.
func TestVerifiedClientBypassesRecordBudget(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		items := make([]string, 200)
		for i := range items {
			items[i] = fmt.Sprintf(`{"sku":"SKU-%03d","name":"item"}`, i)
		}
		io.WriteString(w, `{"materials":[`+strings.Join(items, ",")+`]}`)
	}))
	defer upstream.Close()

	cfg := DefaultConfig()
	cfg.Upstream = upstream.URL
	cfg.VouchPub = path
	cfg.Budget.RecordsPerIPDay = 10 // the export is far past this on its own
	cfg.Tripwire.Ledger = ""        // keep the shared test run off the developer's ledger
	gw, err := NewGateway(cfg, DefaultModel(), NewKeyer([]byte("test-secret")), events.NewBus(), StubBundle(), nil)
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	gw.vouch.publicKey(time.Now()) // load the key now, not on the first request

	token := vouchToken(t, priv, liveClaims())
	req := httptest.NewRequest(http.MethodGet, VouchPath, nil)
	req.AddCookie(&http.Cookie{Name: VouchCookie, Value: token})
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("verified export -> %d %s, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "SKU-199") {
		t.Fatalf("export body truncated: %d bytes", rec.Body.Len())
	}
}

// The Perimeter verifier had drifted from internal/vouch: it ignored the tier
// claim, so a lower tier (or a token with no tier at all) reached the upstream.
func TestVouchGateRejectsNonVerifiedTier(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	for name, claims := range map[string]map[string]any{
		"tier basic": {"email": "a@b.test", "tier": "basic", "exp": time.Now().Add(time.Hour).Unix()},
		"no tier":    {"email": "a@b.test", "exp": time.Now().Add(time.Hour).Unix()},
	} {
		token := vouchToken(t, priv, claims)
		if rec := gateRequest(t, h, VouchPath, token); rec.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, rec.Code)
		}
	}
	if reached {
		t.Fatal("a non-verified tier reached the protected handler")
	}
}

// The path match is case-insensitive: an upstream may serve the same route in
// another case, and the gate must not be bypassed by capitalisation.
func TestVouchGateMatchesPathCaseInsensitively(t *testing.T) {
	_, _, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	if rec := gateRequest(t, h, "/API/MATERIALS/EXPORT", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("uppercase path without a token: status %d, want 403", rec.Code)
	}
	if reached {
		t.Fatal("uppercase path reached the upstream without a token")
	}
}

// The payload segment alone is not a signing input: a signature over "<payload>"
// must not pass the gate, only one over "vch1.<payload>".
func TestVouchBarePayloadSignatureRejected(t *testing.T) {
	_, priv, path := vouchKeyPair(t)
	reached := false
	h := VouchGate(path, VouchPath)(vouchNext(&reached))

	good := vouchToken(t, priv, liveClaims())
	if rec := gateRequest(t, h, VouchPath, good); rec.Code != http.StatusOK {
		t.Fatalf("well-formed token: status %d, want 200", rec.Code)
	}

	parts := strings.Split(good, ".")
	forged := vouchScheme + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(parts[1])))
	if rec := gateRequest(t, h, VouchPath, forged); rec.Code != http.StatusForbidden {
		t.Fatalf("bare-payload signature: status %d, want 403", rec.Code)
	}
}

// Each verified token session may export vouch_exports_per_token times (2 here,
// the default). The third is answered 429 before the upstream is called, the
// session records vouch_quota, and a different token session is unaffected.
func TestVouchExportQuota(t *testing.T) {
	_, priv, path := vouchKeyPair(t)

	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		items := make([]string, 50)
		for i := range items {
			items[i] = fmt.Sprintf(`{"sku":"SKU-%03d"}`, i)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "["+strings.Join(items, ",")+"]")
	}))
	t.Cleanup(up.Close)

	cfg := testConfig(up.URL)
	cfg.VouchPub = path
	cfg.VouchExportsPerToken = 2
	g := testGateway(t, cfg, nil)

	export := func(cookies []*http.Cookie, token string) *httptest.ResponseRecorder {
		req := browserHeaders(httptest.NewRequest(http.MethodGet, "http://gw"+VouchPath, nil))
		req.AddCookie(&http.Cookie{Name: VouchCookie, Value: token})
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		return rec
	}

	claims := liveClaims()
	claims["session"] = "s_quota"
	token := vouchToken(t, priv, claims)

	first := export(nil, token)
	if first.Code != http.StatusOK {
		t.Fatalf("export 1: status %d, want 200", first.Code)
	}
	keyer := firstCookie(t, first)
	cookies := []*http.Cookie{keyer}

	if rec := export(cookies, token); rec.Code != http.StatusOK {
		t.Fatalf("export 2: status %d, want 200", rec.Code)
	}
	third := export(cookies, token)
	if third.Code != http.StatusTooManyRequests {
		t.Fatalf("export 3: status %d, want 429", third.Code)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("upstream hits %d, want 2 (the refused export must not reach it)", got)
	}
	if !sessionByID(t, g, sessionIDOf(t, keyer)).hasSignal(signalVouchQuota) {
		t.Fatalf("session did not record %q", signalVouchQuota)
	}
	t.Logf("MEASURE: vouch export quota: 2 allowed, 3rd answered %d", third.Code)

	otherClaims := liveClaims()
	otherClaims["session"] = "s_other"
	if rec := export(cookies, vouchToken(t, priv, otherClaims)); rec.Code != http.StatusOK {
		t.Fatalf("second token session: status %d, want 200", rec.Code)
	}
}
