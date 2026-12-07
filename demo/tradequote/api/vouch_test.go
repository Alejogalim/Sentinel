package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Alejogalim/sentinel/internal/vouch"
)

// testCatalog is synthetic on purpose: these tests must not depend on the seed
// file, and twelve materials make "export returns more than the paged list"
// checkable.
func testCatalog() Catalog {
	materials := make([]Material, 0, 12)
	for i := 0; i < 12; i++ {
		materials = append(materials, Material{
			SKU:       fmt.Sprintf("TEST-%02d", i),
			Name:      fmt.Sprintf("Test material %d", i),
			Brand:     "Sentinel",
			Category:  "fixtures",
			Unit:      "each",
			BasePrice: 10 + float64(i),
			Stock:     100,
			LeadDays:  2,
		})
	}
	return Catalog{
		Generated: "2026-12-06",
		Currency:  "USD",
		Regions:   []Region{{ID: "west", Name: "West", Multiplier: 1, TaxRate: 0.08, Freight: 20}},
		Materials: materials,
	}
}

// newTestServer builds the real handler set with the key path redirected to a
// temp dir, so no test ever touches ~/.local/share/sentinel.
func newTestServer(t *testing.T) *server {
	t.Helper()
	t.Setenv("SENTINEL_DB", filepath.Join(t.TempDir(), "sentinel.db"))
	s := newServer(testCatalog(), t.TempDir())
	if s.vouch == nil {
		t.Fatal("newServer left vouch nil; WebAuthn config failed")
	}
	return s
}

func do(t *testing.T, h http.Handler, method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == nil {
		req = httptest.NewRequest(method, path, nil)
	} else {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		req = httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decodeError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not JSON: %v (%q)", err, w.Body.String())
	}
	return body["error"]
}

// signVouchToken signs a token the way login would, using the server's key file
// so the cookie must verify against the key the handlers actually load.
func signVouchToken(t *testing.T, user string, exp time.Time) string {
	t.Helper()
	priv, err := vouch.LoadOrCreateKey()
	if err != nil {
		t.Fatalf("vouch.LoadOrCreateKey: %v", err)
	}
	tok, err := vouch.Sign(priv, vouch.Claims{
		User:    user,
		Tier:    vouch.TierVerified,
		Session: "s_test",
		Exp:     exp.Unix(),
	})
	if err != nil {
		t.Fatalf("vouch.Sign: %v", err)
	}
	return tok
}

func TestExportWithoutVouchCookieIsForbidden(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	w := do(t, h, http.MethodGet, "/api/materials/export", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("export without cookie status = %d, want 403", w.Code)
	}
	if got := strings.TrimSpace(w.Body.String()); got != `{"error":"verified client tier required"}` {
		t.Fatalf("403 body = %q, want the exact tier message", got)
	}
	// The protected catalogue must not leak a single material in the refusal.
	if strings.Contains(w.Body.String(), "TEST-00") {
		t.Fatal("403 body contains catalogue data")
	}
}

func TestExportWithValidVouchCookie(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	tok := signVouchToken(t, "ada", time.Now().Add(10*time.Minute))
	cookie := &http.Cookie{Name: vouchCookieName, Value: tok}

	w := do(t, h, http.MethodGet, "/api/materials/export", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("export with valid cookie status = %d, want 200: %s", w.Code, w.Body.String())
	}
	var cat Catalog
	if err := json.Unmarshal(w.Body.Bytes(), &cat); err != nil {
		t.Fatalf("export body is not a catalogue: %v", err)
	}
	if len(cat.Materials) <= 10 {
		t.Fatalf("export returned %d materials, want more than 10", len(cat.Materials))
	}
	if len(cat.Materials) != len(testCatalog().Materials) {
		t.Fatalf("export returned %d materials, want the whole catalogue (%d)", len(cat.Materials), len(testCatalog().Materials))
	}
	if len(cat.Regions) == 0 {
		t.Fatal("export omitted regions")
	}
}

func TestExportRejectsBadCookies(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	valid := signVouchToken(t, "ada", time.Now().Add(10*time.Minute))
	parts := strings.Split(valid, ".")
	payload := []byte(parts[1])
	payload[0] = 'A'
	if payload[0] == parts[1][0] {
		payload[0] = 'B'
	}
	tampered := parts[0] + "." + string(payload) + "." + parts[2]

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("generate key seed: %v", err)
	}
	otherPriv := ed25519.NewKeyFromSeed(seed)
	foreign, err := vouch.Sign(otherPriv, vouch.Claims{
		User: "ada", Tier: vouch.TierVerified, Session: "s_forged", Exp: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("sign foreign token: %v", err)
	}

	cases := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"garbage", "not-a-token"},
		{"tampered payload", tampered},
		{"signed by another key", foreign},
		{"expired", signVouchToken(t, "ada", time.Now().Add(-time.Minute))},
		{"wrong prefix", "ovc1" + valid[strings.Index(valid, "."):]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := do(t, h, http.MethodGet, "/api/materials/export", nil,
				&http.Cookie{Name: vouchCookieName, Value: tc.value})
			if w.Code != http.StatusForbidden {
				t.Fatalf("export with %s cookie status = %d, want 403", tc.name, w.Code)
			}
			if got := strings.TrimSpace(w.Body.String()); got != `{"error":"verified client tier required"}` {
				t.Fatalf("403 body = %q", got)
			}
		})
	}
}

func TestVouchStatusNeverTrustsCookieText(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	w := do(t, h, http.MethodGet, "/api/vouch/status", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status without cookie = %d, want 200", w.Code)
	}
	var status struct {
		Verified bool   `json:"verified"`
		User     string `json:"user"`
		Tier     string `json:"tier"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("status body: %v", err)
	}
	if status.Verified || status.User != "" {
		t.Fatalf("status without cookie = %+v, want not verified", status)
	}

	// A cookie whose *text* claims to be somebody means nothing without a
	// signature; this is the whole point of the tier.
	forgedClaims := `{"user":"attacker","tier":"verified","session":"s_x","exp":9999999999}`
	forged := "vch1." + base64.RawURLEncoding.EncodeToString([]byte(forgedClaims)) + ".AAAA"
	w = do(t, h, http.MethodGet, "/api/vouch/status", nil,
		&http.Cookie{Name: vouchCookieName, Value: forged})
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("status body: %v", err)
	}
	if status.Verified {
		t.Fatalf("status trusted an unsigned cookie: %+v", status)
	}

	tok := signVouchToken(t, "ada", time.Now().Add(10*time.Minute))
	w = do(t, h, http.MethodGet, "/api/vouch/status", nil,
		&http.Cookie{Name: vouchCookieName, Value: tok})
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("status body: %v", err)
	}
	if !status.Verified || status.User != "ada" || status.Tier != vouch.TierVerified {
		t.Fatalf("status with valid cookie = %+v, want verified ada", status)
	}
}

func TestRegisterBeginValidation(t *testing.T) {
	t.Setenv("TRADEQUOTE_VOUCH_INVITES", "ada")
	s := newTestServer(t)
	h := newMux(s)

	if w := do(t, h, http.MethodGet, "/api/vouch/register/begin", nil); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET register/begin = %d, want 405", w.Code)
	}
	for _, body := range []any{
		map[string]any{},
		map[string]any{"name": ""},
		map[string]any{"name": "   "},
		map[string]any{"name": strings.Repeat("a", vouchNameMax+1)},
	} {
		w := do(t, h, http.MethodPost, "/api/vouch/register/begin", body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("register/begin %v = %d, want 400: %s", body, w.Code, w.Body.String())
		}
		if msg := decodeError(t, w); strings.TrimSpace(msg) == "" {
			t.Fatalf("register/begin %v returned an empty error sentence", body)
		}
	}

	// Malformed JSON and unknown fields are refusals, not panics.
	bad := httptest.NewRequest(http.MethodPost, "/api/vouch/register/begin", strings.NewReader("{not json"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, bad)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON = %d, want 400", w.Code)
	}
}

func TestRegisterBeginReturnsBrowserOptions(t *testing.T) {
	t.Setenv("TRADEQUOTE_VOUCH_INVITES", "ada")
	s := newTestServer(t)
	h := newMux(s)

	w := do(t, h, http.MethodPost, "/api/vouch/register/begin", map[string]any{"name": "ada"})
	if w.Code != http.StatusOK {
		t.Fatalf("register/begin = %d, want 200: %s", w.Code, w.Body.String())
	}
	var out struct {
		SessionID string `json:"sessionId"`
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"rp"`
			User struct {
				Name string `json:"name"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("begin body: %v", err)
	}
	if out.SessionID == "" {
		t.Fatal("begin returned no sessionId")
	}
	if out.PublicKey.Challenge == "" {
		t.Fatal("begin returned no challenge")
	}
	if out.PublicKey.RP.ID != vouchRPID || out.PublicKey.RP.Name != vouchRPDisplayName {
		t.Fatalf("relying party = %+v, want %s / %s", out.PublicKey.RP, vouchRPID, vouchRPDisplayName)
	}
	if out.PublicKey.User.Name != "ada" {
		t.Fatalf("user name = %q, want ada", out.PublicKey.User.Name)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("begin set a cookie before the passkey was verified")
	}

	// A second begin is a fresh ceremony, not a replay of the first.
	w2 := do(t, h, http.MethodPost, "/api/vouch/register/begin", map[string]any{"name": "ada"})
	if w2.Code != http.StatusOK {
		t.Fatalf("second register/begin = %d", w2.Code)
	}
	var out2 struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &out2); err != nil {
		t.Fatalf("second begin body: %v", err)
	}
	if out2.SessionID == out.SessionID {
		t.Fatal("two registration ceremonies share a sessionId")
	}
}

// Enrolment is invite-only: TRADEQUOTE_VOUCH_INVITES names who may enrol, and an
// unset or empty list admits nobody.
func TestRegisterNeedsInvite(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	t.Setenv("TRADEQUOTE_VOUCH_INVITES", "")
	if err := os.Unsetenv("TRADEQUOTE_VOUCH_INVITES"); err != nil {
		t.Fatal(err)
	}
	w := do(t, h, http.MethodPost, "/api/vouch/register/begin", map[string]any{"name": "alice"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("no invite list: register/begin = %d, want 403: %s", w.Code, w.Body.String())
	}
	if msg := decodeError(t, w); msg != "enrolment is by invitation" {
		t.Fatalf("error %q, want the invitation sentence", msg)
	}

	t.Setenv("TRADEQUOTE_VOUCH_INVITES", "alice")
	if w := do(t, h, http.MethodPost, "/api/vouch/register/begin", map[string]any{"name": "alice"}); w.Code != http.StatusOK {
		t.Fatalf("invited alice: register/begin = %d, want 200: %s", w.Code, w.Body.String())
	}
	if w := do(t, h, http.MethodPost, "/api/vouch/register/begin", map[string]any{"name": "bob"}); w.Code != http.StatusForbidden {
		t.Fatalf("uninvited bob: register/begin = %d, want 403", w.Code)
	}
}

// A name that already has a passkey belongs to its holder: a stranger cannot
// re-enrol it, while a valid cookie for that same name may.
func TestRegisterRefusesEnrolledName(t *testing.T) {
	t.Setenv("TRADEQUOTE_VOUCH_INVITES", "alice")
	s := newTestServer(t)
	h := newMux(s)

	s.vouch.mu.Lock()
	s.vouch.users["alice"] = &vouchUser{
		name:  "alice",
		id:    []byte("handle-alice-0001"),
		creds: []webauthn.Credential{{ID: []byte("cred-alice-0001")}},
	}
	s.vouch.mu.Unlock()

	body := map[string]any{"name": "alice"}
	w := do(t, h, http.MethodPost, "/api/vouch/register/begin", body)
	if w.Code != http.StatusConflict {
		t.Fatalf("enrolled name without cookie = %d, want 409: %s", w.Code, w.Body.String())
	}
	if msg := decodeError(t, w); msg != "this name already has a passkey" {
		t.Fatalf("error %q, want the existing-passkey sentence", msg)
	}

	bob := &http.Cookie{Name: vouchCookieName, Value: signVouchToken(t, "bob", time.Now().Add(10*time.Minute))}
	if w := do(t, h, http.MethodPost, "/api/vouch/register/begin", body, bob); w.Code != http.StatusConflict {
		t.Fatalf("enrolled name with another user's cookie = %d, want 409", w.Code)
	}

	alice := &http.Cookie{Name: vouchCookieName, Value: signVouchToken(t, "alice", time.Now().Add(10*time.Minute))}
	if w := do(t, h, http.MethodPost, "/api/vouch/register/begin", body, alice); w.Code != http.StatusOK {
		t.Fatalf("enrolled name with its own cookie = %d, want 200: %s", w.Code, w.Body.String())
	}
}

// Every finish path must be a sentence, not a panic, whatever the client sends.
func TestFinishEndpointsAreResilient(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	cases := []struct {
		name string
		path string
		body any
	}{
		{"register unknown session", "/api/vouch/register/finish", map[string]any{
			"sessionId": "nope", "credential": map[string]any{"id": "x"},
		}},
		{"register empty session", "/api/vouch/register/finish", map[string]any{
			"credential": map[string]any{"id": "x"},
		}},
		{"register no credential", "/api/vouch/register/finish", map[string]any{"sessionId": "nope"}},
		{"register null credential", "/api/vouch/register/finish", map[string]any{"sessionId": "nope", "credential": nil}},
		{"register junk credential", "/api/vouch/register/finish", map[string]any{"sessionId": "nope", "credential": "nonsense"}},
		{"login unknown session", "/api/vouch/login/finish", map[string]any{
			"sessionId": "nope", "credential": map[string]any{"id": "x"},
		}},
		{"login empty session", "/api/vouch/login/finish", map[string]any{"credential": map[string]any{"id": "x"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := do(t, h, http.MethodPost, tc.path, tc.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s = %d, want 400: %s", tc.name, w.Code, w.Body.String())
			}
			if msg := decodeError(t, w); strings.TrimSpace(msg) == "" {
				t.Fatalf("%s returned an empty error sentence", tc.name)
			}
			if len(w.Result().Cookies()) != 0 {
				t.Fatalf("%s set a cookie despite failing", tc.name)
			}
		})
	}

	// An unknown session id offered twice behaves the same both times.
	for i := 0; i < 2; i++ {
		w := do(t, h, http.MethodPost, "/api/vouch/login/finish", map[string]any{
			"sessionId": "replayed", "credential": map[string]any{"id": "x"},
		})
		if w.Code != http.StatusBadRequest {
			t.Fatalf("replayed unknown login session attempt %d = %d, want 400", i+1, w.Code)
		}
	}
}

func TestLoginBeginRejectsUnknownUser(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	w := do(t, h, http.MethodPost, "/api/vouch/login/begin", map[string]any{"name": "nobody"})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("login/begin for unknown user = %d, want 400", w.Code)
	}
	if msg := decodeError(t, w); !strings.Contains(msg, "no passkey") {
		t.Fatalf("login/begin error = %q, want it to explain that no passkey exists", msg)
	}

	if w := do(t, h, http.MethodPost, "/api/vouch/login/begin", map[string]any{"name": "  "}); w.Code != http.StatusBadRequest {
		t.Fatalf("login/begin without a name = %d, want 400", w.Code)
	}
}

func TestVouchSessionCookieAttributes(t *testing.T) {
	c := vouchSessionCookie("tok", 900)
	if c.Name != vouchCookieName {
		t.Fatalf("cookie name = %q, want %q", c.Name, vouchCookieName)
	}
	if !c.HttpOnly {
		t.Fatal("cookie is not HttpOnly")
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie SameSite = %v, want Lax", c.SameSite)
	}
	if c.Path != "/" {
		t.Fatalf("cookie Path = %q, want /", c.Path)
	}
	if c.MaxAge != 900 {
		t.Fatalf("cookie MaxAge = %d, want 900", c.MaxAge)
	}
}

func TestLogoutClearsCookie(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	w := do(t, h, http.MethodPost, "/api/vouch/logout", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("logout = %d, want 200", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("logout set %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != vouchCookieName || c.Value != "" || c.MaxAge >= 0 || c.Path != "/" {
		t.Fatalf("logout cookie = %+v, want an expiring empty %s", c, vouchCookieName)
	}
}

func TestVouchRouteMethods(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	wrong := []struct{ method, path string }{
		{http.MethodGet, "/api/vouch/register/finish"},
		{http.MethodGet, "/api/vouch/login/begin"},
		{http.MethodGet, "/api/vouch/login/finish"},
		{http.MethodPost, "/api/vouch/status"},
		{http.MethodGet, "/api/vouch/logout"},
		{http.MethodPost, "/api/materials/export"},
	}
	for _, tc := range wrong {
		if w := do(t, h, tc.method, tc.path, nil); w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s = %d, want 405", tc.method, tc.path, w.Code)
		}
	}
}

// Existing Tradequote routes must be untouched by the Vouch work.
func TestExistingRoutesStillWork(t *testing.T) {
	s := newTestServer(t)
	h := newMux(s)

	if w := do(t, h, http.MethodGet, "/api/healthz", nil); w.Code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/regions", nil); w.Code != http.StatusOK {
		t.Fatalf("regions = %d, want 200", w.Code)
	}
	w := do(t, h, http.MethodGet, "/api/materials?pageSize=5", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("materials = %d, want 200", w.Code)
	}
	var page struct {
		Items []Material `json:"items"`
		Total int        `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatalf("materials body: %v", err)
	}
	if page.Total != 12 || len(page.Items) != 5 {
		t.Fatalf("materials page = %d items of %d, want 5 of 12", len(page.Items), page.Total)
	}

	if w := do(t, h, http.MethodGet, "/api/materials/TEST-01", nil); w.Code != http.StatusOK {
		t.Fatalf("material TEST-01 = %d, want 200", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/materials/NOPE", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown material = %d, want 404", w.Code)
	}
	if w := do(t, h, http.MethodGet, "/api/categories", nil); w.Code != http.StatusOK {
		t.Fatalf("categories = %d, want 200", w.Code)
	}
}
