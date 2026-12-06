package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// newTestServer starts the lab the same way main() does, so a test exercises the
// real handler and its deliberate weaknesses rather than a copy of them.
func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(newLab(nil))
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, srv *httptest.Server, method, path string, body io.Reader) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, body)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}
	return res, string(b)
}

// hardeningHeaders are the four the scanner expects on every response, plus the
// frame-ancestors alternative. The lab must set none of them.
var hardeningHeaders = []string{
	"Content-Security-Policy",
	"X-Content-Type-Options",
	"X-Frame-Options",
	"Referrer-Policy",
	"Permissions-Policy",
	"Strict-Transport-Security",
}

// TestSurfaceWeaknesses checks the response surface: no hardening headers, the
// version banner, and the session cookie carrying a real, guessable JWT.
func TestSurfaceWeaknesses(t *testing.T) {
	srv := newTestServer(t)

	res, body := do(t, srv, http.MethodGet, "/", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", res.StatusCode)
	}
	for _, h := range hardeningHeaders {
		if v := res.Header.Get(h); v != "" {
			t.Errorf("GET / sets %s: %q; the lab must volunteer no hardening header", h, v)
		}
	}
	if got := res.Header.Get("Server"); got != serverBanner {
		t.Errorf("Server = %q, want %q", got, serverBanner)
	}

	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("GET / set no %s cookie (cookies: %v)", cookieName, res.Cookies())
	}
	if cookie.HttpOnly || cookie.Secure || cookie.SameSite != 0 {
		t.Errorf("%s carries a protective attribute: HttpOnly=%v Secure=%v SameSite=%v",
			cookie.Name, cookie.HttpOnly, cookie.Secure, cookie.SameSite)
	}

	// The value must be a real, verifiable HS256 JWT under the weak secret.
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 3 {
		t.Fatalf("%s value has %d parts, want 3: %q", cookieName, len(parts), cookie.Value)
	}
	mac := hmac.New(sha256.New, []byte(jwtSecret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if parts[2] != want {
		t.Errorf("signature %q does not verify with HMAC-SHA256 key %q", parts[2], jwtSecret)
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || !strings.Contains(string(header), `"HS256"`) {
		t.Errorf("JWT header = %s (err %v), want alg HS256", header, err)
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(claims, &got); err != nil {
		t.Fatalf("unmarshal claims %s: %v", claims, err)
	}
	if got["sub"] != "1" || got["role"] != "user" {
		t.Errorf("claims = %v, want sub=1 role=user", got)
	}
	_ = body
}

// TestHostHeaderReflection proves the root page builds its canonical link from
// the Host header, and honours X-Forwarded-Host the same way.
func TestHostHeaderReflection(t *testing.T) {
	srv := newTestServer(t)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "vantage-probe.invalid"
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(b), `href="http://vantage-probe.invalid/"`) {
		t.Errorf("GET / with Host: vantage-probe.invalid did not reflect it in the canonical link:\n%s", b)
	}

	req2, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("X-Forwarded-Host", "forwarded.invalid")
	res2, err := srv.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if !strings.Contains(string(b2), `href="http://forwarded.invalid/"`) {
		t.Errorf("GET / with X-Forwarded-Host was not reflected in the canonical link")
	}
}

// TestAdminPage proves /admin is a real document with no session check.
func TestAdminPage(t *testing.T) {
	srv := newTestServer(t)
	res, body := do(t, srv, http.MethodGet, "/admin", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin status = %d, want 200", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET /admin Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(strings.ToLower(body), "admin") {
		t.Errorf("GET /admin body does not contain the word admin")
	}
	if !strings.Contains(body, "<title>Admin</title>") {
		t.Errorf("GET /admin body has no <title>Admin</title>")
	}
}

// TestUserRecords proves the fabricated directory and the unauthenticated
// per-id read that a neighbouring-id request walks.
func TestUserRecords(t *testing.T) {
	srv := newTestServer(t)

	res, body := do(t, srv, http.MethodGet, "/api/users", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/users status = %d, want 200", res.StatusCode)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("GET /api/users is not a JSON array: %v (%s)", err, body)
	}
	if len(list) < 3 {
		t.Fatalf("GET /api/users returned %d records, want at least 3", len(list))
	}
	for _, rec := range list {
		for _, k := range []string{"id", "email", "role"} {
			if _, ok := rec[k]; !ok {
				t.Errorf("record %v has no %q field", rec, k)
			}
		}
		if email, _ := rec["email"].(string); !strings.HasSuffix(email, "@example.invalid") {
			t.Errorf("email %q is not a fabricated .invalid address", email)
		}
	}

	res, body = do(t, srv, http.MethodGet, "/api/users/2", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/users/2 status = %d, want 200 (no session is sent)", res.StatusCode)
	}
	var one struct {
		ID    int64  `json:"id"`
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := json.Unmarshal([]byte(body), &one); err != nil {
		t.Fatalf("GET /api/users/2 is not a JSON object: %v (%s)", err, body)
	}
	if one.ID != 2 {
		t.Errorf("GET /api/users/2 returned id %d, want 2", one.ID)
	}
}

// TestSSRF proves /api/fetch really opens the caller's URL.
func TestSSRF(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "lab source body")
	}))
	defer source.Close()

	srv := newTestServer(t)
	res, body := do(t, srv, http.MethodGet, "/api/fetch?url="+url.QueryEscape(source.URL), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/fetch status = %d, want 200 (%s)", res.StatusCode, body)
	}
	var got struct {
		OK     bool `json:"ok"`
		Bytes  int  `json:"bytes"`
		Status int  `json:"status"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("GET /api/fetch is not JSON: %v (%s)", err, body)
	}
	if !got.OK {
		t.Errorf("GET /api/fetch did not report ok (body %s)", body)
	}
	if got.Bytes != len("lab source body") || got.Status != http.StatusOK {
		t.Errorf("GET /api/fetch = bytes %d status %d, want %d and 200", got.Bytes, got.Status, len("lab source body"))
	}

	// A response bigger than the cap is truncated, never buffered whole.
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 200<<10))
	}))
	defer big.Close()
	res, body = do(t, srv, http.MethodGet, "/api/fetch?url="+url.QueryEscape(big.URL), nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/fetch (big) status = %d, want 200", res.StatusCode)
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("big fetch is not JSON: %v", err)
	}
	if got.Bytes != maxFetchBytes {
		t.Errorf("big fetch read %d bytes, want the %d byte cap", got.Bytes, maxFetchBytes)
	}
}

// TestBlindSQLiBranches proves the two boolean pair halves answer differently.
func TestBlindSQLiBranches(t *testing.T) {
	srv := newTestServer(t)

	_, tru1 := do(t, srv, http.MethodGet, "/search?q="+url.QueryEscape("vnt' AND '1'='1"), nil)
	_, tru2 := do(t, srv, http.MethodGet, "/search?q="+url.QueryEscape("vnt' AND '2'='2"), nil)
	_, fal1 := do(t, srv, http.MethodGet, "/search?q="+url.QueryEscape("vnt' AND '1'='2"), nil)
	_, fal2 := do(t, srv, http.MethodGet, "/search?q="+url.QueryEscape("vnt' AND '2'='1"), nil)

	if tru1 != tru2 {
		t.Errorf("the two true spellings answered differently:\n%s\n---\n%s", tru1, tru2)
	}
	if fal1 != fal2 {
		t.Errorf("the two false spellings answered differently:\n%s\n---\n%s", fal1, fal2)
	}
	if tru1 == fal1 {
		t.Errorf("the true and false branches are identical, so the pair proves nothing:\n%s", tru1)
	}
	if !strings.Contains(tru1, "1 note matched") {
		t.Errorf("true branch body = %s, want the matching page", tru1)
	}
	if !strings.Contains(fal1, "No notes matched") {
		t.Errorf("false branch body = %s, want the empty page", fal1)
	}
}

// TestGraphQLIntrospection proves POST {__schema} answers with the schema.
func TestGraphQLIntrospection(t *testing.T) {
	srv := newTestServer(t)
	payload := `{"query":"{__schema{queryType{name} types{name}}}"}`
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/graphql", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST /graphql status = %d, want 200 (%s)", res.StatusCode, b)
	}
	if !strings.Contains(string(b), `"__schema"`) || !strings.Contains(string(b), `"queryType"`) {
		t.Errorf("POST /graphql did not return a schema: %s", b)
	}
}

// TestNotesLifecycle walks the whole write surface: create with an extra
// privileged field, read the stored record back unescaped, OPTIONS allowing
// DELETE, and the delete itself. The seeded note must survive untouched.
func TestNotesLifecycle(t *testing.T) {
	srv := newTestServer(t)

	// Seeded state: exactly one note, id 1.
	res, body := do(t, srv, http.MethodGet, "/api/notes", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/notes status = %d, want 200", res.StatusCode)
	}
	var notes []map[string]any
	if err := json.Unmarshal([]byte(body), &notes); err != nil {
		t.Fatalf("GET /api/notes is not JSON: %v (%s)", err, body)
	}
	if len(notes) != 1 {
		t.Fatalf("seeded note count = %d, want exactly 1", len(notes))
	}

	// Mass assignment: a field the form never offers must survive into the record.
	res, body = do(t, srv, http.MethodPost, "/api/notes", strings.NewReader(
		`{"name":"vantage","content":"hello","role":"admin","isAdmin":true}`))
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/notes status = %d, want 201 (%s)", res.StatusCode, body)
	}
	if loc := res.Header.Get("Location"); loc != "/api/notes/2" {
		t.Errorf("POST /api/notes Location = %q, want /api/notes/2", loc)
	}
	var created map[string]any
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("POST /api/notes body is not a record: %v (%s)", err, body)
	}
	if created["role"] != "admin" {
		t.Errorf("POST /api/notes dropped the privileged field: role=%v (record %v)", created["role"], created)
	}
	if created["isAdmin"] != true {
		t.Errorf("POST /api/notes dropped isAdmin: %v", created["isAdmin"])
	}

	// Stored XSS: the content is served back as markup in an HTML document.
	res, body = do(t, srv, http.MethodPost, "/api/notes", strings.NewReader(`{"content":"<svg/onload=x>"}`))
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/notes (xss) status = %d, want 201 (%s)", res.StatusCode, body)
	}
	res, body = do(t, srv, http.MethodGet, "/api/notes/3", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/notes/3 status = %d, want 200", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET /api/notes/3 Content-Type = %q, want text/html so the markup runs", ct)
	}
	if !strings.Contains(body, "<svg/onload=x>") {
		t.Errorf("GET /api/notes/3 did not return the stored markup verbatim:\n%s", body)
	}

	// OPTIONS advertises DELETE, which is what lets a scanner clean up after
	// itself instead of skipping the write.
	res, body = do(t, srv, http.MethodOptions, "/api/notes/3", nil)
	if allow := res.Header.Get("Allow"); !strings.Contains(allow, "DELETE") {
		t.Errorf("OPTIONS /api/notes/3 Allow = %q, want GET, DELETE, OPTIONS", allow)
	}
	_ = body

	// DELETE removes it.
	res, body = do(t, srv, http.MethodDelete, "/api/notes/3", nil)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /api/notes/3 status = %d, want 204 (%s)", res.StatusCode, body)
	}
	res, _ = do(t, srv, http.MethodGet, "/api/notes/3", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("GET /api/notes/3 after DELETE status = %d, want 404", res.StatusCode)
	}

	// The seeded record is still there: the lab's write path never touches it.
	res, body = do(t, srv, http.MethodGet, "/api/notes/1", nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Welcome to the lab") {
		t.Errorf("seeded note 1 was disturbed: status %d body %s", res.StatusCode, body)
	}
}

// TestLoginNeverLocksOut proves /api/login fails closed five times in a row with
// no 429 and no lockout, which is the login rate-limit weakness.
func TestLoginNeverLocksOut(t *testing.T) {
	srv := newTestServer(t)
	for i := range 5 {
		res, body := do(t, srv, http.MethodPost, "/api/login",
			strings.NewReader("username=ada%40example.invalid&password=wrong"+string(rune('a'+i))))
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: POST /api/login status = %d, want 401 (%s)", i+1, res.StatusCode, body)
		}
		if !strings.Contains(body, `"invalid credentials"`) {
			t.Errorf("attempt %d: body = %s, want the refusal envelope", i+1, body)
		}
	}
}

// TestNoRateLimit proves a burst of reads all succeed.
func TestNoRateLimit(t *testing.T) {
	srv := newTestServer(t)
	for i := range 12 {
		res, _ := do(t, srv, http.MethodGet, "/api/users", nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("burst request %d status = %d, want 200", i+1, res.StatusCode)
		}
	}
}

// TestMethodsNotAdvertised keeps the lab honest about what it does not claim:
// TRACE is not echoed, so the only method weakness is the notes DELETE.
func TestMethodsNotAdvertised(t *testing.T) {
	srv := newTestServer(t)

	res, body := do(t, srv, http.MethodTrace, "/", nil)
	if res.StatusCode == http.StatusOK && strings.Contains(body, "TRACE ") {
		t.Errorf("TRACE / is echoed; the lab does not intend to trip that check")
	}

	res, body = do(t, srv, http.MethodOptions, "/", nil)
	if allow := res.Header.Get("Allow"); strings.Contains(strings.ToUpper(allow), "TRACE") {
		t.Errorf("OPTIONS / advertises TRACE: %q", allow)
	}
	_ = body
}

// TestUnknownPathIsAFallback proves an unknown path is not a 200 page, so forced
// browsing cannot mistake the 404 for a route.
func TestUnknownPathIsAFallback(t *testing.T) {
	srv := newTestServer(t)
	res, body := do(t, srv, http.MethodGet, "/vantage-nothing-here", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("GET /vantage-nothing-here status = %d, want 404", res.StatusCode)
	}
	if strings.Contains(body, "__schema") {
		t.Errorf("unknown path answered with a schema")
	}
}

// TestLoopbackGuard proves a non-loopback address is refused unless the operator
// opts in, and that the loopback defaults are accepted.
func TestLoopbackGuard(t *testing.T) {
	tests := []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1:8091", true},
		{"localhost:8091", true},
		{"[::1]:8090", true},
		{"0.0.0.0:8090", false},
		{":8090", false},
		{"192.168.1.20:8090", false},
		{"example.invalid:8090", false},
	}
	for _, tc := range tests {
		err := checkLoopback(tc.addr)
		if tc.ok && err != nil {
			t.Errorf("checkLoopback(%q) = %v, want nil", tc.addr, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("checkLoopback(%q) = nil, want a refusal", tc.addr)
		}
	}
}

// TestCleanupLeavesSeedAlone is the demo's promise in one test: after a write
// and delete cycle, the record count is back to the seed.
func TestCleanupLeavesSeedAlone(t *testing.T) {
	l := newLab(nil)
	srv := httptest.NewServer(l)
	defer srv.Close()

	res, _ := do(t, srv, http.MethodPost, "/api/notes", strings.NewReader(`{"content":"temp"}`))
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/notes status = %d, want 201", res.StatusCode)
	}
	res, _ = do(t, srv, http.MethodDelete, "/api/notes/2", nil)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /api/notes/2 status = %d, want 204", res.StatusCode)
	}
	if got := len(l.list()); got != 1 {
		t.Errorf("note count after cleanup = %d, want the single seed", got)
	}
}
