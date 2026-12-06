package perimeter

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newRequest builds a request with an optional body and content type.
func newRequest(method, target, body, contentType string) *http.Request {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

// shieldVerdict inspects one request as session "s1" at a fixed time.
func shieldVerdict(t *testing.T, s *Shield, r *http.Request) Verdict {
	t.Helper()
	return s.Inspect(r, "s1", "192.0.2.9", time.Unix(1_800_000_000, 0))
}

// TestShieldBenignTradequoteTraffic passes the corpus Tradequote really sees through the UI.
func TestShieldBenignTradequoteTraffic(t *testing.T) {
	s := NewShield(DefaultShield())
	cases := []struct {
		name, method, target, body, ctype string
	}{
		{"home", "GET", "/", "", ""},
		{"bundle", "GET", "/assets/index-B3xk2Q9f.js", "", ""},
		{"stylesheet", "GET", "/assets/index-D1xw.css", "", ""},
		{"materials first page", "GET", "/api/materials?q=&page=1&pageSize=20", "", ""},
		{"search select drill", "GET", "/api/materials?q=select%20drill&page=1&pageSize=20", "", ""},
		{"search union jack", "GET", "/api/materials?q=union%20jack&page=1&pageSize=20", "", ""},
		{"search drop cloth", "GET", "/api/materials?q=drop%20cloth&page=1&pageSize=20", "", ""},
		{"search o'brien", "GET", "/api/materials?q=O%27Brien&page=1&pageSize=20", "", ""},
		{"search swedish characters", "GET", "/api/materials?q=Tr%C3%A4%20%2B%20lim&page=1&pageSize=20", "", ""},
		{"category page", "GET", "/api/materials?q=&page=3&pageSize=20&category=Adhesives", "", ""},
		{"pageSize at the cap", "GET", "/api/materials?q=&page=1&pageSize=24", "", ""},
		{"search result page", "GET", "/api/materials?q=deck&page=2&pageSize=20", "", ""},
		{"material detail", "GET", "/api/materials/AD-10222-L", "", ""},
		{"regions", "GET", "/api/regions", "", ""},
		{"categories", "GET", "/api/categories", "", ""},
		{"quote list", "GET", "/api/quotes", "", ""},
		{"quote detail", "GET", "/api/quotes/Q-2612-0001", "", ""},
		{"create quote", "POST", "/api/quotes", `{"customer":"O'Brien Contracting","region":"west","notes":"Delivery 8am; drop off at the side gate.","items":[{"sku":"AD-10222-L","qty":24},{"sku":"TX-2040-A","qty":120}]}`, "application/json"},
		{"create quote with ampersand note", "POST", "/api/quotes", `{"customer":"Harbor & Pine","region":"east","notes":"Quote 3 of 4; select grade B.","items":[{"sku":"SK-5561-B","qty":500}]}`, "application/json"},
		{"cors preflight", "OPTIONS", "/api/quotes", "", ""},
		{"quote notes with feet and inches", "POST", "/api/quotes", `{"customer":"Deck & Rail","region":"central","notes":"Cut at 45' -- see drawing 2; post spacing 5' -- 6'.","items":[{"sku":"AD-10254-U","qty":12}]}`, "application/json"},
		{"quote notes with a timing mention", "POST", "/api/quotes", `{"customer":"Site 4","region":"east","notes":"Load in at 7am; sleep(ing) quarters on site.","items":[{"sku":"SK-5561-B","qty":3}]}`, "application/json"},
		{"search with a dash", "GET", "/api/materials?q=Select%20-%20adhesive&page=1&pageSize=20", "", ""},
		{"search a book title with a colon", "GET", "/api/materials?q=JavaScript%3A%20the%20good%20parts&page=1&pageSize=20", "", ""},
		{"search a keyed value", "GET", "/api/materials?q=&page=1&pageSize=20&monkey=1", "", ""},
		{"quote notes with a semicolon and a cat", "POST", "/api/quotes", `{"customer":"Harbor & Pine","region":"west","notes":"Deliver Tuesday; cat food and a new gate at the side.","items":[{"sku":"AD-10222-L","qty":2}]}`, "application/json"},
		{"quote notes with a semicolon and id", "POST", "/api/quotes", `{"customer":"Harbor & Pine","region":"west","notes":"Load in at 7am; id like it stacked by the door.","items":[{"sku":"AD-10222-L","qty":2}]}`, "application/json"},
		{"quote notes with a dollar amount", "POST", "/api/quotes", `{"customer":"Harbor & Pine","region":"west","notes":"Budget $(100) for the rail; see drawing 2.","items":[{"sku":"AD-10222-L","qty":2}]}`, "application/json"},
		{"quote notes with a staging URL", "POST", "/api/quotes", `{"customer":"Harbor & Pine","region":"west","notes":"Staging copy is at http://localhost for review.","items":[{"sku":"AD-10222-L","qty":2}]}`, "application/json"},
		{"quote notes with a quoted key", "POST", "/api/quotes", `{"customer":"Harbor & Pine","region":"west","notes":"The sign reads 'onsite=1' at the gate.","items":[{"sku":"AD-10222-L","qty":2}]}`, "application/json"},
		{"app console page", "GET", "/console", "", ""},
		{"app export download", "GET", "/export.zip", "", ""},
	}
	for _, c := range cases {
		r := newRequest(c.method, c.target, c.body, c.ctype)
		if v := shieldVerdict(t, s, r); v.Block {
			t.Errorf("%s: blocked by %s (%s)", c.name, v.Rule, v.Detail)
		}
	}
}

// TestShieldBlocksRule has one blocking request per rule, with the expected status.
func TestShieldBlocksRule(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		body   string
		ctype  string
		ua     string
		rule   string
		status int
	}{
		{"sqli boolean", "GET", "/api/materials?q=%27%20or%201%3D1--", "", "", "", "sqli", http.StatusForbidden},
		{"sqli union", "GET", "/api/materials?q=x%20UNION%20SELECT%20password%20from%20users", "", "", "", "sqli", http.StatusForbidden},
		{"sqli drop", "GET", "/api/materials?q=%27%3B%20drop%20table%20quotes--", "", "", "", "sqli", http.StatusForbidden},
		{"sqli trailing comment", "GET", "/api/materials?q=admin%27--&page=1", "", "", "", "sqli", http.StatusForbidden},
		{"sqli sleep", "GET", "/api/materials?q=1%27%20and%20sleep(5)--", "", "", "", "sqli", http.StatusForbidden},
		{"xss script", "GET", "/api/materials?q=%3Cscript%3Ealert(1)%3C/script%3E", "", "", "", "xss", http.StatusForbidden},
		{"xss handler", "GET", "/api/materials?q=%3Csvg/onload%3Dalert(1)%3E", "", "", "", "xss", http.StatusForbidden},
		{"xss javascript uri", "POST", "/api/quotes", `{"customer":"<a href=\"javascript:alert(1)\">x</a>","region":"west","items":[{"sku":"AD-10222-L","qty":1}]}`, "application/json", "", "xss", http.StatusForbidden},
		{"traversal", "GET", "/api/materials/..%2f..%2f..%2fetc/passwd", "", "", "", "traversal", http.StatusForbidden},
		{"traversal windows", "GET", "/api/materials/..%5c..%5cwindows%5cwin.ini", "", "", "", "traversal", http.StatusForbidden},
		{"cmdi semicolon", "GET", "/api/materials?q=x%3Bcat%20/etc/passwd", "", "", "", "cmdi", http.StatusForbidden},
		{"cmdi pipe", "GET", "/api/materials?q=x%20%7C%20nc%20127.0.0.1%204440", "", "", "", "cmdi", http.StatusForbidden},
		{"cmdi substitution", "GET", "/api/materials?q=%24(whoami)", "", "", "", "cmdi", http.StatusForbidden},
		{"ssrf metadata", "GET", "/api/materials?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F", "", "", "", "ssrf", http.StatusForbidden},
		{"ssrf file", "GET", "/api/materials?url=file%3A%2F%2F%2Fetc%2Fpasswd", "", "", "", "ssrf", http.StatusForbidden},
		{"probe dotenv", "GET", "/.env", "", "", "", "probe", http.StatusForbidden},
		{"probe git", "GET", "/.git/config", "", "", "", "probe", http.StatusForbidden},
		{"probe wp-admin", "GET", "/wp-admin/", "", "", "", "probe", http.StatusForbidden},
		{"probe wp-login", "GET", "/wp-login.php", "", "", "", "probe", http.StatusForbidden},
		{"probe phpmyadmin", "GET", "/phpmyadmin/index.php", "", "", "", "probe", http.StatusForbidden},
		{"probe server-status", "GET", "/server-status", "", "", "", "probe", http.StatusForbidden},
		{"probe actuator", "GET", "/actuator/env", "", "", "", "probe", http.StatusForbidden},
		{"probe backup", "GET", "/backup.sql", "", "", "", "probe", http.StatusForbidden},
		{"probe archive", "GET", "/materials.zip", "", "", "", "probe", http.StatusForbidden},
		{"scanner ua", "GET", "/api/materials?page=1", "", "", "sqlmap/1.8.2#stable (https://sqlmap.org)", "scanner", http.StatusForbidden},
		{"scanner nuclei", "GET", "/", "", "", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", "scanner", http.StatusForbidden},
		{"method trace", "TRACE", "/", "", "", "", "method", http.StatusForbidden},
		{"body size", "POST", "/api/quotes", strings.Repeat("a", (64<<10)+1), "application/json", "", "body_size", http.StatusRequestEntityTooLarge},
		{"param limit", "GET", "/api/materials?q=&page=1&pageSize=100", "", "", "", "param_limit", http.StatusForbidden},
	}
	for _, c := range cases {
		s := NewShield(DefaultShield())
		r := newRequest(c.method, c.target, c.body, c.ctype)
		if c.ua != "" {
			r.Header.Set("User-Agent", c.ua)
		}
		v := shieldVerdict(t, s, r)
		if !v.Block {
			t.Errorf("%s: not blocked, want rule %q", c.name, c.rule)
			continue
		}
		if v.Rule != c.rule || v.Status != c.status {
			t.Errorf("%s: got %s/%d, want %s/%d", c.name, v.Rule, v.Status, c.rule, c.status)
		}
		if v.Detail == "" {
			t.Errorf("%s: empty detail", c.name)
		}
	}
}

// TestShieldWriteRate counts writes per session and answers 429.
func TestShieldWriteRate(t *testing.T) {
	s := NewShield(DefaultShield())
	now := time.Unix(1_800_000_000, 0)
	body := `{"customer":"Harbor","region":"west","items":[{"sku":"AD-10222-L","qty":1}]}`

	for i := range 20 {
		r := newRequest("POST", "/api/quotes", body, "application/json")
		if v := s.Inspect(r, "attacker", "192.0.2.9", now); v.Block {
			t.Fatalf("write %d blocked by %s", i+1, v.Rule)
		}
		now = now.Add(100 * time.Millisecond)
	}
	r := newRequest("POST", "/api/quotes", body, "application/json")
	v := s.Inspect(r, "attacker", "192.0.2.9", now)
	if !v.Block || v.Rule != "write_rate" || v.Status != http.StatusTooManyRequests {
		t.Fatalf("21st write: got %+v, want write_rate/429", v)
	}

	// Another session is unaffected, and reads are never rate limited.
	if v := s.Inspect(newRequest("POST", "/api/quotes", body, "application/json"), "human", "192.0.2.10", now); v.Block {
		t.Fatalf("other session blocked by %s", v.Rule)
	}
	for i := range 100 {
		if v := s.Inspect(newRequest("GET", "/api/materials?page=1", "", ""), "attacker", "192.0.2.9", now); v.Block {
			t.Fatalf("read %d blocked by %s", i, v.Rule)
		}
	}

	// The window is a rolling minute: the 21st write is allowed once the first expires.
	later := now.Add(61 * time.Second)
	if v := s.Inspect(newRequest("POST", "/api/quotes", body, "application/json"), "attacker", "192.0.2.9", later); v.Block {
		t.Fatalf("write after the window blocked by %s", v.Rule)
	}
}

// TestShieldRestoresBody passes a body through untouched and still readable.
func TestShieldRestoresBody(t *testing.T) {
	s := NewShield(DefaultShield())
	payload := `{"customer":"Harbor & Pine","region":"west","notes":"select drill bit set","items":[{"sku":"AD-10222-L","qty":2}]}`
	r := newRequest("POST", "/api/quotes", payload, "application/json")
	if v := shieldVerdict(t, s, r); v.Block {
		t.Fatalf("benign body blocked by %s", v.Rule)
	}
	got, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("body not restored: got %q", got)
	}
}

// TestShieldDetectsDoubleEncoding catches payloads that only appear after a second decode.
func TestShieldDetectsDoubleEncoding(t *testing.T) {
	s := NewShield(DefaultShield())
	cases := []struct{ target, rule string }{
		{"/api/materials?q=%2527%2520or%25201%253D1--", "sqli"},
		{"/api/materials?q=%253Cscript%253Ealert(1)%253C/script%253E", "xss"},
		{"/api/materials/%252e%252e%252f%252e%252e%252fetc/passwd", "traversal"},
	}
	for _, c := range cases {
		if v := shieldVerdict(t, s, newRequest("GET", c.target, "", "")); !v.Block || v.Rule != c.rule {
			t.Errorf("%s: got %+v, want %s", c.target, v, c.rule)
		}
	}
}

// TestShieldFormBodyDecoded applies content rules to form-encoded bodies too.
func TestShieldFormBodyDecoded(t *testing.T) {
	s := NewShield(DefaultShield())
	r := newRequest("POST", "/api/quotes", "customer=%3Cscript%3Ealert(1)%3C%2Fscript%3E&region=west", "application/x-www-form-urlencoded")
	if v := shieldVerdict(t, s, r); !v.Block || v.Rule != "xss" {
		t.Fatalf("form body: got %+v, want xss", v)
	}
}

// TestShieldDisabled passes everything when turned off.
func TestShieldDisabled(t *testing.T) {
	s := NewShield(ShieldConfig{Enabled: false})
	r := newRequest("GET", "/.env?q=%27%20or%201%3D1--", "", "")
	if v := shieldVerdict(t, s, r); v.Block {
		t.Fatalf("disabled shield blocked by %s", v.Rule)
	}
}

// TestShieldNilAndDefaults keeps the zero-value Shield inert and fills zero limits.
func TestShieldNilAndDefaults(t *testing.T) {
	var nilShield *Shield
	if v := nilShield.Inspect(newRequest("GET", "/.env", "", ""), "s", "192.0.2.9", time.Now()); v.Block {
		t.Fatal("nil shield blocked")
	}
	s := NewShield(ShieldConfig{Enabled: true})
	def := DefaultShield()
	if s.cfg.MaxBodyBytes != def.MaxBodyBytes || s.cfg.WritesPerMinute != def.WritesPerMinute || len(s.cfg.Limits) != len(def.Limits) {
		t.Fatalf("defaults not applied: %+v", s.cfg)
	}
	if v := shieldVerdict(t, s, newRequest("GET", "/api/materials?page=1&pageSize=25", "", "")); v.Rule != "param_limit" {
		t.Fatalf("inherited limit not enforced: %+v", v)
	}
	// An explicit empty slice turns parameter caps off without turning the shield off.
	open := NewShield(ShieldConfig{Enabled: true, Limits: []ParamLimit{}})
	if v := shieldVerdict(t, open, newRequest("GET", "/api/materials?page=1&pageSize=100", "", "")); v.Block {
		t.Fatalf("explicit empty limits still blocked by %s", v.Rule)
	}
}

// TestShieldWriteRatePerIP bounds what rotating session cookies buys a writer: three times
// the per-session rate across every session from one address.
func TestShieldWriteRatePerIP(t *testing.T) {
	s := NewShield(DefaultShield())
	now := time.Unix(1_800_000_000, 0)
	body := `{"customer":"Harbor","region":"west","items":[{"sku":"AD-10222-L","qty":1}]}`
	const ip = "203.0.113.9"

	// Three sessions, twenty writes each: every session stays exactly at its own limit,
	// the address reaches three times that.
	for i := range 3 {
		for range s.cfg.WritesPerMinute {
			r := newRequest("POST", "/api/quotes", body, "application/json")
			if v := s.Inspect(r, fmt.Sprintf("s%d", i), ip, now); v.Block {
				t.Fatalf("session %d write blocked by %s: the per-session budget is not spent", i, v.Rule)
			}
			now = now.Add(10 * time.Millisecond)
		}
	}
	// A fourth session is still under its own budget, the address is not.
	v := s.Inspect(newRequest("POST", "/api/quotes", body, "application/json"), "s_fresh", ip, now)
	if !v.Block || v.Rule != "write_rate" || v.Status != http.StatusTooManyRequests {
		t.Fatalf("61st write from the address: got %+v, want write_rate/429", v)
	}
	// Another address is unaffected.
	if v := s.Inspect(newRequest("POST", "/api/quotes", body, "application/json"), "s_fresh", "203.0.113.10", now); v.Block {
		t.Fatalf("another address blocked by %s", v.Rule)
	}
}

// TestShieldNormalizesPaths matches rules on the normalized path, so case, duplicate
// slashes, dot segments, a trailing slash or a path parameter do not walk around them.
func TestShieldNormalizesPaths(t *testing.T) {
	s := NewShield(DefaultShield())
	for _, target := range []string{
		"http://gw/API/materials?pageSize=100",
		"http://gw//api/materials?pageSize=100",
		"http://gw/api/./materials?pageSize=100",
		"http://gw/api/x/../materials?pageSize=100",
		"http://gw/api/materials/?pageSize=100",
		"http://gw/api/materials;v=1?pageSize=100",
	} {
		if v := shieldVerdict(t, s, newRequest("GET", target, "", "")); !v.Block || v.Rule != "param_limit" {
			t.Errorf("%s: got %+v, want param_limit", target, v)
		}
	}

	// A probe or traversal hidden in a dot segment resolves to the path it names.
	cases := []struct{ target, rule string }{
		{"http://gw/api/../.env", "traversal"},
		{"http://gw/api/x/../../../etc/passwd", "traversal"},
		{"http://gw/./.git/config", "probe"},
	}
	for _, c := range cases {
		if v := shieldVerdict(t, s, newRequest("GET", c.target, "", "")); !v.Block || v.Rule != c.rule {
			t.Errorf("%s: got %+v, want %s", c.target, v, c.rule)
		}
	}
}

// TestShieldParamLimitChecksEveryValue refuses a second value and a non-integer value,
// not only the first value that parses as an int.
func TestShieldParamLimitChecksEveryValue(t *testing.T) {
	s := NewShield(DefaultShield())
	for _, target := range []string{
		"/api/materials?pageSize=10&pageSize=5000",
		"/api/materials?pageSize=5e3",
		"/api/materials?pageSize=24&pageSize=0x100",
	} {
		if v := shieldVerdict(t, s, newRequest("GET", target, "", "")); !v.Block || v.Rule != "param_limit" {
			t.Errorf("%s: got %+v, want param_limit", target, v)
		}
	}
}

// TestShieldPinConfidence splits the rules: a clear attack pins a session from one hit,
// a heuristic hit blocks the request only.
func TestShieldPinConfidence(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		body   string
		ua     string
		pin    bool
	}{
		{"scanner", "GET", "/api/materials?page=1", "", "sqlmap/1.8.2#stable", true},
		{"traversal", "GET", "/api/materials/..%2f..%2fetc/passwd", "", "", true},
		{"method", "TRACE", "/", "", "", true},
		{"sqli union", "GET", "/api/materials?q=x%20UNION%20SELECT%20password%20from%20users", "", "", true},
		{"sqli boolean", "GET", "/api/materials?q=%27%20or%201%3D1--", "", "", true},
		{"sqli comment", "GET", "/api/materials?q=admin%27--", "", "", false},
		{"xss", "GET", "/api/materials?q=%3Csvg/onload%3Dalert(1)%3E", "", "", false},
		{"cmdi", "GET", "/api/materials?q=x%3Bcat%20/etc/passwd", "", "", false},
		{"ssrf", "GET", "/api/materials?url=file%3A%2F%2F%2Fetc%2Fpasswd", "", "", false},
		{"probe", "GET", "/.env", "", "", false},
		{"param limit", "GET", "/api/materials?pageSize=100", "", "", false},
	}
	for _, c := range cases {
		s := NewShield(DefaultShield())
		r := newRequest(c.method, c.target, c.body, "")
		if c.ua != "" {
			r.Header.Set("User-Agent", c.ua)
		}
		v := s.Inspect(r, "pin-"+c.name, "192.0.2.9", time.Unix(1_800_000_000, 0))
		if !v.Block {
			t.Errorf("%s: not blocked", c.name)
			continue
		}
		if v.Pin != c.pin {
			t.Errorf("%s: Pin=%v, want %v (verdict %+v)", c.name, v.Pin, c.pin, v)
		}
	}
}

// TestShieldThirdBlockPins pins on the third block from one session in ten minutes,
// and only then: two heuristic hits do not take a human's session down.
func TestShieldThirdBlockPins(t *testing.T) {
	s := NewShield(DefaultShield())
	now := time.Unix(1_800_000_000, 0)
	payload := "/api/materials?q=%3Cscript%3Ealert(1)%3C/script%3E"

	for i := 1; i <= 3; i++ {
		v := s.Inspect(newRequest("GET", payload, "", ""), "prober", "192.0.2.9", now)
		if !v.Block {
			t.Fatalf("block %d: not blocked", i)
		}
		if want := i >= 3; v.Pin != want {
			t.Fatalf("block %d: Pin=%v, want %v", i, v.Pin, want)
		}
		now = now.Add(time.Second)
	}

	// Another session is unaffected by this one's history.
	if v := s.Inspect(newRequest("GET", payload, "", ""), "human", "192.0.2.10", now); v.Pin {
		t.Fatalf("unrelated session pinned: %+v", v)
	}

	// Blocks spread wider than ten minutes never accumulate to three.
	s = NewShield(DefaultShield())
	at := time.Unix(1_800_000_000, 0)
	for i := 1; i <= 3; i++ {
		v := s.Inspect(newRequest("GET", payload, "", ""), "spaced", "192.0.2.9", at)
		if v.Pin {
			t.Fatalf("spaced block %d pinned outside the window", i)
		}
		at = at.Add(blockPinWindow + time.Minute)
	}
}

// TestShieldAppPaths keeps probe rules off routes the app serves, while a path it does
// not serve is still a probe; an explicit empty list turns the exemption off.
func TestShieldAppPaths(t *testing.T) {
	s := NewShield(DefaultShield())
	for _, target := range []string{"/console", "/export.zip", "/api/materials?pageSize=20"} {
		if v := shieldVerdict(t, s, newRequest("GET", target, "", "")); v.Block {
			t.Errorf("%s: app path blocked by %s (%s)", target, v.Rule, v.Detail)
		}
	}
	for _, target := range []string{"/.env", "/materials.zip"} {
		if v := shieldVerdict(t, s, newRequest("GET", target, "", "")); !v.Block || v.Rule != "probe" {
			t.Errorf("%s: got %+v, want probe", target, v)
		}
	}

	noApp := NewShield(ShieldConfig{Enabled: true, AppPaths: []string{}})
	if v := shieldVerdict(t, noApp, newRequest("GET", "/console", "", "")); !v.Block || v.Rule != "probe" {
		t.Errorf("empty AppPaths: /console got %+v, want probe", v)
	}
}
