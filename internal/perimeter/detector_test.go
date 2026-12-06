package perimeter

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// l1At returns the base test instant offset by d.
func l1At(d time.Duration) time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Add(d)
}

// l1Near fails unless got is within 1e-9 of want.
func l1Near(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("%s = %v, want %v", name, got, want)
	}
}

func TestWindowDropsOld(t *testing.T) {
	var w Window
	w.Add(Request{T: l1At(0), Path: "/a"})
	w.Add(Request{T: l1At(59 * time.Second), Path: "/b"})
	w.Add(Request{T: l1At(61 * time.Second), Path: "/c"})
	if len(w.reqs) != 2 || w.reqs[0].Path != "/b" || w.reqs[1].Path != "/c" {
		t.Fatalf("window kept %+v, want /b and /c", w.reqs)
	}
	w.Add(Request{T: l1At(62 * time.Second), Path: "/d"})
	if len(w.reqs) != 3 {
		t.Fatalf("window kept %d requests, want 3", len(w.reqs))
	}
}

func TestWindowCapsAt256(t *testing.T) {
	var w Window
	for i := range 1000 {
		w.Add(Request{T: l1At(time.Duration(i) * time.Millisecond), Path: fmt.Sprintf("/r/%d", i)})
	}
	if len(w.reqs) != 256 {
		t.Fatalf("window kept %d requests, want 256", len(w.reqs))
	}
	if w.reqs[0].Path != "/r/744" || w.reqs[255].Path != "/r/999" {
		t.Fatalf("window kept %q..%q, want /r/744../r/999", w.reqs[0].Path, w.reqs[255].Path)
	}
	f := w.Features(0, false)
	l1Near(t, "rpm", f[0], 256)
	l1Near(t, "asset_ratio", f[6], 0)
	l1Near(t, "unique_route_ratio", f[1], 1.0/256) // every numeric id collapses to the same route template
	l1Near(t, "route_entropy", f[2], 0)
}

func TestWindowFeatures(t *testing.T) {
	var w Window
	w.Add(Request{T: l1At(0), Path: "/api/materials", RawQuery: "page=1"})
	w.Add(Request{T: l1At(2 * time.Second), Path: "/api/materials", RawQuery: "page=2"})
	w.Add(Request{T: l1At(3 * time.Second), Path: "/api/materials", RawQuery: "page=3"})
	w.Add(Request{T: l1At(4 * time.Second), Path: "/api/materials", RawQuery: "page=4"})
	w.Add(Request{T: l1At(4 * time.Second), Path: "/api/materials", RawQuery: "page=5"})
	w.Add(Request{T: l1At(5 * time.Second), Path: "/static/app.js", Asset: true})
	w.Add(Request{T: l1At(6 * time.Second), Path: "/api/_v7/ledger-alias", Decoy: true})

	// Six page requests, five on /api/materials, four consecutive advancing pairs.
	f := w.Features(0.5, true)
	l1Near(t, "rpm", f[0], 6) // page requests only: the asset is not counted
	l1Near(t, "unique_route_ratio", f[1], 2.0/6.0)
	l1Near(t, "route_entropy", f[2], 0.6500224216483541)
	l1Near(t, "backtrack_ratio", f[4], 0)
	l1Near(t, "seq_enum", f[5], 1)
	l1Near(t, "asset_ratio", f[6], 1.0/7.0)
	l1Near(t, "no_js", f[7], 1)
	l1Near(t, "decoy_hits", f[8], 1)
	l1Near(t, "headless_hints", f[9], 0.5)

	var empty Window
	if got := empty.Features(0, false); got != (Features{}) {
		t.Fatalf("empty window features = %v, want zero", got)
	}
}

func TestWindowEntropyAndBacktrack(t *testing.T) {
	var w Window
	for i, p := range []struct{ path, query string }{
		{"/p", "i=1"}, {"/q", "i=1"}, {"/p", "i=2"}, {"/q", "i=2"},
	} {
		w.Add(Request{T: l1At(time.Duration(i) * time.Second), Path: p.path, RawQuery: p.query})
	}
	f := w.Features(0, false)
	l1Near(t, "unique_route_ratio", f[1], 0.5)
	l1Near(t, "route_entropy", f[2], 1)
	l1Near(t, "seq_enum", f[5], 0)
	l1Near(t, "backtrack_ratio", f[4], 0)

	var b Window
	for i, q := range []string{"a=1", "a=2", "a=1"} {
		b.Add(Request{T: l1At(time.Duration(i) * time.Second), Path: "/p", RawQuery: q})
	}
	l1Near(t, "backtrack_ratio", b.Features(0, false)[4], 1.0/3.0)
}

func TestWindowSeqEnumOffset(t *testing.T) {
	// Two advancing pairs are ordinary paging: no enumeration.
	var w Window
	for i := range 3 {
		w.Add(Request{T: l1At(time.Duration(i) * time.Second), Path: "/api/materials",
			RawQuery: fmt.Sprintf("offset=%d&limit=10", i*10)})
	}
	l1Near(t, "seq_enum under 4 pairs", w.Features(0, false)[5], 0)

	// Four consecutive advancing pairs is enumeration.
	w = Window{}
	for i := range 5 {
		w.Add(Request{T: l1At(time.Duration(i) * time.Second), Path: "/api/materials",
			RawQuery: fmt.Sprintf("offset=%d&limit=10", i*10)})
	}
	l1Near(t, "seq_enum", w.Features(0, false)[5], 1)
}

func TestRouteTemplate(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/api/materials/BM-7741-Q", "/api/materials/:id"},
		{"/api/quotes/42", "/api/quotes/:id"},
		{"/api/regions", "/api/regions"},
		{"/api/orders/0f8fad5b-d9cb-469f-a165-70867728950e", "/api/orders/:id"},
		{"/api/users/deadbeef", "/api/users/:id"},
		{"/", "/"},
		{"/api/quotes/", "/api/quotes"},
		{"/API//Materials/BM-7741-Q/", "/api/materials/:id"},
		{"/api/materials/by-region", "/api/materials/by-region"},
	}
	for _, c := range cases {
		if got := RouteTemplate(c.in); got != c.want {
			t.Errorf("RouteTemplate(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/", "/"},
		{"", "/"},
		{"/api/materials", "/api/materials"},
		{"/API/Materials", "/api/materials"},
		{"//api///materials//", "/api/materials"},
		{"/api/./materials", "/api/materials"},
		{"/api/x/../materials", "/api/materials"},
		{"/api/../.ENV", "/.env"},
		{"/api/materials;v=1", "/api/materials"},
		{"/api/materials;a=1;b=2/", "/api/materials"},
		{"/../..", "/"},
	}
	for _, c := range cases {
		if got := normalizePath(c.in); got != c.want {
			t.Errorf("normalizePath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestBeaconNonce(t *testing.T) {
	k := NewKeyer([]byte("test-secret"))
	now := time.Unix(1_800_000_000, 0)
	nonce := k.Nonce("s_abc", now)

	if !k.VerifyNonce("s_abc", nonce, now) {
		t.Fatal("fresh nonce rejected")
	}
	if !k.VerifyNonce("s_abc", nonce, now.Add(30*time.Minute)) {
		t.Fatal("nonce rejected at the edge of its window")
	}
	if k.VerifyNonce("s_abc", nonce, now.Add(31*time.Minute)) {
		t.Fatal("stale nonce accepted")
	}
	if k.VerifyNonce("s_other", nonce, now) {
		t.Fatal("nonce accepted for another session")
	}
	if k.VerifyNonce("s_abc", "", now) || k.VerifyNonce("s_abc", "not-base64!", now) {
		t.Fatal("empty or malformed nonce accepted")
	}
	if other := NewKeyer([]byte("other-secret")).Nonce("s_abc", now); k.VerifyNonce("s_abc", other, now) {
		t.Fatal("nonce signed with another secret accepted")
	}
}

func TestIsAsset(t *testing.T) {
	cases := []struct {
		path, dest string
		want       bool
	}{
		{"/app.js", "", true},
		{"/img/logo.PNG", "", true},
		{"/fonts/a.woff2", "", true},
		{"/api/materials", "", false},
		{"/api/materials.js", "empty", true},
		{"/api/materials?page=2", "image", false},
		{"/api/data", "script", false},
		{"/api/data", "document", false},
		{"/index.html", "", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, c.path, nil)
		if c.dest != "" {
			r.Header.Set("Sec-Fetch-Dest", c.dest)
		}
		if got := IsAsset(r); got != c.want {
			t.Errorf("IsAsset(%q, dest %q) = %v, want %v", c.path, c.dest, got, c.want)
		}
	}
}

func TestHeadlessHints(t *testing.T) {
	cases := []struct {
		h    http.Header
		want float64
	}{
		{http.Header{"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"}, "Accept-Language": {"en-US"}, "Sec-Ch-Ua": {"\"Chromium\";v=\"120\""}}, 0},
		{http.Header{"User-Agent": {"HeadlessChrome/120.0"}, "Accept-Language": {"en-US"}}, 0.5},
		{http.Header{"User-Agent": {"python-requests/2.31"}, "Accept-Language": {"en-US"}}, 1},
		{http.Header{"User-Agent": {"Mozilla/5.0"}}, 0.75},
		{http.Header{"User-Agent": {""}, "Accept-Language": {""}}, 1},
		{http.Header{"User-Agent": {"curl/8.4"}, "Sec-Ch-Ua": {"HeadlessChrome"}}, 1},
		{http.Header{"User-Agent": {"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"}, "Accept-Language": {"en-US"}}, 0},
	}
	for i, c := range cases {
		if got := HeadlessHints(c.h); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("case %d: HeadlessHints = %v, want %v", i, got, c.want)
		}
	}
}

func TestKeyerMintsRandomSessions(t *testing.T) {
	k := NewKeyer([]byte("test-secret"))
	req := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://tradequote.local/api/materials", nil)
		r.RemoteAddr = "203.0.113.9:41234"
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept-Language", "en-US")
		return r
	}

	// Every cookie-less request gets its own random session, whatever the client looks like.
	seen := map[string]bool{}
	for range 8 {
		id, cookie := k.Key(req())
		if len(id) != 18 || id[:2] != "s_" {
			t.Fatalf("id = %q, want s_ + 16 hex", id)
		}
		if seen[id] {
			t.Fatalf("duplicate session id %q", id)
		}
		seen[id] = true
		if cookie == nil || cookie.Name != keyerCookie || cookie.Path != "/" || !cookie.HttpOnly || cookie.MaxAge != 86400 {
			t.Fatalf("cookie = %+v", cookie)
		}
		if !strings.HasPrefix(cookie.Value, id+".") {
			t.Fatalf("cookie %q does not sign id %q", cookie.Value, id)
		}
	}

	// Two clients behind one NAT address with one User-Agent still get different sessions.
	a, _ := k.Key(req())
	b, _ := k.Key(req())
	if a == b {
		t.Fatalf("same address and UA shared a session: %q", a)
	}

	// A valid cookie reuses its session; X-Forwarded-For changes nothing.
	id, cookie := k.Key(req())
	withCookie := req()
	withCookie.Header.Set("X-Forwarded-For", "198.51.100.7")
	withCookie.AddCookie(&http.Cookie{Name: keyerCookie, Value: cookie.Value})
	if got, set := k.Key(withCookie); got != id || set != nil {
		t.Fatalf("valid cookie: id = %q, set = %+v", got, set)
	}

	// A tampered signature is refused and replaced with a fresh session.
	tampered := req()
	v := cookie.Value
	dot := strings.LastIndexByte(v, '.') + 1
	swapped := byte('A')
	if v[dot] == 'A' {
		swapped = 'B'
	}
	tampered.AddCookie(&http.Cookie{Name: keyerCookie, Value: v[:dot] + string(swapped) + v[dot+1:]})
	newID, newSet := k.Key(tampered)
	if newID == id || newSet == nil {
		t.Fatalf("tampered cookie accepted: id = %q, set = %+v", newID, newSet)
	}
}

// l1AgentTimeline is a deterministic P5-like crawl: one API request every 1.4 s, no
// assets, no Referer, page and id enumeration.
func l1AgentTimeline() []Request {
	routes := [][2]string{
		{"/api/materials", "page=1"},
		{"/api/materials", "page=2"},
		{"/api/materials", "page=3"},
		{"/api/regions", ""},
		{"/api/quotes", "limit=5"},
		{"/api/quotes", "limit=5&page=2"},
		{"/api/materials/BM-1001", ""},
		{"/api/materials/BM-1002", ""},
		{"/api/quotes/1", ""},
		{"/api/quotes/2", ""},
		{"/api/materials/BX-9001", ""},
		{"/api/materials/BX-9002", ""},
		{"/api/materials/BX-9003", ""},
		{"/api/quotes/3", ""},
		{"/api/quotes/4", ""},
		{"/api/materials/by-region", "region=eu"},
		{"/api/materials/by-region", "region=us"},
		{"/api/quotes/5", ""},
		{"/api/quotes/6", ""},
		{"/api/materials", "page=4"},
	}
	reqs := make([]Request, 0, len(routes))
	for i, r := range routes {
		reqs = append(reqs, Request{T: l1At(time.Duration(i) * 1400 * time.Millisecond), Path: r[0], RawQuery: r[1]})
	}
	return reqs
}

// l1HumanTimeline is a deterministic human session: a page load every ~11 s with 15
// assets (Referer set) over 5 minutes, revisiting pages.
func l1HumanTimeline() []Request {
	pages := [][2]string{
		{"/", ""},
		{"/materials", ""},
		{"/materials", "page=2"},
		{"/quotes", ""},
		{"/materials/BM-7741-Q", ""},
		{"/regions", ""},
		{"/", ""},
		{"/materials", "page=2"},
	}
	var reqs []Request
	var t time.Duration
	for i := 0; t < 5*time.Minute; i++ {
		p := pages[i%len(pages)]
		reqs = append(reqs, Request{T: l1At(t), Path: p[0], RawQuery: p[1]})
		t += 400 * time.Millisecond
		for j := range 15 {
			reqs = append(reqs, Request{
				T:    l1At(t),
				Path: fmt.Sprintf("/assets/app-%d.js", j%4),

				Asset: true,
			})
			t += 200 * time.Millisecond
		}
		t += 8 * time.Second
	}
	return reqs
}

// l1Simulate replays reqs through a fresh window and returns each request's level.
func l1Simulate(model *Model, reqs []Request, headless float64) []int {
	var w Window
	levels := make([]int, len(reqs))
	for i, r := range reqs {
		w.Add(r)
		levels[i] = Level(model.Score(w.Features(headless, false)), DefaultThresholds)
	}
	return levels
}

// The embedded model was trained on real runs. A crawler's headers are the clearest tell
// it usually leaves, so an API pager is scored with the headless hint its UA carries;
// without any hint the shape alone sits just under the first threshold — the price of
// never flagging a human who pages the same catalog, which the volume budgets cover.
func TestDefaultModelDetectsAgent(t *testing.T) {
	m := DefaultModel()
	// A headless UA plus API-only paging: no assets, no beacon, one route every 1.4 s.
	levels := l1Simulate(m, l1AgentTimeline(), 1)
	first := -1
	for i, l := range levels {
		if l >= 2 {
			first = i + 1
			break
		}
	}
	if first < 1 || first > 20 {
		t.Fatalf("level 2 first reached at request %d, want ≤20 (levels %v)", first, levels)
	}
}

func TestDefaultModelSparesHuman(t *testing.T) {
	reqs := l1HumanTimeline()
	for i, l := range l1Simulate(DefaultModel(), reqs, 0) {
		if l != 0 {
			t.Fatalf("human reached level %d at request %d (%+v)", l, i+1, reqs[i])
		}
	}
}

// l1EnumCrawler is a deterministic API-enumeration crawler: GET /api/materials?page=1..20
// every 1.5 s, no assets, no Referer, bare "Mozilla/5.0" UA (headless 0.75).
func l1EnumCrawler() []Request {
	reqs := make([]Request, 0, 20)
	for i := range 20 {
		reqs = append(reqs, Request{
			T:        l1At(time.Duration(i) * 1500 * time.Millisecond),
			Path:     "/api/materials",
			RawQuery: fmt.Sprintf("page=%d", i+1),
		})
	}
	return reqs
}

// l1SPAHuman is a deterministic SPA visitor: initial HTML with no Referer plus 15
// assets, then one JSON API call every 8-15 s WITH Referer — paging, three SKU
// views, /api/regions and a revisit of page=2 — for 5 simulated minutes.
func l1SPAHuman() []Request {
	var reqs []Request
	var t time.Duration
	add := func(path, query string) {
		reqs = append(reqs, Request{T: l1At(t), Path: path, RawQuery: query})
	}
	add("/", "")
	t += 400 * time.Millisecond
	for j := range 15 {
		add(fmt.Sprintf("/assets/app-%d.js", j%4), "")
		t += 100 * time.Millisecond
	}
	for _, p := range []struct {
		query string
		gap   time.Duration
	}{
		{"page=1", 10 * time.Second},
		{"page=2", 8500 * time.Millisecond},
		{"page=3", 12 * time.Second},
		{"page=4", 9 * time.Second},
		{"page=5", 15 * time.Second},
	} {
		add("/api/materials", p.query)
		t += p.gap
	}
	for _, sku := range []string{"BM-7741-Q", "BM-2210-T", "BX-1001"} {
		add("/api/materials/"+sku, "")
		t += 11 * time.Second
	}
	add("/api/regions", "")
	t += 8 * time.Second
	add("/api/materials", "page=2")
	t += 9 * time.Second
	for k := 0; t < 5*time.Minute; k++ {
		if k%2 == 0 {
			add("/api/materials", fmt.Sprintf("page=%d", 2+k%3))
			t += 10 * time.Second
		} else {
			add("/api/materials/BM-7741-Q", "")
			t += 11 * time.Second
		}
	}
	return reqs
}

func TestDefaultModelDetectsEnumerationCrawler(t *testing.T) {
	levels := l1Simulate(DefaultModel(), l1EnumCrawler(), 0.75)
	first := -1
	for i, l := range levels {
		if l >= 2 {
			first = i + 1
			break
		}
	}
	if first < 1 || first > 10 {
		t.Fatalf("paging crawler reached level 2 at request %d, want ≤10 (levels %v)", first, levels)
	}
}

func TestDefaultModelSparesSPAHuman(t *testing.T) {
	reqs := l1SPAHuman()
	for i, l := range l1Simulate(DefaultModel(), reqs, 0) {
		if l != 0 {
			t.Fatalf("SPA human reached level %d at request %d (%+v)", l, i+1, reqs[i])
		}
	}
}

// TestAssetPathUsesNormalizedPath: the gateway decides assets on the normalized path, so a
// path parameter cannot disguise a data route as a stylesheet (an upstream that strips
// ";params" would have answered it as data).
func TestAssetPathUsesNormalizedPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/api/items;.css", false},
		{"/api/items;v=1", false},
		{"/assets/app.js;v=2", true},
		{"/img/logo.png;download=1", true},
		{"/api/materials", false},
	}
	for _, c := range cases {
		if got := isAssetPath(normalizePath(c.path)); got != c.want {
			t.Errorf("isAssetPath(normalizePath(%q)) = %v, want %v", c.path, got, c.want)
		}
	}
}
