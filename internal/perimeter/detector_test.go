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
		w.Add(Request{T: l1At(time.Duration(i) * time.Millisecond), Path: fmt.Sprintf("/r/%d", i), Referer: true})
	}
	if len(w.reqs) != 256 {
		t.Fatalf("window kept %d requests, want 256", len(w.reqs))
	}
	if w.reqs[0].Path != "/r/744" || w.reqs[255].Path != "/r/999" {
		t.Fatalf("window kept %q..%q, want /r/744../r/999", w.reqs[0].Path, w.reqs[255].Path)
	}
	f := w.Features(0)
	l1Near(t, "rpm", f[0], 256)
	l1Near(t, "asset_ratio", f[6], 0)
	l1Near(t, "unique_route_ratio", f[1], 1.0/256) // every numeric id collapses to the same route template
	l1Near(t, "route_entropy", f[2], 0)
}

func TestWindowFeatures(t *testing.T) {
	var w Window
	w.Add(Request{T: l1At(0), Path: "/api/materials", RawQuery: "page=1"})
	w.Add(Request{T: l1At(2 * time.Second), Path: "/api/materials", RawQuery: "page=2"})
	w.Add(Request{T: l1At(4 * time.Second), Path: "/api/materials", RawQuery: "page=3"})
	w.Add(Request{T: l1At(5 * time.Second), Path: "/static/app.js", Referer: true, Asset: true})
	w.Add(Request{T: l1At(6 * time.Second), Path: "/api/_v7/ledger-alias", Decoy: true})

	f := w.Features(0.5)
	l1Near(t, "rpm", f[0], 4) // page requests only: the asset is not counted
	l1Near(t, "unique_route_ratio", f[1], 0.5)
	l1Near(t, "route_entropy", f[2], 0.8112781244591329)
	l1Near(t, "interarrival_cv", f[3], 1.0/3.0)
	l1Near(t, "backtrack_ratio", f[4], 0)
	l1Near(t, "seq_enum", f[5], 1)
	l1Near(t, "asset_ratio", f[6], 0.2)
	l1Near(t, "missing_referer_ratio", f[7], 1)
	l1Near(t, "decoy_hits", f[8], 1)
	l1Near(t, "headless_hints", f[9], 0.5)

	var empty Window
	if got := empty.Features(0); got != (Features{}) {
		t.Fatalf("empty window features = %v, want zero", got)
	}
}

func TestWindowEntropyAndBacktrack(t *testing.T) {
	var w Window
	for i, p := range []struct{ path, query string }{
		{"/p", "i=1"}, {"/q", "i=1"}, {"/p", "i=2"}, {"/q", "i=2"},
	} {
		w.Add(Request{T: l1At(time.Duration(i) * time.Second), Path: p.path, RawQuery: p.query, Referer: true})
	}
	f := w.Features(0)
	l1Near(t, "unique_route_ratio", f[1], 0.5)
	l1Near(t, "route_entropy", f[2], 1)
	l1Near(t, "seq_enum", f[5], 0)
	l1Near(t, "backtrack_ratio", f[4], 0)

	var b Window
	for i, q := range []string{"a=1", "a=2", "a=1"} {
		b.Add(Request{T: l1At(time.Duration(i) * time.Second), Path: "/p", RawQuery: q, Referer: true})
	}
	l1Near(t, "backtrack_ratio", b.Features(0)[4], 1.0/3.0)
}

func TestWindowSeqEnumOffset(t *testing.T) {
	var w Window
	w.Add(Request{T: l1At(0), Path: "/api/materials", RawQuery: "offset=0&limit=10"})
	w.Add(Request{T: l1At(time.Second), Path: "/api/materials", RawQuery: "offset=10&limit=10"})
	l1Near(t, "seq_enum", w.Features(0)[5], 1)
}

func TestRouteTemplate(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/api/materials/BM-7741-Q", "/api/materials/:id"},
		{"/api/quotes/42", "/api/quotes/:id"},
		{"/api/regions", "/api/regions"},
		{"/api/orders/0f8fad5b-d9cb-469f-a165-70867728950e", "/api/orders/:id"},
		{"/api/users/deadbeef", "/api/users/:id"},
		{"/", "/"},
		{"/api/quotes/", "/api/quotes/"},
		{"/api/materials/by-region", "/api/materials/by-region"},
	}
	for _, c := range cases {
		if got := RouteTemplate(c.in); got != c.want {
			t.Errorf("RouteTemplate(%q) = %q, want %q", c.in, got, c.want)
		}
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

func TestKeyerFallbackAndCookie(t *testing.T) {
	k := NewKeyer([]byte("test-secret"))
	req := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://tradequote.local/api/materials", nil)
		r.RemoteAddr = "203.0.113.9:41234"
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept-Language", "en-US")
		return r
	}

	id, cookie := k.Key(req())
	if len(id) != 10 || id[:2] != "s_" {
		t.Fatalf("fallback id = %q, want s_ + 8 hex", id)
	}
	if cookie == nil || cookie.Name != keyerCookie || cookie.Path != "/" || !cookie.HttpOnly || cookie.MaxAge != 86400 {
		t.Fatalf("cookie = %+v", cookie)
	}

	again, _ := k.Key(req())
	if again != id {
		t.Fatalf("fallback id unstable: %q vs %q", again, id)
	}

	spoofed := req()
	spoofed.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got, _ := k.Key(spoofed); got != id {
		t.Fatalf("X-Forwarded-For changed the id: %q", got)
	}

	withCookie := req()
	withCookie.AddCookie(&http.Cookie{Name: keyerCookie, Value: cookie.Value})
	got, set := k.Key(withCookie)
	if got != id || set != nil {
		t.Fatalf("valid cookie: id = %q, set = %+v", got, set)
	}

	// Tamper with the first signature character: it carries real bits, so the HMAC no longer matches.
	tampered := req()
	v := cookie.Value
	dot := strings.LastIndexByte(v, '.') + 1
	swapped := byte('A')
	if v[dot] == 'A' {
		swapped = 'B'
	}
	tampered.AddCookie(&http.Cookie{Name: keyerCookie, Value: v[:dot] + string(swapped) + v[dot+1:]})
	newID, newSet := k.Key(tampered)
	if newID != id || newSet == nil {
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
		reqs = append(reqs, Request{T: l1At(t), Path: p[0], RawQuery: p[1], Referer: true})
		t += 400 * time.Millisecond
		for j := range 15 {
			reqs = append(reqs, Request{
				T:       l1At(t),
				Path:    fmt.Sprintf("/assets/app-%d.js", j%4),
				Referer: true,
				Asset:   true,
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
		levels[i] = Level(model.Score(w.Features(headless)), DefaultThresholds)
	}
	return levels
}

func TestDefaultModelDetectsAgent(t *testing.T) {
	m := DefaultModel()
	if m.N != 0 || m.AUC != 0 {
		t.Fatalf("prior model has N=%d AUC=%v, want 0/0", m.N, m.AUC)
	}
	for _, hl := range []float64{0, 0.5} {
		levels := l1Simulate(m, l1AgentTimeline(), hl)
		first := -1
		for i, l := range levels {
			if l >= 2 {
				first = i + 1
				break
			}
		}
		if first < 1 || first > 20 {
			t.Fatalf("headless %v: level 2 first reached at request %d, want ≤20 (levels %v)", hl, first, levels)
		}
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
	add := func(path, query string, referer bool) {
		reqs = append(reqs, Request{T: l1At(t), Path: path, RawQuery: query, Referer: referer})
	}
	add("/", "", false)
	t += 400 * time.Millisecond
	for j := range 15 {
		add(fmt.Sprintf("/assets/app-%d.js", j%4), "", true)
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
		add("/api/materials", p.query, true)
		t += p.gap
	}
	for _, sku := range []string{"BM-7741-Q", "BM-2210-T", "BX-1001"} {
		add("/api/materials/"+sku, "", true)
		t += 11 * time.Second
	}
	add("/api/regions", "", true)
	t += 8 * time.Second
	add("/api/materials", "page=2", true)
	t += 9 * time.Second
	for k := 0; t < 5*time.Minute; k++ {
		if k%2 == 0 {
			add("/api/materials", fmt.Sprintf("page=%d", 2+k%3), true)
			t += 10 * time.Second
		} else {
			add("/api/materials/BM-7741-Q", "", true)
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
