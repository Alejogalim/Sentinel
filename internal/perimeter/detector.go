// Package perimeter is the gateway, agent detection and response ladder.
package perimeter

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Request is one proxied request as the detector sees it.
type Request struct {
	T        time.Time
	Path     string // URL path
	RawQuery string
	Asset    bool // see IsAsset
	Decoy    bool // hit a Maze decoy route
}

// NumFeatures is the length of the feature vector.
const NumFeatures = 10

// FeatureNames names each feature, in vector order (JSON keys in /sessions). rpm counts page requests only.
var FeatureNames = [NumFeatures]string{"rpm", "unique_route_ratio", "route_entropy", "interarrival_cv", "backtrack_ratio", "seq_enum", "asset_ratio", "no_js", "decoy_hits", "headless_hints"}

// Features is one feature vector.
type Features [NumFeatures]float64

// windowKeep is how far back a Window keeps requests.
const windowKeep = 60 * time.Second

// windowMax is the most requests a Window keeps; older ones are dropped even inside 60 s.
const windowMax = 256

// Window keeps one session's requests from the last 60 s, at most windowMax of them. Not safe for concurrent use.
type Window struct {
	reqs []Request
}

// Add appends r, drops requests older than 60 s before r.T, and keeps at most the newest windowMax requests.
func (w *Window) Add(r Request) {
	w.reqs = append(w.reqs, r)
	cut := r.T.Add(-windowKeep)
	drop := 0
	for drop < len(w.reqs)-1 && w.reqs[drop].T.Before(cut) {
		drop++
	}
	if drop > 0 {
		w.reqs = append(w.reqs[:0], w.reqs[drop:]...)
	}
	if over := len(w.reqs) - windowMax; over > 0 {
		w.reqs = append(w.reqs[:0], w.reqs[over:]...)
	}
}

// Features computes the vector over the window; headless is the session's automation hint
// (max of the header hints and the beacon's automation facts). noJS is 1 when the session
// loaded HTML, made ≥10 page requests, and never answered the beacon (see Gateway.observe).
func (w *Window) Features(headless float64, noJS bool) Features {
	var f Features
	f[9] = unitClamp(headless)
	if noJS {
		f[7] = 1
	}
	n := len(w.reqs)
	if n == 0 {
		return f
	}

	pages := make([]Request, 0, n)
	assets, decoys := 0, 0
	for _, r := range w.reqs {
		if r.Decoy {
			decoys++
		}
		if r.Asset {
			assets++
			continue
		}
		pages = append(pages, r)
	}
	f[6] = float64(assets) / float64(n)
	f[0] = float64(len(pages)) // rpm counts page requests only: assets inflate the rate for humans
	f[8] = float64(decoys)

	if n >= 3 {
		var sum, sumsq float64
		cnt := n - 1
		for i := 1; i < n; i++ {
			d := w.reqs[i].T.Sub(w.reqs[i-1].T).Seconds()
			sum += d
			sumsq += d * d
		}
		mean := sum / float64(cnt)
		if mean > 0 {
			v := sumsq/float64(cnt) - mean*mean
			if v < 0 {
				v = 0
			}
			f[3] = math.Sqrt(v) / mean
		}
	}

	if len(pages) == 0 {
		return f
	}
	counts := make(map[string]int, len(pages))
	for _, r := range pages {
		counts[RouteTemplate(r.Path)]++
	}
	f[1] = float64(len(counts)) / float64(len(pages))
	f[2] = shannonEntropy(counts, len(pages))

	seen := make(map[string]int, len(pages))
	back, same, inc := 0, 0, 0
	for i, r := range pages {
		k := r.Path + "?" + r.RawQuery
		if j, ok := seen[k]; ok && j != i-1 {
			back++
		}
		seen[k] = i
		if i > 0 && RouteTemplate(pages[i-1].Path) == RouteTemplate(r.Path) {
			same++
			if seqAdvance(pages[i-1], r) {
				inc++
			}
		}
	}
	f[4] = float64(back) / float64(len(pages))
	if same > 0 {
		f[5] = float64(inc) / float64(same)
	}
	// Paging once or twice is normal; a run of ≥4 advancing pairs on one route is
	// enumeration. The feature stays 0 below that run length.
	if !enumerationRun(pages) {
		f[5] = 0
	}
	return f
}

// enumerationAdvance is the run length at which sequential paging counts as enumeration.
const enumerationAdvance = 4

// enumerationRun reports whether pages holds ≥enumerationAdvance consecutive advancing
// pairs on one route template.
func enumerationRun(pages []Request) bool {
	run, prev := 0, ""
	for i := 1; i < len(pages); i++ {
		a, b := pages[i-1], pages[i]
		if RouteTemplate(a.Path) != RouteTemplate(b.Path) || !seqAdvance(a, b) {
			run, prev = 0, ""
			continue
		}
		if RouteTemplate(a.Path) != prev {
			run, prev = 0, RouteTemplate(a.Path)
		}
		run++
		if run >= enumerationAdvance {
			return true
		}
	}
	return false
}

// shannonEntropy is the Shannon entropy in bits of counts over total.
func shannonEntropy(counts map[string]int, total int) float64 {
	if total == 0 {
		return 0
	}
	var e float64
	for _, c := range counts {
		p := float64(c) / float64(total)
		e -= p * math.Log2(p)
	}
	return e
}

// seqAdvance reports whether b advances a numeric value in a by one step from a.
func seqAdvance(a, b Request) bool {
	step := 1.0
	bq, _ := url.ParseQuery(b.RawQuery)
	for _, k := range []string{"limit", "size"} {
		if n, err := strconv.ParseFloat(bq.Get(k), 64); err == nil && n > 0 {
			step = n
			break
		}
	}
	if aq, err := url.ParseQuery(a.RawQuery); err == nil {
		for _, k := range []string{"page", "id", "p"} {
			if advanceTo(aq.Get(k), bq.Get(k), 1) {
				return true
			}
		}
		if advanceTo(aq.Get("offset"), bq.Get("offset"), step) {
			return true
		}
	}
	as := strings.Split(a.Path, "/")
	bs := strings.Split(b.Path, "/")
	if len(as) != len(bs) {
		return false
	}
	for i := range as {
		if advanceTo(as[i], bs[i], 1) {
			return true
		}
	}
	return false
}

// advanceTo reports whether both values are numeric and b == a+step.
func advanceTo(a, b string, step float64) bool {
	if a == "" || b == "" {
		return false
	}
	an, aerr := strconv.ParseFloat(a, 64)
	bn, berr := strconv.ParseFloat(b, 64)
	if aerr != nil || berr != nil {
		return false
	}
	return bn-an == step
}

// unitClamp limits v to [0,1].
func unitClamp(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// IsAsset reports a static asset by path extension alone, in .js .mjs .css .png .jpg .jpeg .gif .svg .webp .ico .woff .woff2 .ttf .map.
// Headers are deliberately ignored: a crawler can send Sec-Fetch-Dest: image on every request to zero out page features.
func IsAsset(r *http.Request) bool {
	return isAssetPath(r.URL.Path)
}

// isAssetPath reports a static asset by the extension of p, which callers pass normalized
// (see normalizePath) so a path parameter cannot hide or fake one: /api/items;.css is data.
func isAssetPath(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".map":
		return true
	}
	return false
}

// HeadlessHints scores automation signals in headers from 0 to 1: +0.5 if User-Agent contains (case-insensitive) headlesschrome, python, curl, wget, go-http-client, playwright, puppeteer, selenium, scrapy, httpx, aiohttp, node-fetch, axios; +0.5 if User-Agent contains no browser token (chrome, firefox, safari, edg); +0.25 if Accept-Language is missing; +0.25 if Sec-CH-UA contains "HeadlessChrome" or User-Agent is empty. Capped at 1.
func HeadlessHints(h http.Header) float64 {
	rawUA := h.Get("User-Agent")
	ua := strings.ToLower(rawUA)
	var s float64
	for _, tok := range []string{"headlesschrome", "python", "curl", "wget", "go-http-client", "playwright", "puppeteer", "selenium", "scrapy", "httpx", "aiohttp", "node-fetch", "axios"} {
		if strings.Contains(ua, tok) {
			s += 0.5
			break
		}
	}
	if !hasBrowserToken(ua) {
		s += 0.5 // a UA claiming to be a browser that names no engine (e.g. bare "Mozilla/5.0")
	}
	if h.Get("Accept-Language") == "" {
		s += 0.25
	}
	if strings.Contains(h.Get("Sec-CH-UA"), "HeadlessChrome") || rawUA == "" {
		s += 0.25
	}
	return unitClamp(s)
}

// hasBrowserToken reports whether a lowercased User-Agent names a real browser engine.
func hasBrowserToken(ua string) bool {
	for _, tok := range []string{"chrome", "firefox", "safari", "edg"} {
		if strings.Contains(ua, tok) {
			return true
		}
	}
	return false
}

// normalizePath returns the form Shield and RouteTemplate match on: ';' parameters dropped,
// duplicate slashes collapsed, "." and ".." resolved, a trailing slash removed (except the
// root) and the result lowercased. Matching is the only use — the upstream still receives
// the request's original path.
func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	segs := make([]string, 0, 8)
	for _, seg := range strings.Split(p, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i] // a path parameter (/api/materials;v=1) is not part of the route
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
			continue
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return "/"
	}
	return strings.ToLower("/" + strings.Join(segs, "/"))
}

// RouteTemplate replaces path segments that are all digits, UUIDs, hex ≥8 chars, or contain both letters and digits (SKU-like, e.g. BM-7741-Q) by ":id". It matches on the normalized path.
func RouteTemplate(p string) string {
	segs := strings.Split(normalizePath(p), "/")
	for i, s := range segs {
		if opaqueID(s) {
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}

// opaqueID reports whether s looks like an opaque identifier.
func opaqueID(s string) bool {
	if s == "" {
		return false
	}
	if allDigits(s) || hexRun(s) || uuidForm(s) {
		return true
	}
	var letter, digit bool
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letter = true
		}
	}
	return letter && digit
}

// allDigits reports whether s is a non-empty run of ASCII digits.
func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// hexRun reports whether s is at least 8 hex characters.
func hexRun(s string) bool {
	if len(s) < 8 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// uuidForm reports whether s is an 8-4-4-4-12 hex UUID.
func uuidForm(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// keyerCookie is the session cookie name.
const keyerCookie = "snt_s"

// Keyer assigns session IDs and signs the snt_s cookie (HMAC-SHA256).
type Keyer struct {
	secret   []byte
	fallback atomic.Uint64
}

// NewKeyer returns a Keyer signing with secret.
func NewKeyer(secret []byte) *Keyer {
	return &Keyer{secret: append([]byte(nil), secret...)}
}

// Key returns the request's session ID. A valid "snt_s" cookie (format "<id>.<base64url hmac>")
// yields its ID and a nil cookie. Otherwise the ID is a fresh random "s_" + 16 hex from
// crypto/rand, returned with a cookie that sets snt_s for it (Path=/, HttpOnly,
// SameSite=Lax, MaxAge 86400). No request header or address feeds the ID, so two clients
// behind one NAT address never share a session and none of them can promote another's.
func (k *Keyer) Key(r *http.Request) (id string, set *http.Cookie) {
	if c, err := r.Cookie(keyerCookie); err == nil {
		if sid, ok := k.keyerVerify(c.Value); ok {
			return sid, nil
		}
	}
	id = k.newSessionID()
	return id, &http.Cookie{
		Name:     keyerCookie,
		Value:    k.keyerSign(id),
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	}
}

// newSessionID returns "s_" + 16 hex characters from crypto/rand. On the (impossible in
// practice) failure to read the kernel entropy pool it falls back to the current time
// and a per-process counter, so a session still never collides with another.
func (k *Keyer) newSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		k.fallback.Add(1)
		binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano())^uint64(k.fallback.Load()<<32))
	}
	return "s_" + hex.EncodeToString(b[:])
}

// keyerSign returns "<id>.<base64url hmac>".
func (k *Keyer) keyerSign(id string) string {
	m := hmac.New(sha256.New, k.secret)
	m.Write([]byte(id))
	return id + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// keyerVerify returns the ID of a valid signed value.
func (k *Keyer) keyerVerify(v string) (string, bool) {
	dot := strings.LastIndexByte(v, '.')
	if dot <= 0 || dot == len(v)-1 {
		return "", false
	}
	id, sig := v[:dot], v[dot+1:]
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return "", false
	}
	m := hmac.New(sha256.New, k.secret)
	m.Write([]byte(id))
	if !hmac.Equal(got, m.Sum(nil)) {
		return "", false
	}
	return id, true
}

// nonceAge is how many minutes past its minute a beacon nonce still verifies.
const nonceAge = 30

// Nonce returns the beacon nonce for session id at time t: base64url HMAC-SHA256 over
// "<id>|<unix minute>", keyed with the cookie secret. The beacon script is served with it
// and must echo it, so a client proves it fetched our HTML in the last half hour rather
// than simply POSTing a clean-looking answer.
func (k *Keyer) Nonce(id string, t time.Time) string {
	return base64.RawURLEncoding.EncodeToString(k.nonceRaw(id, t))
}

// VerifyNonce reports whether nonce was minted for id within the last nonceAge minutes.
func (k *Keyer) VerifyNonce(id, nonce string, now time.Time) bool {
	if nonce == "" {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		return false
	}
	for i := 0; i <= nonceAge; i++ {
		if hmac.Equal(got, k.nonceRaw(id, now.Add(-time.Duration(i)*time.Minute))) {
			return true
		}
	}
	return false
}

// nonceRaw is the beacon nonce for id at t's minute.
func (k *Keyer) nonceRaw(id string, t time.Time) []byte {
	m := hmac.New(sha256.New, k.secret)
	m.Write([]byte(id + "|" + strconv.FormatInt(t.Unix()/60, 10)))
	return m.Sum(nil)
}
