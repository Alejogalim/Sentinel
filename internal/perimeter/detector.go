// Package perimeter is the gateway, agent detection and response ladder.
package perimeter

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// Request is one proxied request as the detector sees it.
type Request struct {
	T        time.Time
	Path     string // URL path
	RawQuery string
	Referer  bool // Referer header present
	Asset    bool // see IsAsset
	Decoy    bool // hit a Maze decoy route
}

// NumFeatures is the length of the feature vector.
const NumFeatures = 10

// FeatureNames names each feature, in vector order (JSON keys in /sessions). rpm counts page requests only.
var FeatureNames = [NumFeatures]string{"rpm", "unique_route_ratio", "route_entropy", "interarrival_cv", "backtrack_ratio", "seq_enum", "asset_ratio", "missing_referer_ratio", "decoy_hits", "headless_hints"}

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

// Features computes the vector over the window; headless is HeadlessHints of the session's latest request.
func (w *Window) Features(headless float64) Features {
	var f Features
	f[9] = unitClamp(headless)
	n := len(w.reqs)
	if n == 0 {
		return f
	}

	pages := make([]Request, 0, n)
	assets, decoys, missingRef := 0, 0, 0
	for _, r := range w.reqs {
		if r.Decoy {
			decoys++
		}
		if r.Asset {
			assets++
			continue
		}
		pages = append(pages, r)
		if !r.Referer {
			missingRef++
		}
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
	f[7] = float64(missingRef) / float64(len(pages))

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
	return f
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
	switch strings.ToLower(path.Ext(r.URL.Path)) {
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

// RouteTemplate replaces path segments that are all digits, UUIDs, hex ≥8 chars, or contain both letters and digits (SKU-like, e.g. BM-7741-Q) by ":id".
func RouteTemplate(p string) string {
	segs := strings.Split(p, "/")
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
	secret []byte
}

// NewKeyer returns a Keyer signing with secret.
func NewKeyer(secret []byte) *Keyer {
	return &Keyer{secret: append([]byte(nil), secret...)}
}

// Key returns the request's session ID. A valid "snt_s" cookie (format "<id>.<base64url hmac>") yields its ID and a nil cookie.
// Otherwise the ID is the fallback fingerprint "s_" + first 8 hex of sha256(client IP from RemoteAddr | User-Agent | Accept-Language)
// and the returned cookie sets snt_s for that ID (Path=/, HttpOnly, SameSite=Lax, MaxAge 86400). X-Forwarded-For is NOT trusted.
func (k *Keyer) Key(r *http.Request) (id string, set *http.Cookie) {
	if c, err := r.Cookie(keyerCookie); err == nil {
		if sid, ok := k.keyerVerify(c.Value); ok {
			return sid, nil
		}
	}
	id = k.fingerprintID(r)
	return id, &http.Cookie{
		Name:     keyerCookie,
		Value:    k.keyerSign(id),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	}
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

// fingerprintID derives a stable ID from RemoteAddr, User-Agent and Accept-Language.
func (k *Keyer) fingerprintID(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	sum := sha256.Sum256([]byte(host + "|" + r.Header.Get("User-Agent") + "|" + r.Header.Get("Accept-Language")))
	return "s_" + hex.EncodeToString(sum[:])[:8]
}
