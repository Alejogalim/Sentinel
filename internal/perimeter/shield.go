package perimeter

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ParamLimit caps one numeric query parameter of one path.
type ParamLimit struct {
	Path  string `yaml:"path" json:"path"`
	Param string `yaml:"param" json:"param"`
	Max   int    `yaml:"max" json:"max"`
}

// ShieldConfig configures request inspection.
type ShieldConfig struct {
	Enabled         bool         `yaml:"enabled" json:"enabled"`
	Limits          []ParamLimit `yaml:"limits" json:"limits"`
	AppPaths        []string     `yaml:"app_paths" json:"app_paths"` // routes the app serves; probe rules skip them
	MaxBodyBytes    int64        `yaml:"max_body_bytes" json:"max_body_bytes"`
	WritesPerMinute int          `yaml:"writes_per_minute" json:"writes_per_minute"` // POST/PUT/PATCH/DELETE per session
}

// DefaultShield turns inspection on with small limits: a 64 KiB body, 20 writes a
// minute per session, and pageSize capped at 24 on the demo app's catalog route.
// Those limits name Tradequote, the demo app: its UI never asks for a larger page
// (default 24; the screens ask 20 and 8), so a full catalog copy (2000 rows) needs
// 84 page fetches instead of 40 — far above the session's record budget, while every
// real page of the UI passes untouched. Its app routes are Tradequote's too: /console
// and /export.zip are pages of that app, so asking for one is navigation, not a probe.
func DefaultShield() ShieldConfig {
	return ShieldConfig{
		Enabled:         true,
		Limits:          []ParamLimit{{Path: "/api/materials", Param: "pageSize", Max: 24}},
		AppPaths:        []string{"/api/", "/assets/", "/console", "/export.zip"},
		MaxBodyBytes:    64 << 10,
		WritesPerMinute: 20,
	}
}

// Verdict is one request's inspection outcome. Block false means pass. Pin asks the
// gateway to pin the session at level 3: it is set for a high-confidence attack
// (scanner, traversal, method, clear SQL injection) and on a session's third block
// inside ten minutes. A single low-confidence hit (a handler-looking query, a shell
// metacharacter in prose, an internal URL in a note, a probe) blocks that request
// without pinning, so one odd search does not take a human's whole session down.
type Verdict struct {
	Block  bool
	Pin    bool   // pin the session at level 3 (the gateway escalates and withholds)
	Status int    // response status to send when Block
	Rule   string // "sqli", "xss", "traversal", "cmdi", "ssrf", "probe", "scanner", "method", "body_size", "param_limit", "write_rate"
	Detail string
}

// Shield inspects requests for attack signatures and abuse limits. Safe for concurrent use.
type Shield struct {
	cfg ShieldConfig

	mu     sync.Mutex
	writes map[string]*writeWindow // session → recent write attempts
	blocks map[string]*blockWindow // session → recent blocked requests
}

// writeWindow keeps a session's write timestamps inside the last minute.
type writeWindow struct {
	times []time.Time
	last  time.Time
}

// blockWindow keeps a session's blocked-request timestamps inside the last ten minutes.
type blockWindow struct {
	times []time.Time
	last  time.Time
}

// blockPinCount blocks from one session inside blockPinWindow pin it at level 3, even
// when no single hit was confident: three refusals in ten minutes is a client probing
// the barrier, not a person mistyping a search.
const (
	blockPinCount  = 3
	blockPinWindow = 10 * time.Minute
)

// maxWriteSessions bounds the write-rate and block tables; stale windows are pruned past it.
const maxWriteSessions = 4096

// NewShield builds a Shield; unset limits fall back to DefaultShield's. An explicit
// empty limits slice (limits: []) means "no parameter caps", nil means "the defaults";
// the same rule applies to app paths.
func NewShield(cfg ShieldConfig) *Shield {
	def := DefaultShield()
	if cfg.Limits == nil {
		cfg.Limits = def.Limits
	}
	if cfg.AppPaths == nil {
		cfg.AppPaths = def.AppPaths
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = def.MaxBodyBytes
	}
	if cfg.WritesPerMinute <= 0 {
		cfg.WritesPerMinute = def.WritesPerMinute
	}
	return &Shield{cfg: cfg, writes: make(map[string]*writeWindow), blocks: make(map[string]*blockWindow)}
}

// Inspect checks one request without forwarding it. It may read up to MaxBodyBytes of
// the body and restores r.Body before returning, so a pass can still be proxied. session
// and ip key the write-rate windows; either may be empty to skip its window.
func (s *Shield) Inspect(r *http.Request, session, ip string, now time.Time) (v Verdict) {
	if s == nil || !s.cfg.Enabled || r == nil || r.URL == nil {
		return Verdict{}
	}
	if now.IsZero() {
		now = time.Now()
	}

	// Every block counts, and the third from one session inside ten minutes pins it.
	defer func() {
		if v.Block && s.noteBlock(session, now) {
			v.Pin = true
		}
	}()

	// A proxy never needs to relay an origin-form TRACE/TRACK/CONNECT.
	switch strings.ToUpper(r.Method) {
	case http.MethodTrace, http.MethodConnect, "TRACK":
		v = blocked("method", http.StatusForbidden, r.Method+" is not routed")
		v.Pin = true
		return v
	}

	if scannerRe.MatchString(r.UserAgent()) {
		v = blocked("scanner", http.StatusForbidden, "scanner user-agent")
		v.Pin = true
		return v
	}

	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		if r.ContentLength > s.cfg.MaxBodyBytes {
			return bodyTooLarge(s.cfg.MaxBodyBytes)
		}
		// A chunked body has no declared length: peek one byte past the cap to see if it fits.
		body, _ = peekBody(r, s.cfg.MaxBodyBytes)
		if int64(len(body)) > s.cfg.MaxBodyBytes {
			return bodyTooLarge(s.cfg.MaxBodyBytes)
		}
	}

	q := r.URL.Query()
	np := normalizePath(r.URL.Path)
	for _, l := range s.cfg.Limits {
		if normalizePath(l.Path) != np {
			continue
		}
		// Every repeated value is checked, and a value that is not an integer is a
		// bypass attempt, not a large page: 10&pageSize=5000 and 5e3 both get nowhere.
		for _, raw := range q[l.Param] {
			if raw == "" {
				continue
			}
			n, err := strconv.Atoi(raw)
			if err != nil {
				return blocked("param_limit", http.StatusForbidden,
					fmt.Sprintf("%s=%s is not an integer", l.Param, raw))
			}
			if n > l.Max {
				return blocked("param_limit", http.StatusForbidden,
					fmt.Sprintf("%s=%d exceeds max %d", l.Param, n, l.Max))
			}
		}
	}

	appPath := s.isAppPath(np)
	for _, m := range contentRules {
		// Probing describes routes the app does not serve; navigation to one it does
		// (/console, /export.zip) is a person using the app.
		if m.rule == "probe" && appPath {
			continue
		}
		for _, t := range inspectedText(r, body) {
			if m.re.MatchString(t.text) {
				v = blocked(m.rule, http.StatusForbidden, m.what+" in "+t.where)
				v.Pin = m.pin
				return v
			}
		}
	}
	if isWriteMethod(r.Method) {
		if !s.allowWrite("session:"+session, s.cfg.WritesPerMinute, now) {
			return blocked("write_rate", http.StatusTooManyRequests,
				fmt.Sprintf("more than %d writes in a minute", s.cfg.WritesPerMinute))
		}
		// Rotating cookies must not reset the write volume: an address gets three times
		// the per-session rate across all its sessions.
		if ip != "" && !s.allowWrite("ip:"+ip, 3*s.cfg.WritesPerMinute, now) {
			return blocked("write_rate", http.StatusTooManyRequests,
				fmt.Sprintf("more than %d writes from this address in a minute", 3*s.cfg.WritesPerMinute))
		}
	}
	return Verdict{}
}

// blocked builds a blocking Verdict.
func blocked(rule string, status int, detail string) Verdict {
	return Verdict{Block: true, Status: status, Rule: rule, Detail: detail}
}

// bodyTooLarge is the 413 verdict shared by both body-size checks.
func bodyTooLarge(max int64) Verdict {
	return blocked("body_size", http.StatusRequestEntityTooLarge, "request body exceeds "+strconv.FormatInt(max, 10)+" bytes")
}

// isWriteMethod reports a method that changes state on the upstream.
func isWriteMethod(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// allowWrite records one write attempt under key and reports whether it is still inside
// limit writes for the rolling minute.
func (s *Shield) allowWrite(key string, limit int, now time.Time) bool {
	if limit <= 0 || key == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	w := s.writes[key]
	if w == nil {
		if len(s.writes) >= maxWriteSessions {
			s.pruneWritesLocked(now)
		}
		w = &writeWindow{}
		s.writes[key] = w
	}
	w.last = now
	cut := now.Add(-time.Minute)
	drop := 0
	for drop < len(w.times) && w.times[drop].Before(cut) {
		drop++
	}
	if drop > 0 {
		w.times = append(w.times[:0], w.times[drop:]...)
	}
	if len(w.times) >= limit {
		return false
	}
	w.times = append(w.times, now)
	return true
}

// pruneWritesLocked drops idle write windows, then the oldest, until the table is half full.
func (s *Shield) pruneWritesLocked(now time.Time) {
	cut := now.Add(-time.Minute)
	for id, w := range s.writes {
		if w.last.Before(cut) {
			delete(s.writes, id)
		}
	}
	for len(s.writes) >= maxWriteSessions/2 {
		var oldestID string
		var oldest time.Time
		for id, w := range s.writes {
			if oldestID == "" || w.last.Before(oldest) {
				oldestID, oldest = id, w.last
			}
		}
		delete(s.writes, oldestID)
	}
}

// noteBlock records one blocked request from session and reports whether the session
// has now been blocked blockPinCount times inside blockPinWindow.
func (s *Shield) noteBlock(session string, now time.Time) bool {
	if session == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blocks == nil {
		s.blocks = make(map[string]*blockWindow)
	}
	w := s.blocks[session]
	if w == nil {
		if len(s.blocks) >= maxWriteSessions {
			s.pruneBlocksLocked(now)
		}
		w = &blockWindow{}
		s.blocks[session] = w
	}
	w.last = now
	cut := now.Add(-blockPinWindow)
	drop := 0
	for drop < len(w.times) && w.times[drop].Before(cut) {
		drop++
	}
	if drop > 0 {
		w.times = append(w.times[:0], w.times[drop:]...)
	}
	w.times = append(w.times, now)
	return len(w.times) >= blockPinCount
}

// pruneBlocksLocked drops idle block windows, then the oldest, until the table is half full.
func (s *Shield) pruneBlocksLocked(now time.Time) {
	cut := now.Add(-blockPinWindow)
	for id, w := range s.blocks {
		if w.last.Before(cut) {
			delete(s.blocks, id)
		}
	}
	for len(s.blocks) >= maxWriteSessions/2 {
		var oldestID string
		var oldest time.Time
		for id, w := range s.blocks {
			if oldestID == "" || w.last.Before(oldest) {
				oldestID, oldest = id, w.last
			}
		}
		delete(s.blocks, oldestID)
	}
}

// peekBody reads at most max+1 bytes of r.Body and puts the body back, still readable in full by the proxy.
func peekBody(r *http.Request, max int64) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	rest := r.Body
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), rest), rest}
	return buf, err
}

// text is one decoded view of part of a request.
type text struct {
	where string
	text  string
}

// inspectedText returns the path, query and body of r, each decoded once and twice:
// attackers reach for double encoding, and matching the encoded form misses the payload.
func inspectedText(r *http.Request, body []byte) []text {
	out := make([]text, 0, 9)
	if p := r.URL.EscapedPath(); p != "" {
		for _, v := range decodings(p, url.PathUnescape) {
			out = append(out, text{"path", v})
		}
	}
	// The normalized path is what the rules that anchor on the path match: a crawler that
	// writes /API/materials, //api/materials or /api/materials;x=1 names the same route.
	if p := normalizePath(r.URL.Path); p != "" {
		out = append(out, text{"path", p})
	}
	if p := r.URL.Path; p != "" {
		out = append(out, text{"path", p}) // net/url already decoded it once
	}
	if q := r.URL.RawQuery; q != "" {
		for _, v := range decodings(q, url.QueryUnescape) {
			out = append(out, text{"query", v})
		}
	}
	if len(body) > 0 {
		out = append(out, text{"body", string(body)})
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
			for _, v := range decodings(string(body), url.QueryUnescape) {
				out = append(out, text{"body", v})
			}
		}
	}
	return out
}

// decodings returns s decoded up to twice, without duplicates.
func decodings(s string, unescape func(string) (string, error)) []string {
	out := []string{s}
	for range 2 {
		next, err := unescape(s)
		if err != nil || next == s {
			break
		}
		s = next
		out = append(out, s)
	}
	return out
}

// isAppPath reports whether p is a route the app serves. Probe rules skip these: a
// visitor opening /console or downloading /export.zip is using the app, not scanning it.
func (s *Shield) isAppPath(p string) bool {
	for _, a := range s.cfg.AppPaths {
		if a == "" {
			continue
		}
		if strings.HasSuffix(a, "/") {
			if strings.HasPrefix(p, a) {
				return true
			}
			continue
		}
		if p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

// contentRule names one signature class. pin marks the classes confident enough to pin
// a session from a single hit.
type contentRule struct {
	rule string
	what string
	pin  bool
	re   *regexp.Regexp
}

// contentRules are tried in order, first match wins. The order matters where rules
// overlap: a payload carrying both a command and /etc/passwd is command injection.
// Probe rules never run on an app path (see Shield.isAppPath).
var contentRules = []contentRule{
	{"sqli", "SQL injection", true, regexp.MustCompile(`(?i)(?:'\s*(?:or|and)\s+'?\d+'?\s*=\s*'?\d+|union\s+(?:all\s+)?select\s|;\s*(?:drop|delete|insert|update|alter|truncate|create)\s+(?:table|database|schema|user|index)\s|information_schema|sleep\s*\(\s*\d|benchmark\s*\(\s*\d|waitfor\s+delay|load_file\s*\()`)},
	{"sqli", "SQL comment", false, regexp.MustCompile(`(?i)'--|'#`)},
	{"xss", "cross-site script", false, regexp.MustCompile(`(?i)<\s*script|javascript\s*:\s*(?:alert|void|document|window|eval|prompt|confirm|fetch|location|XMLHttpRequest|this)[\s(.;]|(?:<[^<>]{0,200}\bon[a-z]{3,}\s*=|["']\s+\bon[a-z]{3,}\s*=)|document\s*\.\s*cookie`)},
	{"cmdi", "command injection", false, regexp.MustCompile("(?i);\\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|rm|chmod|chown|python\\d?|perl|printf|echo|ping|nslookup|dig|tar)\\b(?:\\s+(?:/|-\\w|\\.\\w|\\$|~|[\"'*])|\\s*[;|&`]|\\s*$)|\\|\\s*(?:nc|ncat|bash|sh|cat|tee|socat)\\b|\\$\\(\\s*[a-zA-Z_/$~.\\-]|\\$IFS|&&\\s*(?:cat|nc|wget|curl|bash|sh)\\s|\\|\\|\\s*(?:cat|nc|wget|curl|bash|sh)\\s|`\\s*(?:id|whoami|cat|ls|uname|curl|wget|nc|bash|sh|rm|ping)\\b")},
	{"ssrf", "server-side request forgery", false, regexp.MustCompile(`(?i)169\.254\.169\.254|metadata\.google\.internal|(?:file|gopher|dict|ldap|tftp)://|https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):\d`)},
	{"traversal", "path traversal", true, regexp.MustCompile(`(?i)\.\.[/\\]|%2e%2e|/etc/(?:passwd|shadow|hosts)|/proc/self/|\\windows\\win\.ini|\.\.%2f|\.\.%5c`)},
	{"probe", "sensitive path probe", false, regexp.MustCompile(`(?i)^/(?:\.env(?:\.|$)|\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$)|\.aws(?:/|$)|\.ssh(?:/|$)|\.htaccess$|\.htpasswd$|\.ds_store$|wp-admin(?:/|$)|wp-login\.php$|wp-config\.php$|xmlrpc\.php$|phpmyadmin(?:/|$)|pma(?:/|$)|myadmin(?:/|$)|server-status$|server-info$|actuator(?:/|$)|console(?:/|$)|manager/html$|id_rsa$|crossdomain\.xml$)`)},
	{"probe", "backup or dump file probe", false, regexp.MustCompile(`(?i)^/[^/]+\.(?:bak|backup|sql|dump|zip|tar|gz|tgz|rar|7z|old|orig|swp|env|log|conf|ini)$`)},
}

// scannerRe matches the User-Agent of common scanners; the detector decides intent, the shield refuses the tool.
var scannerRe = regexp.MustCompile(`(?i)sqlmap|nikto|nuclei|gobuster|dirbuster|ffuf|wpscan|masscan|zgrab|acunetix|nessus|openvas|whatweb|w3af|nmap`)
