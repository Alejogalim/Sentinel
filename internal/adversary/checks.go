package adversary

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// probeOrigin is a domain the IANA reserves for documentation. A server that
// echoes it in Access-Control-Allow-Origin reflects any origin, which is the
// whole test.
const probeOrigin = "https://vantage-probe.invalid"

var (
	sqlErrorRe = regexp.MustCompile(`(?i)(sql syntax|you have an error in your sql|unclosed quotation mark|` +
		`quoted string not properly terminated|syntax error at or near|sqlstate\[|near ".*": syntax error|` +
		`sqlite.*error|mysql.*error|postgresql.*error|ora-\d{4,5})`)
	stackRe = regexp.MustCompile(`(?i)(panic: |goroutine \d+ \[running\]|traceback \(most recent call last\)|` +
		`sqlstate\[|exception in thread|stack trace:|\.go:\d+ \+0x)`)
)

// surface inspects the root response: the headers, cookies and banner a server
// volunteers, plus the paths and methods it leaves open.
func (s *sim) surface(ctx context.Context) {
	if s.rootStatus == 0 {
		return
	}
	before := len(s.findings)
	s.checkHeaders()
	s.checkCookies()
	s.checkBanner()
	s.checkTLS()
	s.checkMethods(ctx)
	s.checkExposed(ctx)
	s.checkCORS(ctx)
	s.checkVerbose(ctx)
	s.checkRateLimit(ctx)
	s.step("surface", "Inspected the response surface",
		fmt.Sprintf("%d finding(s) on %s", len(s.findings)-before, s.target.URL),
		len(s.findings)-before)
}

// checkHeaders groups every missing hardening header into one finding: a
// checklist is more useful than one row per absent line.
func (s *sim) checkHeaders() {
	type want struct{ name, fix string }
	wants := []want{
		{"Content-Security-Policy", "Set a Content-Security-Policy that limits script, style and frame sources."},
		{"X-Content-Type-Options", "Set X-Content-Type-Options: nosniff."},
		{"Referrer-Policy", "Set Referrer-Policy: strict-origin-when-cross-origin."},
		{"Permissions-Policy", "Set Permissions-Policy to switch off geolocation, camera and microphone."},
	}
	csp := s.rootHeader.Get("Content-Security-Policy")
	xfo := s.rootHeader.Get("X-Frame-Options")
	var missing []string
	var fixes []string
	for _, w := range wants {
		if strings.TrimSpace(s.rootHeader.Get(w.name)) == "" {
			missing = append(missing, w.name)
			fixes = append(fixes, w.fix)
		}
	}
	// X-Frame-Options is satisfied by either the header or CSP frame-ancestors.
	if strings.TrimSpace(xfo) == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		missing = append(missing, "X-Frame-Options (or CSP frame-ancestors)")
		fixes = append(fixes, "Set X-Frame-Options: DENY, or frame-ancestors in the CSP.")
	}
	if s.base != nil && s.base.Scheme == "https" && strings.TrimSpace(s.rootHeader.Get("Strict-Transport-Security")) == "" {
		missing = append(missing, "Strict-Transport-Security")
		fixes = append(fixes, "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.")
	}
	if len(missing) == 0 {
		return
	}
	s.add(Finding{
		Severity:   Medium,
		Category:   CatHeaders,
		Title:      "Missing response hardening headers",
		Evidence:   "GET " + s.target.URL + " → missing: " + strings.Join(missing, ", "),
		Impact:     "Without these headers a browser will render injected markup, frame the page for clickjacking, and sniff a response as a type it is not. The server tells the browser it has no policy at all.",
		Fix:        strings.Join(fixes, " "),
		Location:   Location{URL: s.target.URL},
		Confidence: "confirmed",
		CWE:        "CWE-693",
		Autofix:    s.target.Root != "",
	})
}

// checkCookies flags cookies a browser will hand to script or send over plain
// HTTP. A session-looking name raises the severity.
func (s *sim) checkCookies() {
	cookies := (&http.Response{Header: s.rootHeader}).Cookies()
	for _, c := range cookies {
		var flags []string
		if !c.HttpOnly {
			flags = append(flags, "HttpOnly")
		}
		if !c.Secure {
			flags = append(flags, "Secure")
		}
		if !hasSameSite(c) {
			flags = append(flags, "SameSite")
		}
		if len(flags) == 0 {
			continue
		}
		sev := Medium
		if sessionish(c.Name) {
			sev = High
		}
		s.add(Finding{
			Severity:   sev,
			Category:   CatCookies,
			Title:      "Cookie " + c.Name + " is missing " + strings.Join(flags, ", "),
			Evidence:   fmt.Sprintf("Set-Cookie: %s=… missing %s", c.Name, strings.Join(flags, ", ")),
			Impact:     "A cookie without HttpOnly is readable by any script on the page, so one XSS steals it. Without Secure it travels over plain HTTP. Without SameSite it rides along on cross-site requests.",
			Fix:        "Set HttpOnly, Secure and SameSite=Lax (or Strict) on " + c.Name + ". In Go: http.SetCookie(w, &http.Cookie{Name: …, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}).",
			Location:   Location{URL: s.target.URL},
			Confidence: "confirmed",
			CWE:        "CWE-1004",
		})
	}
}

// checkBanner reports a server that names its exact software version.
func (s *sim) checkBanner() {
	var leaks []string
	for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"} {
		v := strings.TrimSpace(s.rootHeader.Get(h))
		// "nginx" names the product; "nginx/1.24.0" names the build. Only the
		// second is a version leak, and a Low per proxy header would be noise.
		if v != "" && versionTokenRe.MatchString(v) {
			leaks = append(leaks, h+": "+v)
		}
	}
	if len(leaks) == 0 {
		return
	}
	s.add(Finding{
		Severity:   Low,
		Category:   CatDisclosure,
		Title:      "Server banner discloses software versions",
		Evidence:   strings.Join(leaks, "; "),
		Impact:     "A copier or scanner reads the exact version and looks up its known bugs before touching anything else.",
		Fix:        "Drop or genericize version-bearing headers at the proxy (Server, X-Powered-By).",
		Location:   Location{URL: s.target.URL},
		Confidence: "confirmed",
		CWE:        "CWE-200",
	})
}

// checkTLS inspects the certificate and protocol of an https target. The dial
// skips verification on purpose: this is an inspection, not a trust decision.
func (s *sim) checkTLS() {
	if s.base == nil || s.base.Scheme != "https" {
		return
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", s.base.Host, &tls.Config{
		InsecureSkipVerify: true, // inspection only; nothing is trusted from this connection
		ServerName:         s.base.Hostname(),
	})
	if err != nil {
		s.note("surface: tls handshake failed: " + err.Error())
		return
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return
	}
	cert := cs.PeerCertificates[0]
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	switch {
	case days < 0:
		s.add(Finding{
			Severity: Critical, Category: CatTLS, Title: "TLS certificate has expired",
			Evidence: fmt.Sprintf("%s expired %d day(s) ago (%s)", s.base.Hostname(), -days, cert.NotAfter.Format("2006-01-02")),
			Impact:   "Every browser shows an interstitial, and users are trained to click through it.",
			Fix:      "Renew the certificate and automate renewal.",
			Location: Location{URL: s.target.URL}, Confidence: "confirmed", CWE: "CWE-295",
		})
	case days < 14:
		s.add(Finding{
			Severity: Medium, Category: CatTLS, Title: "TLS certificate expires soon",
			Evidence: fmt.Sprintf("%s expires in %d day(s) (%s)", s.base.Hostname(), days, cert.NotAfter.Format("2006-01-02")),
			Impact:   "An expiry in the middle of a demo or a launch turns into a browser warning.",
			Fix:      "Renew now and automate renewal before the window closes.",
			Location: Location{URL: s.target.URL}, Confidence: "confirmed", CWE: "CWE-298",
		})
	}
	if cs.Version < tls.VersionTLS12 {
		s.add(Finding{
			Severity: High, Category: CatTLS, Title: "TLS version is older than 1.2",
			Evidence: fmt.Sprintf("%s negotiated %s", s.base.Hostname(), tls.VersionName(cs.Version)),
			Impact:   "TLS 1.0 and 1.1 are deprecated and breakable; a passive observer can often read the session.",
			Fix:      "Require TLS 1.2 or newer in the server or proxy configuration.",
			Location: Location{URL: s.target.URL}, Confidence: "confirmed", CWE: "CWE-326",
		})
	}
}

// checkMethods looks for TRACE and a permissive Allow list on the root.
func (s *sim) checkMethods(ctx context.Context) {
	status, hdr, _, err := s.fetch(ctx, s.raw, http.MethodOptions, s.target.URL, nil)
	if err == nil {
		if allow := strings.ToUpper(hdr.Get("Allow")); allow != "" {
			// Only a diagnostic method is a finding on its own: an API that
			// advertises PUT or DELETE on the root is a design choice, and one
			// that actually accepts it needs a session this run does not have.
			// Saying so as a note keeps the finding list to things worth acting on.
			switch {
			case strings.Contains(allow, "TRACE"):
				s.add(Finding{
					Severity: Low, Category: CatMethods, Title: "Root advertises the TRACE method",
					Evidence: fmt.Sprintf("OPTIONS %s → %d, Allow: %s", s.target.URL, status, hdr.Get("Allow")),
					Impact:   "TRACE echoes a request back, which older clients use to read cookies; a route that never needs it should not offer it.",
					Fix:      "Answer OPTIONS with only the methods the route needs, and refuse TRACE at the server.",
					Location: Location{URL: s.target.URL}, Confidence: "confirmed", CWE: "CWE-650",
				})
			case strings.Contains(allow, "PUT") || strings.Contains(allow, "DELETE"):
				s.note(fmt.Sprintf("surface: root advertises write methods (%s); whether they are authorized needs a session, so this run did not judge it", hdr.Get("Allow")))
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	status, _, body, err := s.fetch(ctx, s.raw, http.MethodTrace, s.target.URL, nil)
	// An echo carries the request line and the headers; the bare word "TRACE" in
	// a page proves nothing.
	if err == nil && status == 200 &&
		strings.Contains(string(body), "TRACE ") &&
		strings.Contains(strings.ToLower(string(body)), "host:") {
		s.add(Finding{
			Severity: Medium, Category: CatMethods, Title: "HTTP TRACE is enabled",
			Evidence: fmt.Sprintf("TRACE %s → 200, request echoed in the body", s.target.URL),
			Impact:   "TRACE echoes request headers, which turns any reflected script into a way to read cookies in old clients.",
			Fix:      "Disable TRACE at the server or proxy.",
			Location: Location{URL: s.target.URL}, Confidence: "confirmed", CWE: "CWE-693",
		})
	}
}

// exposure is one well-known path and the evidence that proves it is served.
type exposure struct {
	path     string
	title    string
	severity Severity
	cwe      string
	match    func(status int, body []byte) bool
}

func containsAny(body []byte, needles ...string) bool {
	low := strings.ToLower(string(body))
	for _, n := range needles {
		if strings.Contains(low, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// checkExposed requests the handful of paths that leak the most when left
// behind: repository metadata, environment files, debug endpoints and backups.
func (s *sim) checkExposed(ctx context.Context) {
	leaks := []exposure{
		{"/.git/HEAD", "Git metadata is publicly served", Critical, "CWE-538", func(st int, b []byte) bool {
			return st == 200 && containsAny(b, "ref: refs/")
		}},
		{"/.env", "Environment file is publicly served", Critical, "CWE-538", func(st int, b []byte) bool {
			return st == 200 && strings.Contains(string(b), "=") && !containsAny(b, "<html", "<!doctype")
		}},
		{"/.git/config", "Git config is publicly served", High, "CWE-538", func(st int, b []byte) bool {
			return st == 200 && containsAny(b, "[core]", "repositoryformatversion")
		}},
		{"/debug/pprof/", "Go pprof debug endpoints are public", High, "CWE-489", func(st int, b []byte) bool {
			return st == 200 && containsAny(b, "types of profiles", "goroutine profile")
		}},
		{"/actuator/env", "Spring Actuator env is public", Critical, "CWE-215", func(st int, b []byte) bool {
			return st == 200 && containsAny(b, "systemproperties", "propertySources")
		}},
		{"/server-status", "Apache server-status is public", Medium, "CWE-200", func(st int, b []byte) bool {
			return st == 200 && containsAny(b, "apache server status")
		}},
		{"/package.json", "package.json is publicly served", Low, "CWE-200", func(st int, b []byte) bool {
			return st == 200 && containsAny(b, `"dependencies"`, `"devDependencies"`)
		}},
		{"/.DS_Store", "macOS .DS_Store is publicly served", Low, "CWE-538", func(st int, b []byte) bool {
			return st == 200 && len(b) > 8 && containsAny(b[:8], "bud1")
		}},
	}
	found := 0
	for _, e := range leaks {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		u := s.base.Scheme + "://" + s.base.Host + e.path
		status, _, body, err := s.get(ctx, u)
		if err != nil || !e.match(status, body) {
			continue
		}
		found++
		s.add(Finding{
			Severity:   e.severity,
			Category:   CatExposure,
			Title:      e.title,
			Evidence:   fmt.Sprintf("GET %s → 200, %d bytes", u, len(body)),
			Impact:     "This file is not part of the app; it is part of how the app was built or deployed. It hands an attacker credentials, source or an internal map without touching the app itself.",
			Fix:        "Serve the public directory only, and block dotfiles, debug endpoints and build artifacts at the proxy.",
			Location:   Location{URL: u},
			Confidence: "confirmed",
			CWE:        e.cwe,
		})
	}

	// A path robots.txt hides is often the one worth reading.
	for i, p := range s.robots {
		if i >= 4 || ctx.Err() != nil || s.requests >= s.max {
			break
		}
		if !strings.HasPrefix(p, "/") {
			continue
		}
		u := s.base.Scheme + "://" + s.base.Host + p
		status, _, body, err := s.get(ctx, u)
		if err != nil || status >= 400 {
			continue
		}
		s.add(Finding{
			Severity:   Low,
			Category:   CatDisclosure,
			Title:      "robots.txt names a reachable path",
			Evidence:   fmt.Sprintf("robots.txt disallows %s; GET it → %d, %d bytes", p, status, len(body)),
			Impact:     "Disallow is a request, not a lock. The list itself tells a scanner where to look.",
			Fix:        "Remove the path from robots.txt if it is public, or require authentication so disallowing it is not the only control.",
			Location:   Location{URL: u},
			Confidence: "confirmed",
			CWE:        "CWE-200",
		})
	}
	if found > 0 {
		s.note(fmt.Sprintf("surface: %d well-known path(s) answered with content", found))
	}
}

// checkCORS sends one hostile Origin to the page and a few API routes. A
// reflected origin, or a wildcard with credentials, is the finding.
func (s *sim) checkCORS(ctx context.Context) {
	targets := []string{s.target.URL}
	var api []string
	for k := range s.endpoints {
		if strings.Contains(k, "/api/") {
			api = append(api, k)
		}
	}
	sort.Strings(api)
	if len(api) > 3 {
		api = api[:3]
	}
	targets = append(targets, api...)

	var worst *Finding
	for _, t := range targets {
		if ctx.Err() != nil || s.requests >= s.max {
			break
		}
		status, hdr, _, err := s.probeGet(ctx, t, map[string]string{"Origin": probeOrigin})
		if err != nil {
			continue
		}
		acao := hdr.Get("Access-Control-Allow-Origin")
		if acao == "" {
			continue
		}
		creds := strings.EqualFold(hdr.Get("Access-Control-Allow-Credentials"), "true")
		f := Finding{
			Category: CatCORS,
			Location: Location{URL: t},
			CWE:      "CWE-942",
			Evidence: fmt.Sprintf("GET %s with Origin: %s → %d, Access-Control-Allow-Origin: %s", t, probeOrigin, status, acao),
		}
		switch {
		case strings.EqualFold(acao, probeOrigin) && creds:
			f.Severity, f.Title = Critical, "CORS reflects any origin with credentials"
			f.Impact = "Any site can read authenticated responses from this app in a visitor's browser: the session cookie travels and the answer is handed to the attacker's page."
		case strings.EqualFold(acao, probeOrigin):
			f.Severity, f.Title = High, "CORS reflects any origin"
			f.Impact = "Any site can read this response in a visitor's browser. Without credentials it is limited to public data, but the policy is still whatever the caller asks for."
		case acao == "*" && creds:
			f.Severity, f.Title = Critical, "CORS wildcard is combined with credentials"
			f.Impact = "The policy claims to allow every origin and to send credentials. Browsers refuse that pair, so the app is one header change away from handing sessions to any site."
		case acao == "*":
			f.Severity, f.Title = Low, "CORS allows every origin"
			f.Impact = "Any page can read this endpoint. For public read-only data that is often a choice; for anything scoped to a user it is not."
		default:
			continue
		}
		f.Fix = "Echo an allow-list of origins from configuration instead of the request's Origin, and never combine a wildcard with credentials."
		f.Confidence = "confirmed"
		if worst == nil || rank(f.Severity) < rank(worst.Severity) {
			cp := f
			worst = &cp
		}
	}
	if worst != nil {
		s.add(*worst)
	}
}

// checkVerbose asks for two things that do not exist. A framework that answers
// with a stack trace hands an attacker the code path.
func (s *sim) checkVerbose(ctx context.Context) {
	rand := randHex(4)
	for _, p := range []string{"/vantage-" + rand, "/api/vantage-" + rand} {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		u := s.base.Scheme + "://" + s.base.Host + p
		status, _, body, err := s.get(ctx, u)
		if err != nil || status < 400 {
			continue
		}
		if m := stackRe.FindStringSubmatch(string(body)); m != nil {
			s.add(Finding{
				Severity:   Medium,
				Category:   CatDisclosure,
				Title:      "Errors disclose a stack trace",
				Evidence:   fmt.Sprintf("GET %s → %d, body contains %q", u, status, clean(m[0], 40)),
				Impact:     "A stack trace names files, functions and framework versions, which is a map of the code an attacker never got to read.",
				Fix:        "Return a generic error body to clients and log the detail server-side.",
				Location:   Location{URL: u},
				Confidence: "confirmed",
				CWE:        "CWE-209",
			})
			return
		}
	}
}

// checkRateLimit sends a short burst at the most API-looking route. Silence is
// reported as a likely gap, never as a confirmed one.
func (s *sim) checkRateLimit(ctx context.Context) {
	// Sorted, not map order: two runs of the same app must pick the same route.
	var api []string
	for k := range s.endpoints {
		if strings.Contains(k, "/api/") {
			api = append(api, k)
		}
	}
	sort.Strings(api)
	// API routes first: a public page is cheap to serve anywhere, while a data
	// route is the one a script would actually enumerate.
	routes := append([]string{}, api...)
	routes = append(routes, s.target.URL)
	if len(routes) > 3 {
		routes = routes[:3]
	}

	const burst = 6
	for _, route := range routes {
		ok := 0
		refused := false
		for range burst {
			if ctx.Err() != nil || s.requests >= s.max {
				return
			}
			status, _, _, err := s.probeGet(ctx, route, nil)
			if err != nil {
				break
			}
			if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
				return // a limiter answered: the control exists
			}
			if status < 400 {
				ok++
			} else {
				refused = true // a route this probe may not read proves nothing
				break
			}
		}
		if refused || ok != burst {
			continue
		}
		s.add(Finding{
			Severity:   Low,
			Category:   CatRateLimit,
			Title:      "No rate limit observed on a public route",
			Evidence:   fmt.Sprintf("%d rapid GET requests to %s, all answered below 400", burst, route),
			Impact:     "A script can enumerate this route as fast as the network allows. Nothing here slowed it down.",
			Fix:        "Put a per-address and per-session budget in front of the route (Perimeter does this) and answer 429 past it.",
			Location:   Location{URL: route},
			Confidence: "likely",
			CWE:        "CWE-770",
		})
		return
	}
}

// probe exercises the parameters recon found. It sends read-only GET requests
// with a marker payload; a finding exists only when the response proves it.
func (s *sim) probe(ctx context.Context) {
	if s.base == nil {
		return
	}
	before := len(s.findings)
	s.probeTraversalPath(ctx)

	type route struct {
		key    string
		params []string
	}
	var routes []route
	for k, ps := range s.endpoints {
		r := route{key: k, params: sortedKeys(ps)}
		if len(r.params) == 0 {
			continue
		}
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool {
		ai := strings.Contains(routes[i].key, "/api/")
		aj := strings.Contains(routes[j].key, "/api/")
		if ai != aj {
			return ai
		}
		return routes[i].key < routes[j].key
	})
	if len(routes) > 8 {
		routes = routes[:8]
	}

	for _, r := range routes {
		if ctx.Err() != nil || s.requests >= s.max {
			break
		}
		params := r.params
		if len(params) > 5 {
			params = params[:5]
		}
		for _, p := range params {
			if ctx.Err() != nil || s.requests >= s.max {
				break
			}
			s.probeParam(ctx, r.key, p)
		}
	}
	s.step("probe", "Exercised the input surface",
		fmt.Sprintf("read-only probes on %d route(s); %d finding(s) proved", len(routes), len(s.findings)-before),
		len(s.findings)-before)
}

// probeParam runs the class of probe the parameter's name suggests, plus the
// two universal ones (reflection and SQL errors).
func (s *sim) probeParam(ctx context.Context, endpoint, param string) {
	base, err := url.Parse(endpoint)
	if err != nil {
		return
	}
	low := strings.ToLower(param)

	// Reflection / reflected XSS.
	payload := `vnt"<svg/onload=vnt>`
	if status, hdr, body, err := s.probeGet(ctx, withParam(base, param, payload), nil); err == nil {
		// JSON, XML and plain-text echoes are not executable. Only a document a
		// browser renders as HTML makes reflection a finding.
		if strings.Contains(string(body), "<svg/onload=vnt>") && isHTML(hdr, body) {
			s.add(Finding{
				Severity:   High,
				Category:   CatInjection,
				Title:      "Input is reflected unescaped (" + param + ")",
				Evidence:   fmt.Sprintf("GET %s → %d, the marker %q appears verbatim in the response", withParam(base, param, payload), status, "<svg/onload=vnt>"),
				Impact:     "A value from the URL is written into the page without escaping, so a crafted link runs script in the visitor's session.",
				Fix:        "Escape on output (html/template, React, or an equivalent context-aware encoder) and add a CSP that refuses inline script.",
				Location:   Location{URL: endpoint, Param: param},
				Confidence: "confirmed",
				CWE:        "CWE-79",
			})
		}
	}

	// Error-based SQL injection: the baseline must be clean for the error to mean anything.
	baselineStatus, _, baselineBody, berr := s.probeGet(ctx, endpoint, nil)
	if berr == nil && !sqlErrorRe.Match(baselineBody) && baselineStatus < 500 {
		if status, _, body, err := s.probeGet(ctx, withParam(base, param, "vnt'"), nil); err == nil {
			if m := sqlErrorRe.FindStringSubmatch(string(body)); m != nil {
				s.add(Finding{
					Severity:   Critical,
					Category:   CatInjection,
					Title:      "SQL error triggered by a quote (" + param + ")",
					Evidence:   fmt.Sprintf("GET %s → %d, body contains %q", withParam(base, param, "vnt'"), status, clean(m[0], 60)),
					Impact:     "The parameter is concatenated into a query. The database is talking back, which is the last step before it returns somebody else's rows.",
					Fix:        "Use a parameterized query (placeholder + bound argument). Never build SQL with string concatenation.",
					Location:   Location{URL: endpoint, Param: param},
					Confidence: "confirmed",
					CWE:        "CWE-89",
				})
			}
		}
	}

	if isRedirectParam(low) {
		dest := "https://example.invalid/vantage"
		if status, hdr, _, err := s.probeGet(ctx, withParam(base, param, dest), nil); err == nil && status >= 300 && status < 400 {
			if loc := hdr.Get("Location"); redirectsOffOrigin(base, loc) {
				s.add(Finding{
					Severity:   Medium,
					Category:   CatRedirect,
					Title:      "Open redirect through " + param,
					Evidence:   fmt.Sprintf("GET %s → %d, Location: %s", withParam(base, param, dest), status, loc),
					Impact:     "An attacker can send a link that starts on your domain and lands on theirs, which is how credential phishing gets past a careful reader.",
					Fix:        "Accept only relative paths, or match the destination against an allow-list of hosts.",
					Location:   Location{URL: endpoint, Param: param},
					Confidence: "confirmed",
					CWE:        "CWE-601",
				})
			}
		}
	}

	if isFileParam(low) {
		payload := "../../../../etc/passwd"
		if status, _, body, err := s.probeGet(ctx, withParam(base, param, payload), nil); err == nil {
			if strings.Contains(string(body), "root:x:0:0:") {
				s.add(Finding{
					Severity:   Critical,
					Category:   CatTraversal,
					Title:      "Path traversal through " + param,
					Evidence:   fmt.Sprintf("GET %s → %d, /etc/passwd content returned", withParam(base, param, payload), status),
					Impact:     "The parameter names a file without confinement, so any file the process can read is readable over HTTP.",
					Fix:        "Join the value onto a fixed base directory with filepath.Clean, then verify the result is still inside it. Prefer opaque ids over paths.",
					Location:   Location{URL: endpoint, Param: param},
					Confidence: "confirmed",
					CWE:        "CWE-22",
				})
			}
		}
	}
}

// probeTraversalPath tries the encoded traversal a static server sometimes
// resolves before the router sees it.
func (s *sim) probeTraversalPath(ctx context.Context) {
	u := s.base.Scheme + "://" + s.base.Host + "/..%2f..%2f..%2f..%2fetc%2fpasswd"
	status, _, body, err := s.probeGet(ctx, u, nil)
	if err != nil || !strings.Contains(string(body), "root:x:0:0:") {
		return
	}
	s.add(Finding{
		Severity:   Critical,
		Category:   CatTraversal,
		Title:      "Encoded path traversal is served",
		Evidence:   fmt.Sprintf("GET %s → %d, /etc/passwd content returned", u, status),
		Impact:     "The static file handler decodes the path and serves files outside the public directory.",
		Fix:        "Reject paths containing encoded separators, and serve from an explicit allow-list of files.",
		Location:   Location{URL: u},
		Confidence: "confirmed",
		CWE:        "CWE-22",
	})
}

// withParam returns endpoint with one parameter set, keeping the rest.
func withParam(base *url.URL, param, value string) string {
	u := *base
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func isRedirectParam(p string) bool {
	for _, n := range []string{"redirect", "return", "next", "url", "continue", "dest", "goto"} {
		if p == n || strings.HasSuffix(p, "_"+n) || strings.HasPrefix(p, n+"_") {
			return true
		}
	}
	return false
}

func isFileParam(p string) bool {
	for _, n := range []string{"file", "path", "page", "template", "doc", "document", "folder"} {
		if p == n || strings.HasSuffix(p, "_"+n) || strings.HasPrefix(p, n+"_") {
			return true
		}
	}
	return false
}

// sessionish names a cookie whose theft matters more than a preference flag.
// hasSameSite reports whether the cookie carries an explicit SameSite policy.
// A cookie parsed from a header with no attribute has the zero value, not
// SameSiteDefaultMode, which is why this is a positive test.
func hasSameSite(c *http.Cookie) bool {
	switch c.SameSite {
	case http.SameSiteLaxMode, http.SameSiteStrictMode, http.SameSiteNoneMode:
		return true
	}
	return false
}

// versionTokenRe recognises a product version in a banner.
var versionTokenRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9._-]*/\d`)

// redirectsOffOrigin reports whether a Location resolves to a host that is not
// the target's. A login page that carries the value in its query is same-origin
// and must not read as an open redirect.
func redirectsOffOrigin(base *url.URL, loc string) bool {
	if strings.TrimSpace(loc) == "" {
		return false
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return false
	}
	abs := base.ResolveReference(ref)
	return !strings.EqualFold(abs.Host, base.Host)
}

func sessionish(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"session", "auth", "token", "sid", "jwt", "login"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// randHex is a marker, not a secret: crypto/rand is used so the value is never
// predictable enough for a target to special-case it.
func randHex(n int) string {
	b := make([]byte, n)
	if _, err := crand.Read(b); err != nil {
		for i := range b {
			b[i] = byte((i + 1) * 7)
		}
	}
	return hex.EncodeToString(b)
}
