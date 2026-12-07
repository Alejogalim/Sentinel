package adversary

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// jsonDoc is one API response the deep pass read, kept so object enumeration
// can ask for the neighbours of the object it saw.
type jsonDoc struct {
	URL     string
	Body    []byte
	Object  map[string]any
	IsArray bool
}

// sensitiveKeyRe names the fields that make a JSON answer worth an attacker's
// attention. A public catalogue of parts is not one; a list of users with their
// email and role is.
var sensitiveKeyRe = regexp.MustCompile(`(?i)"(e_?mail|phone|mobile|address|password|passwd|secret|api_?key|access_?token|refresh_?token|ssn|card_?number|iban|salary|is_?admin|role)"\s*:`)

// identityKeyRe names fields that identify a person, as opposed to a catalogue
// row: a public list of shops with an address is not an IDOR.
var identityKeyRe = regexp.MustCompile(`(?i)"(e_?mail|phone|mobile|password|passwd|api_?key|access_?token|ssn|card_?number|iban|salary|is_?admin|role)"\s*:`)

var jwtRe = regexp.MustCompile(`[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`)

// AgentExploit names the active-check steps in the transcript.
const AgentExploit = "exploit"

// deep is the exploitation pass: the checks that need to act, not just read a
// header. Every one of them is still bounded and read-only, and every finding
// it reports carries the response that proved it.
// probeFallback asks for a path nothing serves and remembers the answer. Any
// later 200 whose body matches this response is the app's catch-all, not a
// page, and must never read as forced browsing.
func (s *sim) probeFallback(ctx context.Context) {
	u := s.base.Scheme + "://" + s.base.Host + "/vantage-" + randHex(6)
	status, hdr, body, err := s.probeGet(ctx, u, nil)
	if err != nil {
		return
	}
	s.fallbackStatus = status
	s.fallbackBody = body
	s.fallbackType = hdr.Get("Content-Type")
}

// isFallback reports whether a response is the app's catch-all rather than a
// route of its own.
func (s *sim) isFallback(status int, hdr http.Header, body []byte) bool {
	if s.fallbackBody == nil {
		return false
	}
	if status != s.fallbackStatus {
		return false
	}
	if signature(body) == s.fallbackSignature() {
		return true
	}
	// A shell with a nonce changes every request, so the tag skeleton is
	// compared. A shared layout makes two *different* pages share a skeleton
	// too, so the title and the visible text have to match as well: an admin
	// page rendered inside the app's layout is a real page, not the fallback.
	if s.fallbackType == "" || !strings.HasPrefix(strings.ToLower(hdr.Get("Content-Type")), "text/html") ||
		!strings.HasPrefix(strings.ToLower(s.fallbackType), "text/html") {
		return false
	}
	return bodySkeleton(body) == bodySkeleton(s.fallbackBody) &&
		pageTitle(body) == pageTitle(s.fallbackBody) &&
		visibleText(body) == visibleText(s.fallbackBody)
}

// fallbackSignature is the fallback body with digits removed, so a per-request
// nonce does not defeat the comparison.
func (s *sim) fallbackSignature() string { return signature(s.fallbackBody) }

func signature(body []byte) string {
	return strings.ToLower(strings.Join(strings.Fields(
		regexp.MustCompile(`[0-9a-fA-F]{6,}`).ReplaceAllString(string(body), "N")), " "))
}

// pageTitle is the document's <title>, lowercased and trimmed.
func pageTitle(body []byte) string {
	m := regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`).FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.ToLower(strings.Join(strings.Fields(string(m[1])), " "))
}

// visibleText is the body text with tags and scripts removed: the words a
// reader sees, which differ between a 404 and a page inside the same layout.
//
// RE2 has no backreferences, so a script and a style block are stripped by two
// explicit patterns. They are compiled once, at package level: compiling a regex
// inside a function that runs per response is both wasteful and, as this line
// proved the first time it ran in parallel, a panic waiting to happen.
func visibleText(body []byte) string {
	b := scriptBlockRe.ReplaceAll(body, nil)
	b = styleBlockRe.ReplaceAll(b, nil)
	b = tagRe.ReplaceAll(b, []byte(" "))
	return strings.ToLower(strings.Join(strings.Fields(string(b)), " "))
}

var (
	scriptBlockRe = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
	styleBlockRe  = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style\s*>`)
	tagRe         = regexp.MustCompile(`(?s)<[^>]*>`)
)

// bodySkeleton keeps only the tag names of an HTML document, which is what stays
// the same across two renders of one shell.
func bodySkeleton(body []byte) string {
	tags := regexp.MustCompile(`(?i)</?([a-z][a-z0-9-]*)`).FindAllSubmatch(body, -1)
	var b strings.Builder
	for _, t := range tags {
		b.Write(t[1])
		b.WriteByte(',')
	}
	return b.String()
}

func (s *sim) deep(ctx context.Context) {
	if s.base == nil {
		s.note("exploit: no base URL, so the active checks were skipped")
		return
	}
	before := len(s.findings)
	s.step(AgentExploit, "Starting active exploitation checks",
		"Forced browsing, object enumeration, SSRF callback, blind SQL, host header, CRLF, JWT, GraphQL, CSRF", 0)

	// One request answers "what does this app do with a path it has never
	// seen", which is what tells a real page from an SPA or JSON catch-all.
	s.probeFallback(ctx)
	s.sampleAPIs(ctx)
	s.checkForcedBrowsing(ctx)
	s.checkOpenAPI(ctx)
	s.checkGraphQL(ctx)
	s.checkIDOR(ctx)
	s.checkSSRF(ctx)
	s.checkBlindSQLi(ctx)
	s.checkHostHeader(ctx)
	s.checkCRLF(ctx)
	s.checkJWT()
	s.checkCSRF()

	s.step(AgentExploit, "Active checks complete",
		fmt.Sprintf("%d new finding(s)", len(s.findings)-before), len(s.findings)-before)
}

// apiRoutes returns up to limit API routes in a stable order.
func apiRoutes(m map[string]map[string]bool, limit int) []string {
	var out []string
	for k := range m {
		if strings.Contains(k, "/api/") || strings.HasSuffix(k, "/api") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// firstObject extracts the first JSON object of a body, whether the body is an
// object or an array of them.
func firstObject(body []byte) (map[string]any, bool, bool) {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, false, false
	}
	switch x := v.(type) {
	case map[string]any:
		return x, false, len(x) > 0
	case []any:
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				return m, true, len(m) > 0
			}
		}
	}
	return nil, false, false
}

// sampleAPIs reads the API routes recon found. The JSON they answer is what
// object enumeration and the JWT check work from; a 401/403 is recorded as a
// protected route and is a good sign, not a finding.
func (s *sim) sampleAPIs(ctx context.Context) {
	for _, u := range apiRoutes(s.endpoints, 8) {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		status, _, body, err := s.get(ctx, u)
		if err != nil {
			continue
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			s.protected[u] = status
			continue
		}
		if status != http.StatusOK {
			continue
		}
		if obj, isArray, ok := firstObject(body); ok {
			s.samples[u] = jsonDoc{URL: u, Body: body, Object: obj, IsArray: isArray}
		}
	}
	if n := len(s.protected); n > 0 {
		s.note(fmt.Sprintf("exploit: %d API route(s) answered 401/403 without a session", n))
	}
}

// deepPath is one forced-browsing candidate. Only a page that is not the SPA
// fallback counts, and a route that needs a session (401/403) is recorded, not
// reported.
type deepPath struct {
	path     string
	title    string
	severity Severity
	cwe      string
	adminish bool
}

func (s *sim) checkForcedBrowsing(ctx context.Context) {
	paths := []deepPath{
		{"/admin", "Administrative page is publicly reachable", High, "CWE-284", true},
		{"/administrator", "Administrative page is publicly reachable", High, "CWE-284", true},
		{"/api/admin", "Admin API is publicly reachable", High, "CWE-284", true},
		{"/internal", "Internal page is publicly reachable", Medium, "CWE-284", true},
		{"/private", "Private area is publicly reachable", Medium, "CWE-284", true},
		{"/debug", "Debug page is publicly reachable", High, "CWE-489", true},
		{"/console", "Console page is publicly reachable", High, "CWE-489", true},
		{"/metrics", "Metrics endpoint is public", Medium, "CWE-200", true},
		{"/actuator", "Spring Actuator root is public", High, "CWE-215", true},
		{"/api/users", "User records are readable without a session", High, "CWE-284", false},
		{"/api/accounts", "Account records are readable without a session", High, "CWE-284", false},
		{"/api/orders", "Order records are readable without a session", High, "CWE-284", false},
		{"/api/invoices", "Invoice records are readable without a session", High, "CWE-284", false},
		{"/api/customers", "Customer records are readable without a session", High, "CWE-284", false},
		{"/api/config", "Configuration API is public", High, "CWE-200", false},
		{"/api/keys", "Key API is public", High, "CWE-200", false},
		{"/api/tokens", "Token API is public", High, "CWE-200", false},
		{"/backup", "Backup path is reachable", Medium, "CWE-538", false},
		{"/backups", "Backup path is reachable", Medium, "CWE-538", false},
		{"/db", "Database path is reachable", High, "CWE-538", false},
		{"/logs", "Log path is reachable", Medium, "CWE-532", false},
		{"/server-info", "Server information page is public", Medium, "CWE-200", true},
		{"/.svn/entries", "Subversion metadata is served", High, "CWE-538", false},
		{"/phpinfo.php", "phpinfo() is public", High, "CWE-200", true},
		{"/wp-admin", "WordPress admin is reachable", Medium, "CWE-284", true},
		{"/api/v1/users", "User records are readable without a session", High, "CWE-284", false},
		{"/api/v2/users", "User records are readable without a session", High, "CWE-284", false},
		{"/staging", "Staging area is publicly reachable", Medium, "CWE-284", true},
	}

	// Force-browsing is a list of independent probes: the answer to one path does
	// not depend on any other, so they run with bounded parallelism. A real app
	// answers in tens of milliseconds; doing this serially made the scan feel
	// slow for no reason, and "slow" reads as "loading" on a demo screen.
	found := 0
	var mu sync.Mutex // guards found, the findings slice, and the maps below
	work := make(chan deepPath)
	var wg sync.WaitGroup
	workers := forceBrowseWorkers
	if remain := s.max - s.spent(); remain < workers*(len(paths)/4) {
		// A small remaining budget is spent serially: a burst of workers would
		// just race to the budget and none of them would learn anything.
		workers = 1
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				if ctx.Err() != nil || s.spent() >= s.max {
					continue // drain: the producer is not to be blocked
				}
				u := s.base.Scheme + "://" + s.base.Host + p.path
				status, hdr, body, err := s.probeGet(ctx, u, nil)
				if err != nil {
					continue
				}
				if status == http.StatusUnauthorized || status == http.StatusForbidden {
					mu.Lock()
					s.protected[u] = status
					mu.Unlock()
					continue
				}
				if status != http.StatusOK || len(body) == 0 {
					continue
				}
				// A single-page app answers 200 for every path with the same
				// shell, and a JSON catch-all answers 200 with an error
				// envelope. Both are compared against the path nothing serves.
				if bytes.Equal(body, s.rootBody) || s.isFallback(status, hdr, body) {
					continue
				}
				sensitive := sensitiveKeyRe.Match(body)
				if !sensitive && !p.adminish {
					continue
				}
				sev := p.severity
				title := p.title
				if sensitive {
					sev = High
					title = "Data records are readable without a session (" + p.path + ")"
				}
				evidence := fmt.Sprintf("GET %s → 200, %d bytes", u, len(body))
				if sensitive {
					evidence += "; the body carries fields named in " + firstSensitiveField(body)
				}
				mu.Lock()
				found++
				s.add(Finding{
					Severity:   sev,
					Category:   CatAuthz,
					Title:      title,
					Evidence:   evidence,
					Impact:     "A route the app never links to is reachable by anyone who guesses its name. Force-browsing a few dozen common names is the first minute of a real attack.",
					Fix:        "Require authentication and an authorisation check on the route itself, not only on the link to it; answer 404 (not 403) to someone who should not know it exists.",
					Location:   Location{URL: u},
					Confidence: "confirmed",
					CWE:        p.cwe,
				})
				mu.Unlock()
			}
		}()
	}
	for _, p := range paths {
		if ctx.Err() != nil || s.spent() >= s.max {
			break
		}
		work <- p
	}
	close(work)
	wg.Wait()
	if found > 0 {
		s.note(fmt.Sprintf("exploit: %d forced-browsing path(s) answered with content", found))
	}
}

// forceBrowseWorkers is how many force-browsing probes run at once. It is small
// on purpose: this is a simulation against the operator's own app, and a burst of
// thirty parallel requests is a load test, not a check. Four is enough to make
// the scan feel instant without ever being the busiest client the app sees.
const forceBrowseWorkers = 4

// firstSensitiveField names one field for the evidence line, so the report
// shows what leaked without pasting the record.
func firstSensitiveField(body []byte) string {
	m := sensitiveKeyRe.FindSubmatch(body)
	if m == nil {
		return "sensitive data"
	}
	return `"` + string(m[1]) + `"`
}

// checkOpenAPI looks for a published API description and, if it finds one,
// reads a few of the operations it documents. A schema is a map of the app.
func (s *sim) checkOpenAPI(ctx context.Context) {
	candidates := []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs"}
	for _, p := range candidates {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		u := s.base.Scheme + "://" + s.base.Host + p
		status, _, body, err := s.probeGet(ctx, u, nil)
		if err != nil || status != http.StatusOK || !json.Valid(body) {
			continue
		}
		if !bytes.Contains(body, []byte(`"paths"`)) {
			continue
		}
		var doc struct {
			Paths map[string]map[string]any `json:"paths"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || len(doc.Paths) == 0 {
			continue
		}
		s.add(Finding{
			Severity:   Low,
			Category:   CatExposure,
			Title:      "API documentation is published",
			Evidence:   fmt.Sprintf("GET %s → 200, %d path(s) documented", u, len(doc.Paths)),
			Impact:     "The schema lists every route, parameter and response shape, which is the reconnaissance part of an attack done for free.",
			Fix:        "Serve the schema only in development, or require a key for it.",
			Location:   Location{URL: u},
			Confidence: "confirmed",
			CWE:        "CWE-200",
		})

		// A documented POST is a create route. Remember it only when the same
		// document also names a DELETE, because intrusive mode writes a record
		// only where it can remove it again.
		for p, ops := range doc.Paths {
			if _, ok := ops["post"]; !ok || strings.Contains(p, "{") {
				continue
			}
			if hasDeleteSibling(doc.Paths, p) {
				s.openapiPOST = append(s.openapiPOST, s.base.Scheme+"://"+s.base.Host+openAPIPath(p))
			}
		}

		// Read up to six documented GETs. They are the routes an attacker
		// would try first, and they were not in the bundle to discover.
		var paths []string
		for p, ops := range doc.Paths {
			if _, ok := ops["get"]; ok {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
		if len(paths) > 6 {
			paths = paths[:6]
		}
		for _, p := range paths {
			if ctx.Err() != nil || s.requests >= s.max {
				return
			}
			target := s.base.Scheme + "://" + s.base.Host + openAPIPath(p)
			status, _, body, err := s.probeGet(ctx, target, nil)
			if err != nil || status != http.StatusOK || !sensitiveKeyRe.Match(body) {
				continue
			}
			s.add(Finding{
				Severity:   High,
				Category:   CatAuthz,
				Title:      "Documented endpoint returns sensitive data without a session",
				Evidence:   fmt.Sprintf("GET %s → 200; body carries %s", target, firstSensitiveField(body)),
				Impact:     "The public schema and the data behind it are both open, so the whole collection is readable by a script.",
				Fix:        "Require authentication on the operation, then publish the schema only where a developer can reach it.",
				Location:   Location{URL: target},
				Confidence: "confirmed",
				CWE:        "CWE-284",
			})
			break
		}
		return
	}
}

// openAPIPath turns a documented template into a request path; a path
// parameter becomes 1, which is what an attacker tries first.
var openAPIParamRe = regexp.MustCompile(`\{[^}]+\}`)

func openAPIPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return openAPIParamRe.ReplaceAllString(p, "1")
}

// hasDeleteSibling reports whether a documented collection has a documented
// delete for one of its items.
func hasDeleteSibling(paths map[string]map[string]any, collection string) bool {
	prefix := strings.TrimRight(collection, "/") + "/"
	for p, ops := range paths {
		if !strings.HasPrefix(p, prefix) {
			continue
		}
		if _, ok := ops["delete"]; ok {
			return true
		}
	}
	return false
}

// checkGraphQL proves introspection: one POST that asks the server to describe
// itself.
func (s *sim) checkGraphQL(ctx context.Context) {
	var candidates []string
	for k := range s.endpoints {
		if strings.Contains(strings.ToLower(k), "graphql") || strings.HasSuffix(k, "/gql") {
			candidates = append(candidates, k)
		}
	}
	for _, p := range []string{"/graphql", "/api/graphql", "/gql"} {
		candidates = append(candidates, s.base.Scheme+"://"+s.base.Host+p)
	}
	sort.Strings(candidates)

	seen := map[string]bool{}
	for i, u := range candidates {
		if i >= 4 || ctx.Err() != nil || s.requests >= s.max {
			return
		}
		if seen[u] {
			continue
		}
		seen[u] = true
		status, _, body, err := s.probeGet(ctx, u, nil)
		if err != nil || status >= 500 {
			continue
		}
		// A GET can legitimately answer 400 ("missing query"); the POST below
		// is the proof.
		payload := []byte(`{"query":"{__schema{queryType{name} types{name}}}"}`)
		st, _, rb, err := s.postJSON(ctx, u, payload)
		if err != nil || st != http.StatusOK {
			continue
		}
		if bytes.Contains(rb, []byte(`"__schema"`)) || bytes.Contains(rb, []byte(`"queryType"`)) {
			s.add(Finding{
				Severity:   Medium,
				Category:   CatGraphQL,
				Title:      "GraphQL introspection is enabled",
				Evidence:   fmt.Sprintf("POST %s with {__schema{…}} → 200, the schema came back", u),
				Impact:     "Introspection lists every type, field and mutation, which turns an unknown API into a documented one for the attacker.",
				Fix:        "Disable introspection in production, and require authentication for the endpoint.",
				Location:   Location{URL: u},
				Confidence: "confirmed",
				CWE:        "CWE-200",
			})
			if status == http.StatusOK && !bytes.Equal(body, rb) {
				s.note("exploit: " + u + " also answers GET; a GraphiQL page is usually what that is")
			}
			return
		}
	}
}

// checkIDOR asks for the object next to one the app already returned. It only
// runs where the record itself is sensitive: enumerating a public catalogue is
// not a finding.
func (s *sim) checkIDOR(ctx context.Context) {
	docs := make([]jsonDoc, 0, len(s.samples))
	for _, d := range s.samples {
		docs = append(docs, d)
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].URL < docs[j].URL })

	checked := 0
	for _, d := range docs {
		if checked >= 3 || ctx.Err() != nil || s.requests >= s.max {
			return
		}
		if !identityKeyRe.Match(d.Body) {
			continue
		}
		idField, idVal, ok := recordID(d.Object)
		if !ok {
			continue
		}
		checked++

		targets := idorTargets(d.URL, idField, idVal)
		for _, t := range targets {
			if ctx.Err() != nil || s.requests >= s.max {
				return
			}
			status, _, body, err := s.probeGet(ctx, t, nil)
			if err != nil || status != http.StatusOK || bytes.Equal(body, d.Body) {
				continue
			}
			if !identityKeyRe.Match(body) {
				continue
			}
			// A record every caller may read is not an access-control finding,
			// even when it carries a phone number: if this exact record already
			// appeared in an anonymously readable list, the app chose to publish
			// it. The id is compared as a value, never as a digit somewhere in
			// the body (a timestamp contains every small number).
			if neighbour, _, ok := firstObject(body); ok && wasPublished(d, neighbour) {
				continue
			}
			s.add(Finding{
				Severity:   High,
				Category:   CatAuthz,
				Title:      "Object records are readable by id without a session",
				Evidence:   fmt.Sprintf("GET %s → 200 with another record; GET %s → 200 with %s", d.URL, t, firstSensitiveField(body)),
				Impact:     "Ids are predictable, so walking them from 1 returns the whole table. Changing one number is all a real attacker does after logging in once, or with no account at all.",
				Fix:        "Authorise every object read against the session (and tenant), not just against the id. Use unguessable ids as a second layer, never the only one.",
				Location:   Location{URL: t},
				Confidence: "confirmed",
				CWE:        "CWE-639",
			})
			break
		}
	}
}

// wasPublished reports whether the record a neighbour request returned was
// already part of the list the sampled endpoint served anonymously.
func wasPublished(sample jsonDoc, neighbour map[string]any) bool {
	field, value, ok := recordID(neighbour)
	if !ok {
		return false
	}
	if sample.IsArray {
		var list []map[string]any
		if json.Unmarshal(sample.Body, &list) == nil {
			for _, rec := range list {
				if f, v, ok := recordID(rec); ok && f == field && v == value {
					return true
				}
			}
		}
		return false
	}
	f, v, ok := recordID(sample.Object)
	return ok && f == field && v == value
}

// recordID finds the identifier of a record and its numeric value.
func recordID(obj map[string]any) (string, int64, bool) {
	for _, name := range []string{"id", "ID", "userId", "user_id", "accountId", "account_id", "orderId", "invoiceId", "customerId"} {
		if v, ok := obj[name]; ok {
			switch x := v.(type) {
			case float64:
				return name, int64(x), true
			case string:
				if n, err := strconv.ParseInt(x, 10, 64); err == nil {
					return name, n, true
				}
			}
		}
	}
	return "", 0, false
}

// idorTargets builds the neighbouring-object URLs for one record.
func idorTargets(endpoint, idField string, id int64) []string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil
	}
	next := id + 1
	if next == id {
		return nil
	}
	var out []string

	// REST style: the id is the last path segment.
	parts := strings.Split(strings.TrimRight(u.Path, "/"), "/")
	if len(parts) > 0 {
		if _, err := strconv.ParseInt(parts[len(parts)-1], 10, 64); err == nil && id > 0 {
			q := *u
			parts[len(parts)-1] = strconv.FormatInt(next, 10)
			q.Path = strings.Join(parts, "/")
			out = append(out, q.String())
		}
	}

	// Query style: the endpoint already names the id field.
	if q := u.Query(); q.Get(idField) != "" {
		nextQ := *u
		v := nextQ.Query()
		v.Set(idField, strconv.FormatInt(next, 10))
		nextQ.RawQuery = v.Encode()
		out = append(out, nextQ.String())
	}

	// If the record is a collection item, the sibling collection URL is the
	// path its own record would live under.
	if len(out) == 0 && id > 0 {
		base := strings.TrimRight(endpoint, "/")
		out = append(out, base+"/"+strconv.FormatInt(next, 10))
	}
	return out
}

// checkSSRF makes the target fetch a URL that only this machine answers. A hit
// on the listener is proof that the server follows a user-supplied address.
func (s *sim) checkSSRF(ctx context.Context) {
	if !privateHost(s.base.Hostname()) {
		s.note("exploit: SSRF callback skipped: the target is not on this machine, so a loopback listener could not be reached")
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.note("exploit: SSRF listener: " + err.Error())
		return
	}
	defer ln.Close()

	token := "snt" + randHex(6)
	port := ln.Addr().(*net.TCPAddr).Port
	hit := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1024)
		n, _ := conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
		hit <- string(buf[:n])
	}()

	callback := fmt.Sprintf("http://127.0.0.1:%d/%s", port, token)

	type candidate struct{ endpoint, param string }
	var cands []candidate
	for k, ps := range s.endpoints {
		for p := range ps {
			if isURLParam(p) {
				cands = append(cands, candidate{endpoint: k, param: p})
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].endpoint != cands[j].endpoint {
			return cands[i].endpoint < cands[j].endpoint
		}
		return cands[i].param < cands[j].param
	})
	// A real attacker also tries the name on a route that did not advertise it.
	if len(cands) == 0 {
		for _, k := range apiRoutes(s.endpoints, 2) {
			cands = append(cands, candidate{endpoint: k, param: "url"})
		}
	}
	if len(cands) > 6 {
		cands = cands[:6]
	}

	sent := 0
	for _, c := range cands {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		base, err := url.Parse(c.endpoint)
		if err != nil {
			continue
		}
		target := withParam(base, c.param, callback)
		if _, _, _, err := s.probeGet(ctx, target, nil); err != nil {
			continue
		}
		sent++
	}
	if sent == 0 {
		return
	}

	select {
	case req := <-hit:
		if !strings.Contains(req, token) {
			return
		}
		s.add(Finding{
			Severity:   High,
			Category:   CatSSRF,
			Title:      "Server follows a user-supplied URL (SSRF)",
			Evidence:   fmt.Sprintf("a parameter was set to %s and the server connected to our listener: %q", callback, clean(req, 120)),
			Impact:     "The server fetched an address the caller chose. On a cloud host that reaches instance metadata and internal services the public can never see.",
			Fix:        "Resolve the URL, allow only http(s) to an allow-list of hosts, refuse private and link-local addresses after resolution, and never follow redirects into one.",
			Location:   Location{URL: s.target.URL, Param: "url"},
			Confidence: "confirmed",
			CWE:        "CWE-918",
		})
	case <-time.After(1500 * time.Millisecond):
	}
}

// checkBlindSQLi compares the true and false halves of a boolean injection.
// Bodies must be stable first, and the payload itself is stripped: reflection
// alone must never read as injection.
func (s *sim) checkBlindSQLi(ctx context.Context) {
	type candidate struct{ endpoint, param string }
	var cands []candidate
	for k, ps := range s.endpoints {
		for p := range ps {
			if isRedirectParam(strings.ToLower(p)) || isFileParam(strings.ToLower(p)) {
				continue
			}
			cands = append(cands, candidate{endpoint: k, param: p})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].endpoint != cands[j].endpoint {
			return cands[i].endpoint < cands[j].endpoint
		}
		return cands[i].param < cands[j].param
	})
	if len(cands) > 3 {
		cands = cands[:3]
	}

	for _, c := range cands {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		base, err := url.Parse(c.endpoint)
		if err != nil {
			continue
		}
		// Two identical baselines: a page with a nonce cannot be compared.
		st1, _, b1, err := s.probeGet(ctx, c.endpoint, nil)
		if err != nil || st1 != http.StatusOK || sqlErrorRe.Match(b1) {
			continue
		}
		st2, _, b2, err := s.probeGet(ctx, c.endpoint, nil)
		if err != nil || st2 != http.StatusOK || !bytes.Equal(b1, b2) {
			continue
		}

		// Two spellings of true and two of false. A search box treats every
		// payload as free text and answers all four differently; SQL evaluates
		// them to the same two answers, which is the whole signal.
		truthy := []string{`vnt' AND '1'='1`, `vnt' AND '2'='2`}
		falsy := []string{`vnt' AND '1'='2`, `vnt' AND '2'='1`}
		var tb, fb [][]byte
		ok := true
		for _, payloads := range [][]string{truthy, falsy} {
			var bodies [][]byte
			for _, p := range payloads {
				st, _, b, err := s.probeGet(ctx, withParam(base, c.param, p), nil)
				if err != nil || st != http.StatusOK {
					ok = false
					break
				}
				bodies = append(bodies, b)
			}
			if !ok {
				break
			}
			if payloads[0] == truthy[0] {
				tb = bodies
			} else {
				fb = bodies
			}
		}
		if !ok || len(tb) != 2 || len(fb) != 2 {
			continue
		}
		strip := append(append([]string{}, truthy...), falsy...)
		if !sameBody(tb[0], tb[1], strip) || !sameBody(fb[0], fb[1], strip) {
			continue
		}
		if !diffBodies(tb[0], fb[0], strip...) {
			continue
		}
		if sqlErrorRe.Match(fb[0]) {
			continue // the error-based check already covers this
		}
		s.add(Finding{
			Severity:   High,
			Category:   CatInjection,
			Title:      "Boolean-based SQL injection (" + c.param + ")",
			Evidence:   fmt.Sprintf("GET %s replies like the '2'='2' variant, and %s like '2'='1'; the two answers differ (%d vs %d bytes) while each pair matches", withParam(base, c.param, truthy[0]), withParam(base, c.param, falsy[0]), len(tb[0]), len(fb[0])),
			Impact:     "The page changes with the truth of a condition the caller wrote, which is the channel blind SQL injection uses to read a table one bit at a time.",
			Fix:        "Bind the value as a query parameter. A prepared statement is the fix, not escaping.",
			Location:   Location{URL: c.endpoint, Param: c.param},
			Confidence: "likely",
			CWE:        "CWE-89",
		})
	}
}

// checkHostHeader sees whether the app trusts the Host it was given.
func (s *sim) checkHostHeader(ctx context.Context) {
	const evil = "vantage-probe.invalid"
	status, hdr, body, err := s.send(ctx, s.raw, http.MethodGet, s.target.URL, evil, nil, nil)
	if err == nil && status < 400 {
		if bytes.Contains(body, []byte(evil)) || strings.Contains(hdr.Get("Location"), evil) {
			s.add(Finding{
				Severity:   Medium,
				Category:   CatHost,
				Title:      "Application trusts the Host header",
				Evidence:   fmt.Sprintf("GET / with Host: %s → %d, the host is reflected in the response", evil, status),
				Impact:     "Links and redirects built from the request's Host can be pointed at an attacker's domain, which turns password-reset and invite mail into a delivery mechanism for phishing.",
				Fix:        "Build absolute URLs from a configured base URL, and reject a Host that is not on the allow-list.",
				Location:   Location{URL: s.target.URL},
				Confidence: "confirmed",
				CWE:        "CWE-644",
			})
			return
		}
	}
	if ctx.Err() != nil || s.requests >= s.max {
		return
	}
	status, hdr, body, err = s.probeGet(ctx, s.target.URL, map[string]string{"X-Forwarded-Host": evil})
	if err == nil && status < 400 && (bytes.Contains(body, []byte(evil)) || strings.Contains(hdr.Get("Location"), evil)) {
		s.add(Finding{
			Severity:   Medium,
			Category:   CatHost,
			Title:      "Application trusts X-Forwarded-Host",
			Evidence:   fmt.Sprintf("GET / with X-Forwarded-Host: %s → %d, the host is reflected in the response", evil, status),
			Impact:     "A proxy that forwards this header, or an app that reads it directly, lets the caller choose the domain in generated links.",
			Fix:        "Ignore X-Forwarded-Host unless the peer is a trusted proxy, and build URLs from configuration.",
			Location:   Location{URL: s.target.URL},
			Confidence: "confirmed",
			CWE:        "CWE-644",
		})
	}
}

// checkCRLF injects a header separator through a parameter and watches the
// response headers, where an injected header is proof.
func (s *sim) checkCRLF(ctx context.Context) {
	var cands []struct{ endpoint, param string }
	for k, ps := range s.endpoints {
		for p := range ps {
			cands = append(cands, struct{ endpoint, param string }{k, p})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].endpoint != cands[j].endpoint {
			return cands[i].endpoint < cands[j].endpoint
		}
		return cands[i].param < cands[j].param
	})
	if len(cands) > 2 {
		cands = cands[:2]
	}
	for _, c := range cands {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		base, err := url.Parse(c.endpoint)
		if err != nil {
			continue
		}
		status, hdr, _, err := s.probeGet(ctx, withParam(base, c.param, "vnt\r\nX-Vantage-Probe: 1"), nil)
		if err != nil {
			continue
		}
		if hdr.Get("X-Vantage-Probe") == "" {
			continue
		}
		s.add(Finding{
			Severity:   High,
			Category:   CatInjection,
			Title:      "CRLF injection sets a response header (" + c.param + ")",
			Evidence:   fmt.Sprintf("GET %s → %d, the response carries X-Vantage-Probe: %s", withParam(base, c.param, "vnt\\r\\nX-Vantage-Probe: 1"), status, hdr.Get("X-Vantage-Probe")),
			Impact:     "A value the caller controls reaches the response header block, which is how response splitting and cache poisoning start.",
			Fix:        "Reject CR and LF in values that reach a header, and encode output for the header context.",
			Location:   Location{URL: c.endpoint, Param: c.param},
			Confidence: "confirmed",
			CWE:        "CWE-113",
		})
		return
	}
}

// checkJWT reads any token the app issued, then tries the handful of signing
// secrets that show up in real deployments.
func (s *sim) checkJWT() {
	seen := map[string]bool{}
	var tokens []string
	add := func(t string) {
		if len(tokens) >= 3 || seen[t] {
			return
		}
		seen[t] = true
		tokens = append(tokens, t)
	}
	for _, v := range s.rootHeader.Values("Set-Cookie") {
		for _, m := range jwtRe.FindAllString(v, -1) {
			add(m)
		}
	}
	for _, d := range s.samples {
		for _, m := range jwtRe.FindAllString(string(d.Body), -1) {
			add(m)
		}
	}

	candidates := []string{"secret", "changeme", "change-me", "password", "jwt", "dev", "development", "supersecret", "sentinel", "test", "123456", "secretkey", "mysecret"}
	if s.base != nil {
		candidates = append([]string{s.base.Hostname()}, candidates...)
	}

	for _, tok := range tokens {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			continue
		}
		header, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			continue
		}
		var h struct {
			Alg string `json:"alg"`
		}
		if json.Unmarshal(header, &h) != nil {
			continue
		}
		switch strings.ToUpper(h.Alg) {
		case "NONE":
			s.add(Finding{
				Severity: Critical, Category: CatJWT, Title: "A token accepts the none algorithm",
				Evidence: "a JWT in the response declares alg: none", Impact: "A token that needs no signature is a token anyone can mint.",
				Fix: "Refuse alg none in the verifier and pin the algorithm the app issues.", Location: Location{URL: s.target.URL},
				Confidence: "confirmed", CWE: "CWE-347",
			})
			return
		case "HS256", "HS384", "HS512":
			signing := strings.Join(parts[:2], ".")
			for _, secret := range candidates {
				if jwtSigns(h.Alg, signing, parts[2], secret) {
					s.add(Finding{
						Severity: Critical, Category: CatJWT, Title: "JWT signing secret is guessable",
						Evidence:   fmt.Sprintf("a token signed %s verifies with the secret %q", h.Alg, secret),
						Impact:     "Anyone who guesses the secret signs their own token with any role or user id they like.",
						Fix:        "Rotate to a random 32-byte secret from the environment or a KMS, and reject tokens signed with the old one.",
						Location:   Location{URL: s.target.URL},
						Confidence: "confirmed", CWE: "CWE-798",
					})
					return
				}
			}
		}
	}
	if len(tokens) > 0 {
		s.note(fmt.Sprintf("exploit: %d JWT(s) read; none used alg none or a common secret", len(tokens)))
	}
}

// jwtSigns checks one guessed secret against a token's signature.
func jwtSigns(alg, signing, sig, secret string) bool {
	var mac []byte
	switch strings.ToUpper(alg) {
	case "HS256":
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(signing))
		mac = m.Sum(nil)
	case "HS384":
		m := hmac.New(sha512.New384, []byte(secret))
		m.Write([]byte(signing))
		mac = m.Sum(nil)
	case "HS512":
		m := hmac.New(sha512.New, []byte(secret))
		m.Write([]byte(signing))
		mac = m.Sum(nil)
	default:
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	return hmac.Equal(mac, got)
}

// checkCSRF reads the forms the crawl found: a state-changing form with no
// token field, on an app that sets cookies, is the classic case.
func (s *sim) checkCSRF() {
	cookies := (&http.Response{Header: s.rootHeader}).Cookies()
	if len(cookies) == 0 {
		return
	}
	allScoped := true
	for _, c := range cookies {
		if !hasSameSite(c) {
			allScoped = false
		}
	}
	if allScoped {
		s.note("exploit: CSRF check skipped: every cookie is SameSite-scoped")
		return
	}

	tokenRe := regexp.MustCompile(`(?i)(csrf|xsrf|authenticity|_token)`)
	reported := map[string]bool{}
	for page, body := range s.pageBodies {
		for _, m := range formRe.FindAllStringSubmatch(string(body), -1) {
			attrs, inner := m[1], m[2]
			method := "GET"
			if mm := methodRe.FindStringSubmatch(attrs); mm != nil {
				method = strings.ToUpper(mm[1])
			}
			if method != "POST" {
				continue
			}
			if tokenRe.MatchString(inner) {
				continue
			}
			action := page
			if a := actionRe.FindStringSubmatch(attrs); a != nil && a[1] != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			if reported[action] {
				continue
			}
			reported[action] = true
			s.add(Finding{
				Severity:   Low,
				Category:   CatCSRF,
				Title:      "State-changing form has no anti-CSRF token",
				Evidence:   fmt.Sprintf("form on %s posts to %s and carries no csrf/xsrf/authenticity field", page, action),
				Impact:     "A page on another site can submit this form in a visitor's browser. Without SameSite=Strict the session cookie travels with it.",
				Fix:        "Send a per-session token in a hidden field and require it server-side, and set SameSite=Lax or Strict on cookies.",
				Location:   Location{URL: action},
				Confidence: "likely",
				CWE:        "CWE-352",
			})
		}
	}
}

// privateHost reports whether a host is this machine or a private network, the
// only place a loopback callback can be observed.
func privateHost(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return privateIP(ip)
	}
	return false
}

var urlParamNames = map[string]bool{
	"url": true, "uri": true, "link": true, "href": true, "src": true, "source": true,
	"callback": true, "webhook": true, "image": true, "img": true, "fetch": true,
	"target": true, "dest": true, "destination": true, "endpoint": true, "proxy": true,
	"host": true, "domain": true, "site": true, "feed": true, "remote": true,
}

func isURLParam(p string) bool {
	p = strings.ToLower(strings.TrimSpace(p))
	return urlParamNames[p] || strings.HasSuffix(p, "url") || strings.HasSuffix(p, "_url") ||
		strings.HasSuffix(p, "uri") || strings.HasPrefix(p, "url_")
}

// sameBody compares two responses after the payload spellings are removed.
func sameBody(a, b []byte, payloads []string) bool {
	return !diffBodies(a, b, payloads...)
}

// diffBodies reports whether two responses differ in a way a payload alone does
// not explain. The payload literals are removed first, so a reflected value
// cannot manufacture a finding.
func diffBodies(a, b []byte, payloads ...string) bool {
	na, nb := string(a), string(b)
	for _, p := range payloads {
		na = strings.ReplaceAll(na, p, "")
		nb = strings.ReplaceAll(nb, p, "")
	}
	na = strings.Join(strings.Fields(na), " ")
	nb = strings.Join(strings.Fields(nb), " ")
	if na == nb {
		return false
	}
	d := len(na) - len(nb)
	if d < 0 {
		d = -d
	}
	if d > 16 {
		return true
	}
	// Short responses ("17 results" vs "no results") differ by only a few
	// bytes, yet mean everything. Two stable baselines already ruled out a
	// nonce, so one body not being part of the other is a real difference.
	short, long := na, nb
	if len(short) > len(long) {
		short, long = long, short
	}
	return len(short) > 40 && !strings.Contains(long, short)
}

// The exploitation leads.
//
// deep() was one call in the pipeline and one lead in the queue, which made it
// two things at once: the setup every exploitation check needs (the catch-all
// signature, the sampled API documents) and the checks themselves. Split this
// way, each check owns a lead, a budget line and a result, so the report can say
// which hypothesis came back empty instead of crediting a batch.

// leadPrepare is the shared setup the exploitation checks read: what the app
// answers to a path it has never seen, and what its API documents say.
func (s *sim) leadPrepare(ctx context.Context) {
	if s.base == nil {
		return
	}
	if s.fallbackBody == nil && len(s.pageBodies) > 0 {
		s.probeFallback(ctx)
	}
	if len(s.samples) == 0 {
		s.sampleAPIs(ctx)
	}
}

func (s *sim) leadForcedBrowsing(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	if s.fallbackBody == nil {
		s.probeFallback(ctx)
	}
	s.checkForcedBrowsing(ctx)
}

func (s *sim) leadObjectEnumeration(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkIDOR(ctx)
}

func (s *sim) leadSSRF(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkSSRF(ctx)
}

func (s *sim) leadBlindSQL(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkBlindSQLi(ctx)
}

func (s *sim) leadHostHeader(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkHostHeader(ctx)
}

func (s *sim) leadCRLF(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkCRLF(ctx)
}

func (s *sim) leadJWT(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkJWT()
}

func (s *sim) leadGraphQL(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkGraphQL(ctx)
}

func (s *sim) leadCSRF(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkCSRF()
}

func (s *sim) leadOpenAPI(ctx context.Context) {
	s.leadPrepare(ctx)
	if s.base == nil {
		return
	}
	s.checkOpenAPI(ctx)
}
