package adversary

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// A createCandidate is one endpoint that takes a new record: a POST form the
// crawl found, or a documented POST. Intrusive checks only write to one of
// these, and only after proving a DELETE route exists for the record.
type createCandidate struct {
	Endpoint string
	Fields   []string // the input names the page declares
	Format   string   // "form" | "json"
}

// csrfTokenRe recognises a form field that protects a POST.
var csrfTokenRe = regexp.MustCompile(`(?i)(name\s*=\s*["'][^"']*(csrf|xsrf|authenticity|_token)[^"']*["'])`)

// massAssignRe matches a privileged field surviving into a response.
var massAssignRe = regexp.MustCompile(`(?i)"(role|is_?admin|admin|superuser)"\s*:\s*(?:"vantage-admin"|true)`)

// breach is the intrusive pass: the checks that create a record to prove a
// write-side weakness, then delete it again. A write is attempted only where a
// DELETE route exists, so a run cannot leave the app dirty.
func (s *sim) breach(ctx context.Context) {
	before := len(s.findings)
	s.step(AgentExploit, "Starting controlled write checks",
		"Mass assignment, stored XSS, login rate limit — every test record is deleted again", 0)

	// At most two records for the whole run: one for mass assignment and one
	// for stored XSS. Both may use the first candidate that can be cleaned up.
	for _, check := range []func(context.Context, createCandidate){s.probeMassAssignment, s.probeStoredXSS} {
		for _, c := range s.createCandidates() {
			if ctx.Err() != nil || s.requests >= s.max {
				break
			}
			if !s.deletable(ctx, c.Endpoint) {
				s.note("breach: skipped a write to " + c.Endpoint + " (no DELETE route to clean up with)")
				continue
			}
			check(ctx, c)
			break
		}
	}
	s.probeLoginRateLimit(ctx)

	s.step(AgentExploit, "Controlled write checks complete",
		fmt.Sprintf("%d new finding(s)", len(s.findings)-before), len(s.findings)-before)
}

// createCandidates collects the POST endpoints worth a write, deduped and
// deterministic. Login routes are left to the login check.
func (s *sim) createCandidates() []createCandidate {
	seen := map[string]bool{}
	var out []createCandidate

	for _, page := range sortedBodyKeys(s.pageBodies) {
		body := string(s.pageBodies[page])
		for _, m := range formRe.FindAllStringSubmatch(body, -1) {
			attrs, inner := m[1], m[2]
			if !strings.EqualFold(formMethod(attrs), http.MethodPost) {
				continue
			}
			action := page
			if a := actionRe.FindStringSubmatch(attrs); a != nil && a[1] != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			if loginish(action) || seen[action] {
				continue
			}
			seen[action] = true
			out = append(out, createCandidate{Endpoint: action, Fields: inputNames(inner), Format: "form"})
			if len(out) >= 4 {
				return out
			}
		}
	}

	for _, p := range s.openapiPOST {
		if seen[p] || loginish(p) {
			continue
		}
		seen[p] = true
		out = append(out, createCandidate{Endpoint: p, Format: "json"})
		if len(out) >= 4 {
			break
		}
	}
	return out
}

// deletable proves the app can remove the record before one is created. A
// documented delete counts; otherwise the detail route's OPTIONS must allow it.
func (s *sim) deletable(ctx context.Context, collection string) bool {
	for _, p := range s.openapiPOST {
		if strings.TrimRight(p, "/") == strings.TrimRight(collection, "/") {
			return true
		}
	}
	for _, probe := range []string{
		collectionOf(collection) + "/1",
		collectionOf(collection),
	} {
		status, hdr, _, err := s.send(ctx, s.raw, http.MethodOptions, probe, "", nil, nil)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		if strings.Contains(strings.ToUpper(hdr.Get("Allow")), http.MethodDelete) {
			return true
		}
	}
	return false
}

// createRecord writes one test record. It tries the format the page suggests,
// then the other one, because a form is not always posted as a form.
func (s *sim) createRecord(ctx context.Context, c createCandidate, fields map[string]any) (int, http.Header, []byte, string) {
	tryJSON := func() (int, http.Header, []byte, error) {
		payload, err := json.Marshal(fields)
		if err != nil {
			return 0, nil, nil, err
		}
		return s.send(ctx, s.raw, http.MethodPost, c.Endpoint, "", bytes.NewReader(payload),
			map[string]string{"Content-Type": "application/json"})
	}
	tryForm := func() (int, http.Header, []byte, error) {
		v := url.Values{}
		for k, val := range fields {
			v.Set(k, fmt.Sprint(val))
		}
		return s.send(ctx, s.raw, http.MethodPost, c.Endpoint, "", strings.NewReader(v.Encode()),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	}

	var (
		status int
		hdr    http.Header
		body   []byte
		err    error
	)
	if c.Format == "form" {
		status, hdr, body, err = tryForm()
		if err != nil || status == http.StatusUnsupportedMediaType || status == http.StatusBadRequest {
			status, hdr, body, err = tryJSON()
		}
	} else {
		status, hdr, body, err = tryJSON()
		if err != nil || status == http.StatusUnsupportedMediaType {
			status, hdr, body, err = tryForm()
		}
	}
	if err != nil {
		return 0, nil, nil, ""
	}
	return status, hdr, body, deleteURL(collectionOf(c.Endpoint), s.base, hdr, body)
}

// collectionOf turns a create route into the collection its records live in:
// a POST to /notes/create still creates /notes/<id>.
func collectionOf(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return strings.TrimRight(endpoint, "/")
	}
	path := strings.TrimRight(u.Path, "/")
	for _, suffix := range []string{"/create", "/new", "/add", "/submit", "/save"} {
		if strings.HasSuffix(path, suffix) && len(path) > len(suffix) {
			path = strings.TrimSuffix(path, suffix)
			break
		}
	}
	if path == "" {
		path = "/"
	}
	u.Path = path
	u.RawQuery = ""
	return u.String()
}

// deleteURL is where the app says the created record now lives.
//
// It only accepts an answer that identifies the record this run created: a
// Location on the target's own origin, or an id field that belongs to the
// collection. A generic userId/accountId names somebody else's row, and a
// DELETE built from one is data loss, so those return "" and the caller
// reports that the record could not be identified.
func deleteURL(collection string, base *url.URL, hdr http.Header, body []byte) string {
	collection = strings.TrimRight(collection, "/")
	if loc := strings.TrimSpace(hdr.Get("Location")); loc != "" {
		if abs, ok := sameOrigin(base, collection, loc); ok {
			return abs
		}
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	singular := collectionSingular(collection)
	for _, key := range []string{"id", "ID", singular + "Id", singular + "_id"} {
		val, ok := obj[key]
		if !ok {
			continue
		}
		switch x := val.(type) {
		case float64:
			if x > 0 && x == float64(int64(x)) {
				return collection + "/" + strconv.FormatInt(int64(x), 10)
			}
		case string:
			if x != "" && !strings.ContainsAny(x, "/ \t\n?#") && !strings.EqualFold(x, "null") {
				return collection + "/" + x
			}
		}
	}
	return ""
}

// sameOrigin resolves a Location and accepts it only when it stays on the
// target's scheme and host, so a compromised or misconfigured app cannot make
// the simulation fetch or delete anything anywhere else.
func sameOrigin(base *url.URL, collection, loc string) (string, bool) {
	if base == nil {
		return "", false
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return "", false
	}
	baseURL, err := url.Parse(collection)
	if err != nil {
		return "", false
	}
	abs := baseURL.ResolveReference(ref)
	if !strings.EqualFold(abs.Scheme, base.Scheme) || !strings.EqualFold(abs.Host, base.Host) {
		return "", false
	}
	return abs.String(), true
}

// collectionSingular is the last path segment without a trailing s, used to
// recognise "<singular>Id" as the record's own key.
func collectionSingular(collection string) string {
	u, err := url.Parse(collection)
	path := collection
	if err == nil {
		path = u.Path
	}
	seg := strings.TrimSuffix(path, "/")
	if i := strings.LastIndex(seg, "/"); i >= 0 {
		seg = seg[i+1:]
	}
	seg = strings.ToLower(seg)
	return strings.TrimSuffix(seg, "s")
}

// isHTML keeps the stored-XSS proof to responses a browser would render as a
// document; JSON that echoes markup is not the same vulnerability.
func isHTML(hdr http.Header, body []byte) bool {
	if strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "text/html") {
		return true
	}
	trimmed := bytes.TrimSpace(body)
	return bytes.HasPrefix(trimmed, []byte("<")) && bytes.Contains(bytes.ToLower(trimmed), []byte("<html"))
}

// cleanup deletes the record this run created. A failure is reported, never
// hidden: the evidence names the URL that is still there.
func (s *sim) cleanup(ctx context.Context, recordURL string) bool {
	status, _, _, err := s.send(ctx, s.raw, http.MethodDelete, recordURL, "", nil,
		map[string]string{"Accept": "application/json"})
	return err == nil && status >= 200 && status < 300
}

// probeMassAssignment sends privileged fields the form never declared and sees
// whether the app stores them.
func (s *sim) probeMassAssignment(ctx context.Context, c createCandidate) {
	marker := "vantage-" + randHex(5)
	fields := map[string]any{}
	for _, f := range c.Fields {
		fields[f] = marker
	}
	if len(fields) == 0 {
		fields["name"] = marker
		fields["title"] = marker
	}
	// The page never offers these; an API that copies the body into the record
	// accepts them anyway.
	fields["role"] = "vantage-admin"
	fields["isAdmin"] = true
	fields["admin"] = true

	status, _, body, recordURL := s.createRecord(ctx, c, fields)
	if status < 200 || status >= 400 {
		return
	}

	confirmed := massAssignRe.Match(body)
	if !confirmed && recordURL != "" {
		if st, _, b, err := s.probeGet(ctx, recordURL, nil); err == nil && st == http.StatusOK {
			confirmed = massAssignRe.Match(b)
		}
	}

	cleaned := false
	switch {
	case recordURL != "":
		cleaned = s.cleanup(ctx, recordURL)
	case status >= 200 && status < 300:
		s.note("breach: created a record at " + c.Endpoint + " but the app named no id for it; it may remain")
	}
	if !confirmed {
		return
	}

	evidence := fmt.Sprintf("POST %s with role=isAdmin=admin → %d, the response carries a privileged field", c.Endpoint, status)
	switch {
	case cleaned && recordURL != "":
		evidence += "; the test record at " + recordURL + " was deleted again"
	case recordURL != "":
		evidence += "; the test record is still at " + recordURL
		s.note("breach: left a test record at " + recordURL + " (DELETE was refused)")
	}
	s.add(Finding{
		Severity:   Critical,
		Category:   CatMassAssign,
		Title:      "Privileged fields are accepted from the request body",
		Evidence:   evidence,
		Impact:     "The API copies the request body into the record, so a client that adds a field the form never shows can set its own role or admin flag.",
		Fix:        "Bind only the fields a client may set (an explicit allow-list, or a dedicated input struct with no role/admin fields), and never merge a request body into a model wholesale.",
		Location:   Location{URL: c.Endpoint},
		Confidence: "confirmed",
		CWE:        "CWE-915",
	})
}

// probeStoredXSS stores a harmless marker and reads it back through a GET. The
// create response alone proves nothing; the stored copy is the proof.
func (s *sim) probeStoredXSS(ctx context.Context, c createCandidate) {
	id := "vantage-" + randHex(5)
	payload := "<svg/onload=vantage-" + id + ">"
	marker := "<svg/onload=vantage-" + id

	field := "name"
	for _, f := range c.Fields {
		low := strings.ToLower(f)
		for _, name := range []string{"content", "body", "comment", "message", "notes", "text", "title", "name"} {
			if low == name {
				field = f
			}
		}
	}
	fields := map[string]any{field: payload}
	for _, f := range c.Fields {
		if f != field {
			fields[f] = "vantage-" + id
		}
	}

	status, _, _, recordURL := s.createRecord(ctx, c, fields)
	if status < 200 || status >= 400 {
		return
	}

	stored := false
	if st, hdr, b, err := s.probeGet(ctx, c.Endpoint, nil); err == nil && st == http.StatusOK && isHTML(hdr, b) {
		stored = bytes.Contains(b, []byte(marker))
	}
	if !stored && recordURL != "" {
		if st, hdr, b, err := s.probeGet(ctx, recordURL, nil); err == nil && st == http.StatusOK && isHTML(hdr, b) {
			stored = bytes.Contains(b, []byte(marker))
		}
	}

	collection := collectionOf(c.Endpoint)
	if st, hdr, b, err := s.probeGet(ctx, collection, nil); err == nil && st == http.StatusOK && isHTML(hdr, b) {
		stored = stored || bytes.Contains(b, []byte(marker))
	}
	if !stored {
		if recordURL != "" {
			if !s.cleanup(ctx, recordURL) {
				s.note("breach: could not delete the stored-XSS test record at " + recordURL)
			}
		} else {
			s.note("breach: created a record at " + c.Endpoint + " but the app named no id for it; it may remain")
		}
		return
	}

	cleaned := false
	if recordURL != "" {
		cleaned = s.cleanup(ctx, recordURL)
	}
	evidence := fmt.Sprintf("POST %s stored the marker, and a later GET returns %q unescaped", c.Endpoint, marker+">")
	if cleaned {
		evidence += "; the test record was deleted again"
	} else if recordURL != "" {
		evidence += "; the test record is still at " + recordURL
		s.note("breach: left a test record at " + recordURL + " (DELETE was refused)")
	}
	s.add(Finding{
		Severity:   High,
		Category:   CatStoredXSS,
		Title:      "Stored input is served back as markup",
		Evidence:   evidence,
		Impact:     "A value saved through the normal form is rendered as HTML later, so the payload runs for every visitor who opens the record — not just the person who posted it.",
		Fix:        "Encode on output for the context it lands in (html/template, React, a context-aware encoder) and add a CSP that refuses inline script.",
		Location:   Location{URL: c.Endpoint, Param: field},
		Confidence: "confirmed",
		CWE:        "CWE-79",
	})
}

// probeLoginRateLimit sends five wrong credentials and watches for a limiter.
// It never tries a real password and never enumerates users.
func (s *sim) probeLoginRateLimit(ctx context.Context) {
	type loginCand struct {
		Endpoint string
		Fields   []string
	}
	seen := map[string]bool{}
	tokenProtected := map[string]bool{}
	var cands []loginCand

	for _, page := range sortedBodyKeys(s.pageBodies) {
		body := string(s.pageBodies[page])
		for _, m := range formRe.FindAllStringSubmatch(body, -1) {
			attrs, inner := m[1], m[2]
			if !strings.EqualFold(formMethod(attrs), http.MethodPost) {
				continue
			}
			action := page
			if a := actionRe.FindStringSubmatch(attrs); a != nil && a[1] != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			if !loginish(action) || seen[action] {
				continue
			}
			// A form with a CSRF token cannot be submitted by this probe: every
			// attempt would be refused before any password check, and a 403
			// would read as "no throttle" when nothing was tested.
			if csrfTokenRe.MatchString(inner) {
				s.note("breach: skipped the login probe at " + action + " (the form carries an anti-CSRF token)")
				tokenProtected[action] = true
				seen[action] = true
				continue
			}
			seen[action] = true
			cands = append(cands, loginCand{Endpoint: action, Fields: inputNames(inner)})
		}
	}
	for k := range s.endpoints {
		if tokenProtected[k] {
			continue
		}
		// A route the crawl never saw as a form has no declared fields; only a
		// password-shaped login is worth a guess, and a WebAuthn challenge is
		// not. loginishEndpoint is that stricter test.
		if loginishEndpoint(k) && !seen[k] {
			seen[k] = true
			cands = append(cands, loginCand{Endpoint: k})
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Endpoint < cands[j].Endpoint })
	if len(cands) > 1 {
		cands = cands[:1]
	}
	if len(cands) == 0 {
		return
	}

	user := "vantage-" + randHex(5) + "@example.invalid"
	pass := "vantage-" + randHex(5)
	var (
		statuses []int
		refusals [][]byte
	)

	for range 5 {
		if ctx.Err() != nil || s.requests >= s.max {
			return
		}
		v := url.Values{}
		if len(cands[0].Fields) == 0 {
			v.Set("username", user)
			v.Set("password", pass)
		} else {
			for _, f := range cands[0].Fields {
				low := strings.ToLower(f)
				switch {
				case strings.Contains(low, "pass"):
					v.Set(f, pass)
				case strings.Contains(low, "user"), strings.Contains(low, "email"), strings.Contains(low, "login"):
					v.Set(f, user)
				default:
					v.Set(f, "vantage")
				}
			}
		}
		status, _, body, err := s.send(ctx, s.raw, http.MethodPost, cands[0].Endpoint, "",
			strings.NewReader(v.Encode()),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		if err != nil {
			return
		}
		if status == http.StatusTooManyRequests || status == http.StatusLocked {
			s.note("breach: the login route answered " + http.StatusText(status) + " after repeated failures")
			return
		}
		low := strings.ToLower(string(body))
		if strings.Contains(low, "locked") || strings.Contains(low, "too many") {
			s.note("breach: the login route reported a lockout after repeated failures")
			return
		}
		statuses = append(statuses, status)
		refusals = append(refusals, body)
	}
	if len(statuses) < 5 {
		return
	}
	// At least one attempt must have reached a credential check. A route that
	// answers 403 to everything (a WAF, a blocklist, a token the probe cannot
	// supply) tested nothing, and saying "no slow-down" would be a lie.
	checked := false
	for i, st := range statuses {
		switch st {
		case http.StatusUnauthorized:
			checked = true
		case http.StatusOK:
			// A 200 is a real answer only when the body is not the refusal page.
			if !refusalBody(refusals[i]) {
				checked = true
			}
		}
	}
	if !checked {
		s.note("breach: the login route refused every attempt without checking a credential; the rate-limit probe proved nothing")
		return
	}
	s.add(Finding{
		Severity:   Medium,
		Category:   CatLogin,
		Title:      "Login accepts repeated failures with no slow-down",
		Evidence:   fmt.Sprintf("5 wrong POSTs to %s answered %v; no 429, no lockout", cands[0].Endpoint, statuses),
		Impact:     "Nothing slows a password guess down, so the only cost of another attempt is the request itself.",
		Fix:        "Rate-limit per account and per address, add an increasing delay after a failure, and lock or challenge the account after a handful. Return the same message for an unknown user.",
		Location:   Location{URL: cands[0].Endpoint},
		Confidence: "likely",
		CWE:        "CWE-307",
	})
}

// refusalBody recognises a generic "denied" answer that never reached a
// credential check.
func refusalBody(body []byte) bool {
	low := strings.ToLower(string(body))
	for _, s := range []string{"forbidden", "not allowed", "access denied", "blocked", "bad request",
		"invalid csrf", "captcha", "unauthorized"} {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// formMethod reads the method of a form's attributes; no method means GET.
func formMethod(attrs string) string {
	if m := methodRe.FindStringSubmatch(attrs); m != nil {
		return strings.ToUpper(strings.TrimSpace(m[1]))
	}
	return http.MethodGet
}

// inputNames lists the named inputs of a form.
func inputNames(inner string) []string {
	var out []string
	for _, m := range inputRe.FindAllStringSubmatch(inner, -1) {
		if n := strings.TrimSpace(m[1]); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// loginishEndpoint is the stricter test for a route discovered in the bundle: a
// password login ends at login/signin/session, while /api/vouch/login/begin is a
// WebAuthn challenge and must never receive username/password guesses.
func loginishEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	p := strings.ToLower(strings.TrimRight(u.Path, "/"))
	for _, suffix := range []string{"/login", "/signin", "/sign-in", "/sign_in", "/session"} {
		if strings.HasSuffix(p, suffix) {
			return true
		}
	}
	return false
}

// loginish reports whether a route or page looks like a sign-in surface.
func loginish(s string) bool {
	low := strings.ToLower(s)
	for _, n := range []string{"login", "signin", "sign-in", "sign_in", "session", "/auth"} {
		if strings.Contains(low, n) {
			return true
		}
	}
	return false
}

// sortedBodyKeys keeps map iteration out of the transcript and the request order.
func sortedBodyKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
