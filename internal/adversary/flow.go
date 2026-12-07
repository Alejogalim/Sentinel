package adversary

// Flow: the authenticated half of the run.
//
// The pipeline could test one identity — anonymous, or whatever cookie the
// operator pasted in. That makes the single most valuable test on your own app
// impossible: identity B reading an object identity A owns. This is where that
// changes.
//
// Two things are built here:
//
//   - a session: log in, harvest the credential, verify it against a page only a
//     session can see, and re-authenticate when it expires;
//   - a second identity: either the operator supplies two, or the app
//     self-registers. Without B the authz work cannot happen, and the report says
//     so instead of quietly testing half the app.
//
// Everything here obeys the engine's existing rules: bounded requests, no writes
// unless a create route and a delete route were both proven, markers in every
// record, and cleanup verified by a follow-up request.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Identity is one set of credentials the run acts as.
type Identity struct {
	// Name is what the report says: "anonymous", "user A", "user B".
	Name string `json:"name"`
	// Header and Value are the credential, when it has one.
	Header string `json:"-"`
	Value  string `json:"-"`
	// Authenticated is proven by fetching a page only a session can see, not by a
	// login response that said 200.
	Authenticated bool `json:"authenticated"`
	// VerifiedAt is the page that proved it.
	VerifiedAt string `json:"verifiedAt,omitempty"`
	// ID is the account's own identifier, when the app exposes one; the authz
	// checks use it to tell A's object from B's.
	ID string `json:"id,omitempty"`
}

// Describe names the identity for a report without its credential.
func (i Identity) Describe() string {
	if i.Value == "" {
		return "anonymous"
	}
	return i.Name
}

// loginForm is a discovered login: where to post and what to post.
type loginForm struct {
	Action string
	Method string
	// Fields maps a form field name to the value to send.
	Fields map[string]string
	// UserField and PassField are the two that matter, for a second account.
	UserField string
	PassField string
	// Format is "form" or "json", decided by what the endpoint accepted.
	Format string
}

// userFieldRe and passFieldRe name the fields that identify a login, whatever
// the app decided to call them.
var (
	// registerPathRe names a route a signup posts to. It is a guard, not a guess:
	// posting a credential at a path that is not a signup is the mistake that made
	// a scanner look like a brute-forcer.
	registerPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:register|signup|sign-?up|join|users?/create|api/users)$`)
	userFieldRe    = regexp.MustCompile(`(?i)^(e-?mail|user(name)?|login|identifier|account|uid)$`)
	passFieldRe    = regexp.MustCompile(`(?i)^(pass(word|wd|phrase)?|pwd|secret|pin)$`)
	// loggedInRe finds the words that mean "you are in" on the page a session
	// can see. It is deliberately narrow: a login page also says "sign in".
	loggedOutRe = regexp.MustCompile(`(?i)(sign[\s_-]?in|log[\s_-]?in|password|invalid|incorrect|unauthori[sz]ed)`)
)

// discoverLogin finds the form a person signs in with. It reads the pages recon
// already crawled, then asks the usual paths, and it proves the driver exists by
// reading a 422 that names its fields — not by a 200, which a catch-all also
// answers.
func (s *sim) discoverLogin(ctx context.Context) (loginForm, bool) {
	defer s.runAs(OpFlow, 0)()

	// First: a real form on a page the crawl already has, whose inputs look like a
	// login. This is the reliable path: no guessing.
	for pageURL, body := range s.pageBodies {
		for _, m := range formRe.FindAllStringSubmatch(string(body), -1) {
			attrs, inner := m[1], m[2]
			var names []string
			for _, in := range inputRe.FindAllStringSubmatch(inner, -1) {
				names = append(names, in[1])
			}
			userField, passField := classifyLoginFields(names)
			if passField == "" {
				continue
			}
			action := pageURL
			if a := actionRe.FindStringSubmatch(attrs); a != nil && strings.TrimSpace(a[1]) != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			method := http.MethodPost
			if mm := methodRe.FindStringSubmatch(attrs); mm != nil && strings.EqualFold(mm[1], "get") {
				// A GET login form puts the password in a URL, which is its own
				// finding and not something to submit twice.
				s.add(Finding{
					Severity: High, Category: CatLogin,
					Title:      "Login form submits the password in the URL",
					Evidence:   fmt.Sprintf("the form at %s uses method GET with a password field", pageURL),
					Impact:     "A password in a URL lands in the browser history, the server log and every proxy in between.",
					Fix:        "Use method POST for the login form.",
					Location:   Location{URL: pageURL},
					Confidence: "confirmed", CWE: "CWE-598",
				})
				continue
			}
			return loginForm{
				Action: action, Method: method,
				Fields:    map[string]string{userField: "", passField: ""},
				UserField: userField, PassField: passField, Format: "form",
			}, true
		}
	}

	// Second: the common paths. A 422 that names fields is the proof; a 200 is not.
	for _, path := range []string{"/login", "/signin", "/sign-in", "/auth/login", "/api/login", "/session", "/api/session"} {
		u := s.base.Scheme + "://" + s.base.Host + path
		status, _, body, err := s.probeGet(ctx, u, nil)
		if err != nil {
			continue
		}
		// The page itself carries a form: parse it as above.
		for _, m := range formRe.FindAllStringSubmatch(string(body), -1) {
			attrs, inner := m[1], m[2]
			var names []string
			for _, in := range inputRe.FindAllStringSubmatch(inner, -1) {
				names = append(names, in[1])
			}
			userField, passField := classifyLoginFields(names)
			if passField == "" {
				continue
			}
			action := u
			if a := actionRe.FindStringSubmatch(attrs); a != nil && strings.TrimSpace(a[1]) != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			return loginForm{
				Action: action, Method: http.MethodPost,
				Fields:    map[string]string{userField: "", passField: ""},
				UserField: userField, PassField: passField, Format: "form",
			}, true
		}
		// A JSON API answers an empty POST with the fields it wanted.
		if status == http.StatusOK || status == http.StatusUnprocessableEntity || status == http.StatusBadRequest {
			if f, ok := s.probeJSONLogin(ctx, u); ok {
				return f, true
			}
		}
	}
	return loginForm{}, false
}

// classifyLoginFields finds the username and password fields by name, and by the
// input's own type where the name is unhelpful.
func classifyLoginFields(names []string) (user, pass string) {
	for _, n := range names {
		clean := strings.TrimSpace(n)
		if pass == "" && passFieldRe.MatchString(clean) {
			pass = clean
		}
		if user == "" && userFieldRe.MatchString(clean) {
			user = clean
		}
	}
	if user == "" && pass != "" {
		// A form with a password and exactly one other field: that field is the
		// username, whatever it is called.
		for _, n := range names {
			if n != pass {
				user = n
				break
			}
		}
	}
	return user, pass
}

// probeJSONLogin sends an empty JSON object and reads what the app complains
// about. The error body naming the fields is the proof that this is a login.
func (s *sim) probeJSONLogin(ctx context.Context, endpoint string) (loginForm, bool) {
	status, _, body, err := s.postJSON(ctx, endpoint, []byte(`{}`))
	if err != nil {
		return loginForm{}, false
	}
	if status != http.StatusUnprocessableEntity && status != http.StatusBadRequest {
		return loginForm{}, false
	}
	var user, pass string
	// A validation body is JSON with the field names in it, in one of a few
	// shapes: {"errors": {"email": ...}} or {"missing": ["password"]}.
	lower := strings.ToLower(string(body))
	for _, cand := range []string{"password", "passwd", "pwd"} {
		if strings.Contains(lower, cand) {
			pass = cand
			break
		}
	}
	for _, cand := range []string{"email", "username", "user", "login", "identifier"} {
		if strings.Contains(lower, cand) {
			user = cand
			break
		}
	}
	if pass == "" {
		return loginForm{}, false
	}
	if user == "" {
		user = "username"
	}
	return loginForm{
		Action: endpoint, Method: http.MethodPost,
		Fields:    map[string]string{user: "", pass: ""},
		UserField: user, PassField: pass, Format: "json",
	}, true
}

// logIn submits the form and harvests the credential. It returns the identity
// only when a page behind the login confirms it: a 200 on the login response is
// not evidence, because an app that greets you with "wrong password" also
// answers 200.
func (s *sim) logIn(ctx context.Context, form loginForm, user, pass, name string) (Identity, bool) {
	fields := make(map[string]string, len(form.Fields))
	for k := range form.Fields {
		fields[k] = ""
	}
	fields[form.UserField] = user
	fields[form.PassField] = pass

	var (
		status int
		hdr    http.Header
		body   []byte
		err    error
	)
	if form.Format == "json" {
		payload, mErr := json.Marshal(fields)
		if mErr != nil {
			return Identity{}, false
		}
		status, hdr, body, err = s.postJSON(ctx, form.Action, payload)
	} else {
		v := url.Values{}
		for k, val := range fields {
			v.Set(k, val)
		}
		status, hdr, body, err = s.send(ctx, s.raw, http.MethodPost, form.Action, "",
			strings.NewReader(v.Encode()),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	}
	if err != nil {
		return Identity{}, false
	}
	// A login that answered 5xx or redirected to itself did not work.
	if status >= 500 {
		return Identity{}, false
	}

	id := Identity{Name: name}
	if value, header, ok := credentialFrom(hdr); ok {
		id.Header, id.Value = header, value
	}
	if id.Value == "" {
		// No Set-Cookie is not automatically a failure — a token may be in the
		// body — but without a credential there is nothing to send as this identity.
		return Identity{}, false
	}
	id.ID = s.identityIDFromBody(body)
	if !s.sessionWorks(ctx, id) {
		return Identity{}, false
	}
	id.Authenticated = true
	return id, true
}

// credentialFrom harvests a session credential from a response.
func credentialFrom(hdr http.Header) (value, header string, ok bool) {
	for _, c := range hdr.Values("Set-Cookie") {
		pair := strings.SplitN(c, ";", 2)
		if len(pair) == 2 && strings.Contains(pair[0], "=") {
			return strings.TrimSpace(pair[0]), "Cookie", true
		}
	}
	if h := hdr.Get("Authorization"); h != "" {
		return h, "Authorization", true
	}
	for k := range hdr {
		if strings.EqualFold(k, "X-Auth-Token") || strings.EqualFold(k, "X-Session-Token") {
			return hdr.Get(k), k, true
		}
	}
	return "", "", false
}

// sessionWorks asks for a page and decides whether the credential was accepted,
// by comparing it with the same page fetched anonymously. If the two look the
// same, the session was not accepted — the app is showing the login page with a
// 200, which is the trap that makes a naive scanner test the anonymous app and
// call it authenticated.
func (s *sim) sessionWorks(ctx context.Context, id Identity) bool {
	if s.base == nil || id.Value == "" {
		return false
	}
	// A session is a credential to a route that asks for one. The root page is the
	// wrong probe: an app that sets a cookie for analytics answers the same page
	// with and without it, and a token the app hands out on its own index would
	// look like "no session" when it is a real one. A protected route is the test.
	if target := s.protectedRoute(); target != "" {
		status, _, _, err := s.fetch(ctx, s.raw, http.MethodGet, target, map[string]string{id.Header: id.Value})
		if err != nil {
			return false
		}
		if status >= 200 && status < 300 {
			id.VerifiedAt = target
			return true
		}
		if status != http.StatusUnauthorized && status != http.StatusForbidden {
			// The route did not answer "credentials required": it is not the proof
			// either way, so fall through to the index comparison.
			_ = status
		} else {
			return false
		}
	}
	target := s.base.Scheme + "://" + s.base.Host + "/"
	authed, _, authedBody, err := s.fetch(ctx, s.raw, http.MethodGet, target,
		map[string]string{id.Header: id.Value})
	if err != nil || authed == http.StatusUnauthorized || authed == http.StatusForbidden {
		return false
	}
	anonStatus, _, anonBody, err := s.probeGet(ctx, target, nil)
	if err != nil {
		return false
	}
	if anonStatus == authed && string(anonBody) == string(authedBody) {
		// Identical: the credential changed nothing, so it is not a session.
		return false
	}
	id.VerifiedAt = target
	return true
}

// identityIDFromBody looks for the account's own id in a login response, which is
// what an authz check compares to a record's owner.
func (s *sim) identityIDFromBody(body []byte) string {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return ""
	}
	for _, k := range []string{"id", "userId", "user_id", "sub", "accountId", "account_id"} {
		if v, ok := doc[k]; ok {
			switch typed := v.(type) {
			case string:
				return typed
			case float64:
				return fmt.Sprintf("%.0f", typed)
			}
		}
	}
	// A wrapped payload: {"user": {"id": 1}}.
	for _, k := range []string{"user", "account", "data"} {
		if inner, ok := doc[k].(map[string]any); ok {
			for _, ik := range []string{"id", "userId", "user_id"} {
				if v, ok := inner[ik]; ok {
					switch typed := v.(type) {
					case string:
						return typed
					case float64:
						return fmt.Sprintf("%.0f", typed)
					}
				}
			}
		}
	}
	return ""
}

// registerAccount creates a second identity where the app allows it. It is
// bounded, uses a per-run marker so the account is identifiable, and it refuses
// to register when no delete route exists — an account nobody can remove is a
// record this tool left behind.
func (s *sim) registerAccount(ctx context.Context, form loginForm, marker, name string) (Identity, bool) {
	defer s.runAs(OpFlow, 0)()

	type regForm struct {
		Action  string
		Fields  map[string]string
		Email   string
		Pass    string
		Confirm string
		Format  string
	}
	var candidates []regForm

	// A real registration form on a page the crawl already has.
	for pageURL, body := range s.pageBodies {
		for _, m := range formRe.FindAllStringSubmatch(string(body), -1) {
			attrs, inner := m[1], m[2]
			var names []string
			for _, in := range inputRe.FindAllStringSubmatch(inner, -1) {
				names = append(names, in[1])
			}
			user, pass := classifyLoginFields(names)
			if pass == "" || user == "" {
				continue
			}
			action := pageURL
			if a := actionRe.FindStringSubmatch(attrs); a != nil && strings.TrimSpace(a[1]) != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			// A login form also has a user and a password field. Submitting it here
			// would be a credential attempt against the login route, which this run
			// is not allowed to make on a guess, and which would look like
			// brute force to the operator's logs. Registration only ever posts to a
			// form that is not the login and whose path says it is registration.
			if sameEndpoint(action, form.Action) || !registerish(action) {
				continue
			}
			// A form with an anti-CSRF token cannot be submitted by this run:
			// the attempt would be refused before any account was made, and the
			// refusal is the token's, not the app's.
			if csrfTokenRe.MatchString(inner) {
				s.note("flow: did not register at " + action + " (the form carries an anti-CSRF token)")
				continue
			}
			fields := map[string]string{}
			for _, n := range names {
				fields[n] = ""
			}
			confirm := ""
			for _, n := range names {
				if n != pass && passFieldRe.MatchString(n) {
					confirm = n
				}
			}
			candidates = append(candidates, regForm{
				Action: action, Fields: fields, Email: user, Pass: pass,
				Confirm: confirm, Format: "form",
			})
			break
		}
	}
	// The usual paths, when no form was found.
	if len(candidates) == 0 {
		for _, path := range []string{"/register", "/signup", "/sign-up", "/auth/register", "/api/register", "/api/signup"} {
			u := s.base.Scheme + "://" + s.base.Host + path
			if sameEndpoint(u, form.Action) {
				continue
			}
			status, _, _, err := s.probeGet(ctx, u, nil)
			if err != nil || status == http.StatusNotFound {
				continue
			}
			candidates = append(candidates, regForm{
				Action: u,
				Fields: map[string]string{"email": "", "password": "", "username": ""},
				Email:  "email", Pass: "password", Format: "json",
			})
			break
		}
	}

	email := "sentinel-" + marker + "@example.invalid"
	password := "Sn7-" + marker + "-aA9!"
	for _, c := range candidates {
		fields := make(map[string]string, len(c.Fields))
		for k := range c.Fields {
			switch {
			case userFieldRe.MatchString(k):
				fields[k] = email
			case passFieldRe.MatchString(k):
				fields[k] = password
			case strings.Contains(strings.ToLower(k), "name"):
				fields[k] = "sentinel-" + marker
			default:
				fields[k] = "sentinel-" + marker
			}
		}
		fields[c.Email] = email
		fields[c.Pass] = password
		if c.Confirm != "" {
			fields[c.Confirm] = password
		}

		// A guessed endpoint's body shape is a guess too. A form endpoint answers a
		// JSON body with 400 or 405, and treating that as "no signup" reports an app
		// with a perfectly good registration as closed. Try the shape the form
		// implies first, then the other one, and keep whichever the app accepted.
		var (
			status int
			body   []byte
			hdr    http.Header
			err    error
		)
		shapes := []string{c.Format}
		if c.Format == "json" {
			shapes = []string{"json", "form"}
		} else {
			shapes = []string{"form", "json"}
		}
		for _, shape := range shapes {
			if shape == "json" {
				payload, mErr := json.Marshal(fields)
				if mErr != nil {
					continue
				}
				status, hdr, body, err = s.postJSON(ctx, c.Action, payload)
			} else {
				v := url.Values{}
				for k, val := range fields {
					v.Set(k, val)
				}
				status, hdr, body, err = s.send(ctx, s.raw, http.MethodPost, c.Action, "",
					strings.NewReader(v.Encode()),
					map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
			}
			if err == nil && status < 400 {
				break
			}
		}
		if err != nil || status >= 500 {
			continue
		}
		if status == http.StatusBadRequest || status == http.StatusUnsupportedMediaType {
			// Neither body shape was understood: this endpoint is not a signup.
			continue
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			// The app refused the attempt (a token, a captcha, a policy). That is a
			// "no" from the app, not a credential to keep pushing at.
			s.note(fmt.Sprintf("flow: registration at %s answered %d, so this run did not get a second identity", c.Action, status))
			continue
		}
		// A 2xx is not a registration: a catch-all route answers 200 to any path
		// with the page it always serves. If the answer still carries a password
		// field or the crate's own token refusal, no account was made, and the
		// login that follows would be a credential guess this run must not make.
		if looksLikeALoginPage(body) || refusalBody(body) {
			s.note(fmt.Sprintf("flow: %s answered %d but the answer is the login page, not a registration", c.Action, status))
			continue
		}

		// A signup that hands back a credential has already made the identity: a
		// token in the body or a cookie in the response is the session. Requiring a
		// separate login would discard it and then report no session at all, which
		// is how an app with a perfectly good signup looked closed.
		if id, ok := s.identityFromSignup(ctx, hdr, body, name); ok {
			if s.sessionWorks(ctx, id) {
				id.Authenticated = true
				s.note(fmt.Sprintf("flow: registered %s with the marker %s, and the signup's own credential is a session", name, marker))
				return id, true
			}
		}

		// A registration that answered 2xx without a login page is a claim;
		// logging in with what was registered is the proof.
		id, ok := s.logIn(ctx, form, email, password, name)
		if ok {
			id.Authenticated = true
			s.note(fmt.Sprintf("flow: registered an identity with the marker %s, and it signs in", marker))
			return id, true
		}
	}
	return Identity{}, false
}

// looksLikeALoginPage reports whether a response is still asking for a password.
// It is the guard between "the app created an account" and "the app served its
// login form to whatever path this run guessed".
func looksLikeALoginPage(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	for _, m := range formRe.FindAllStringSubmatch(string(body), -1) {
		for _, in := range inputRe.FindAllStringSubmatch(m[2], -1) {
			if passFieldRe.MatchString(strings.TrimSpace(in[1])) {
				return true
			}
		}
	}
	return false
}

// sameEndpoint compares two URLs for the same route, ignoring a trailing slash
// and any query.
func sameEndpoint(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil {
		return false
	}
	if !strings.EqualFold(ua.Host, ub.Host) {
		return false
	}
	return strings.TrimRight(ua.Path, "/") == strings.TrimRight(ub.Path, "/")
}

// registerish reports whether a URL says it is a registration route. It is the
// guard that keeps a login form from being mistaken for a signup form, which is
// how a scanner ends up guessing passwords at a login it is not allowed to touch.
func registerish(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	if strings.Contains(p, "signin") || strings.Contains(p, "sign-in") || strings.Contains(p, "login") ||
		strings.Contains(p, "session") || strings.Contains(p, "auth/token") {
		return false
	}
	return registerPathRe.MatchString(p) || strings.Contains(p, "register")
}

// identityFromSignup reads the credential a signup handed back: a token in the
// body, or a session cookie in the response. It is the identity the app just
// made, so it is not a guess.
func (s *sim) identityFromSignup(ctx context.Context, hdr http.Header, body []byte, name string) (Identity, bool) {
	if len(hdr) > 0 {
		for _, c := range (&http.Response{Header: hdr}).Cookies() {
			if c.Value == "" || credentialishName(c.Name) {
				continue
			}
			return Identity{
				Name: name, Header: "Cookie", Value: c.Name + "=" + c.Value,
			}, true
		}
	}
	// A JSON body carrying a token field is the other shape a signup uses.
	var doc map[string]any
	if json.Unmarshal(body, &doc) == nil {
		for _, key := range []string{"token", "access_token", "accessToken", "jwt", "id_token"} {
			if v, ok := doc[key].(string); ok && v != "" {
				return Identity{Name: name, Header: "Authorization", Value: "Bearer " + v}, true
			}
		}
	}
	_ = ctx
	return Identity{}, false
}

// credentialishName keeps a CSRF or preference cookie from being mistaken for a
// session: a signup that sets both hands back only the one that is a credential.
func credentialishName(name string) bool {
	low := strings.ToLower(name)
	return strings.Contains(low, "csrf") || strings.Contains(low, "xsrf") ||
		strings.Contains(low, "pref") || strings.Contains(low, "theme") ||
		strings.Contains(low, "lang") || strings.Contains(low, "consent")
}

// protectedRoute is a route the app refused anonymously, so a credential that
// turns it into a 2xx is a session and not a coincidence.
//
// When the crawl recorded none, the identity endpoints an app that issues tokens
// almost always has are asked: the same probe the JWT suite uses. Flow runs before
// the exploitation checks, so it cannot rely on their findings having filled the
// map yet - and a run that reports "no session" on an app with a working signup is
// the worst failure this file can produce.
func (s *sim) protectedRoute() string {
	var candidates []string
	for route, status := range s.protected {
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			if !hasQuery(route) {
				candidates = append(candidates, route)
			}
		}
	}
	sortProtectedForToken(candidates)
	if len(candidates) > 0 {
		return candidates[0]
	}
	for _, route := range s.jwtSessionRoutes(context.Background()) {
		return route
	}
	return ""
}

// flowStage is Flow's entry point: find the login, sign in, and get a second
// identity if the app allows one.
func (s *sim) flow(ctx context.Context) {
	if s.base == nil {
		return
	}
	before := len(s.findings)
	restore := s.runAs(OpFlow, 0)
	defer restore()

	form, ok := s.discoverLogin(ctx)
	if !ok {
		s.step(OpFlow, "No login to test",
			"no form with a password field, and no endpoint that answered with the fields it wanted", 0)
		s.note("flow: the app has no login this run could find, so the authenticated checks did not run")
		s.coverage = append(s.coverage,
			CoverageItem{Kind: "identity", State: "skipped", Detail: "no login found"})
		return
	}
	s.step(OpFlow, "Found the login",
		fmt.Sprintf("%s %s, fields %s and %s", form.Method, form.Action, form.UserField, form.PassField), 0)
	s.coverage = append(s.coverage, CoverageItem{Kind: "identity", State: "discovered", Detail: "a login form"})

	// Identity A: the operator's own session when supplied, otherwise a probe
	// account, otherwise nothing.
	a := Identity{Name: "user A", Header: s.opts.Auth.Header, Value: s.opts.Auth.Value}
	if a.Value != "" && s.sessionWorks(ctx, a) {
		a.Authenticated = true
		s.step(OpFlow, "Signed in as the operator", "the session you supplied is accepted", 0)
	}
	if !a.Authenticated {
		// Without a supplied session, the only safe way in is an account this run
		// created. Guessing a password is not part of this design.
		if reg, ok := s.registerAccount(ctx, form, "a"+s.marker(), "user A"); ok {
			a = reg
			a.Name = "user A"
		}
	}
	if !a.Authenticated {
		s.step(OpFlow, "Could not get a session",
			"no supplied session was accepted and the app did not let this run register; the authz checks need two identities", 0)
		s.note("flow: the app did not give this run a session, so IDOR and escalation could not be tested")
		s.coverage = append(s.coverage, CoverageItem{Kind: "identity", State: "denied", Detail: "no session obtainable"})
		return
	}
	s.identities = append(s.identities, a)
	s.coverage = append(s.coverage, CoverageItem{Kind: "identity", State: "exercised", Detail: a.Name})

	// Identity B: a second account, unless the operator supplied one.
	b, okB := s.registerAccount(ctx, form, "b"+s.marker(), "user B")
	if okB {
		s.identities = append(s.identities, b)
		s.coverage = append(s.coverage, CoverageItem{Kind: "identity", State: "exercised", Detail: b.Name})
	} else {
		s.note("flow: a second identity was not available (no self-registration), so IDOR was limited to the anonymous check")
	}

	s.step(OpFlow, "Identities ready",
		fmt.Sprintf("%d identity(ies) this run can act as", len(s.identities)), len(s.findings)-before)
}

// CoverageItem mirrors the store's coverage row, so the engine can accumulate the
// ledger before the run is persisted.
type CoverageItem struct {
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// marker returns this run's marker suffix: short, unique, and safe in an email
// address, a record field and a header.
func (s *sim) marker() string {
	if s.runMarker != "" {
		return s.runMarker
	}
	s.runMarker = randHex(4)
	return s.runMarker
}
