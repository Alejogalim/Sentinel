package adversary

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// maxBodyBytes bounds every response the simulation reads. A page bigger
	// than this is evidence enough; the rest cannot change a finding.
	maxBodyBytes = 2 << 20
	// maxPages is how many same-origin pages recon walks.
	maxPages = 15
	// maxScripts is how many same-origin scripts recon reads for endpoints.
	maxScripts = 6
	// userAgent looks like a browser because a real attacker's does, and names
	// this tool so a server operator can see what it was.
	userAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " +
		"Chrome/131.0.0.0 Safari/537.36 SentinelVantage/0.1"
)

// inSendKey marks a request send() already charged, so the shared transport does
// not charge it twice. It travels on the request, because a parallel scan has
// several in flight at once.
type inSendKey struct{}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// errBudget stops a run cleanly when its request allowance is spent.
var errBudget = errors.New("request budget spent")

// sim is one run's state: the two clients, the request counter and everything
// the agents collect.
type sim struct {
	target Target
	base   *url.URL
	opts   Options
	max    int

	follow *http.Client // follows redirects: crawling
	raw    *http.Client // does not: a redirect is an observation

	requests int
	// reqMu guards requests: a parallel scan charges its requests from several
	// goroutines, and the budget must still be exact.
	reqMu sync.Mutex

	// depth is the mode of the stage currently running: 0 standard, 1 deep,
	// 2 intrusive. add() stamps it on every finding the stage emits.
	depth int

	// evidence is the proof collected per finding fingerprint: the two exchanges
	// and the delta between them. The Verifier replays from here.
	evidence map[string]Evidence
	// ledger is this run's budget, split by operator with a verifier reserve.
	ledger *Ledger
	// currentOp and currentLead say who is spending, so the ledger can charge the
	// right share and the right per-lead cap.
	currentOp   string
	currentLead int64
	// lastRefusal is why the last charge was refused, so a lead closes with a
	// reason a person can read.
	lastRefusal string

	// identities are the sets of credentials this run can act as. One is the
	// operator's own session or a probe account; two is what makes an authz check
	// possible at all.
	identities []Identity
	// coverage accumulates the ledger in memory; run.go persists it at the end.
	coverage []CoverageItem
	// runMarker is this run's short unique tag, used in every record the run
	// creates so it can find and clean up its own writes.
	runMarker string
	// queue is the lead queue the run drained, when it ran as a team.
	queue leadQueue
	// scriptBodies is the text of every JS file recon read. A bundle carries the
	// route table, the first token and sometimes a credential, and a check that
	// has to re-fetch it is a check that forgot to look.
	scriptBodies map[string][]byte
	// inlineScripts is the page's own inline script text, for the same reason.
	inlineScripts []string
	// fixPlan is the ordered, machine-readable remediation plan.
	fixPlan FixPlan
	// nextSeq numbers findings as they are emitted, so a recorded proof can find
	// its finding again after dedupe reorders the slice.
	nextSeq int
	// inventory is the routes the source declares, when the target is a folder.
	inventory []routeFact
	// leadRows is every lead the run filed, as it closed. The report carries it
	// so a reader can see which hypotheses were tested and which ran out of room.
	leadRows []LeadRow
	// pendingEvidence is proof waiting for its finding's fingerprint, which is
	// assigned after dedupe. The pointer is why nothing has to be looked up by
	// title, which would break the moment two titles are similar.
	pendingEvidence []pendingEvidence
	// verifyResults is the Verifier's answer per finding, kept for the report.
	verifyResults []VerifyResult
	// startedAt is when the run began, so a session verified early can be checked
	// for staleness later.
	startedAt time.Time

	// sessionRejected records that the app refused the supplied credential, so
	// the report can say the run saw the logged-out app instead of implying it
	// tested the authenticated one.
	sessionRejected bool

	rootStatus int
	rootHeader http.Header
	rootBody   []byte

	robots    []string
	endpoints map[string]map[string]bool // path -> param names

	steps      []Step
	findings   []Finding
	notes      []string
	pageBodies map[string][]byte  // crawled pages, for the deep form checks
	samples    map[string]jsonDoc // API GETs a deep run read, for IDOR
	protected  map[string]int     // route -> 401/403 status seen while sampling

	openapiPOST []string // documented create collections that also document a delete

	// followRequests counts requests the run's shared client made outside
	// send() (the static agent's), so the budget covers them too.
	followRequests int

	// The catch-all answer, learned once per run so a shell or JSON 404 is
	// never mistaken for a real page.
	fallbackStatus int
	fallbackBody   []byte
	fallbackType   string

	// summary and model are the judge's output, filled at the end of a run.
	summary string
	model   string
}

func newSim(t Target, opts Options) *sim {
	max := opts.MaxRequests
	if max <= 0 {
		switch {
		case opts.Intrusive:
			max = IntrusiveMaxRequests
		case opts.Deep:
			max = DeepMaxRequests
		default:
			max = DefaultMaxRequests
		}
	}
	s := &sim{
		target:       t,
		opts:         opts,
		max:          max,
		endpoints:    map[string]map[string]bool{},
		pageBodies:   map[string][]byte{},
		samples:      map[string]jsonDoc{},
		protected:    map[string]int{},
		evidence:     map[string]Evidence{},
		scriptBodies: map[string][]byte{},
		ledger:       NewLedger(max),
		startedAt:    time.Now(),
	}
	if strings.TrimSpace(t.URL) != "" {
		if u, err := url.Parse(t.URL); err == nil {
			s.base = u
		}
	}
	s.follow = &http.Client{Timeout: 12 * time.Second}
	// A round-tripper that charges every request to the budget, so a client
	// handed to another package (Dragnet) cannot spend past it.
	s.follow.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		// send() counts its own requests before calling Do; anything else on
		// this client (Dragnet's scanner) is charged here, through the same
		// counter, so a parallel scan cannot overspend.
		if req.Context().Value(inSendKey{}) == nil {
			if !s.charge() {
				return nil, errBudget
			}
		}
		// Dragnet builds its own requests, so the session is applied here for
		// anything that did not come through send(). A request that already set
		// the header keeps it.
		s.opts.Auth.applyIfAbsent(req)
		return http.DefaultTransport.RoundTrip(req)
	})
	s.follow.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		// A redirect is a new target: it must pass the scope guard, and it must
		// stay on the app's own origin. The crawl follows same-origin links
		// only, and the static scan (which shares this client) has to obey the
		// same rule, or a page could bounce a loopback-only run somewhere else.
		if _, err := CheckURL(req.Context(), req.URL.String(), s.opts.AllowRemote); err != nil {
			return err
		}
		if s.base != nil && (!strings.EqualFold(req.URL.Host, s.base.Host) ||
			!strings.EqualFold(req.URL.Scheme, s.base.Scheme)) {
			return fmt.Errorf("%w: redirect to another origin (%s)", ErrOutOfScope, req.URL.Host)
		}
		return nil
	}
	s.raw = &http.Client{Timeout: 12 * time.Second}
	s.raw.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return s
}

// step records one agent's result and hands it to the live transcript.
func (s *sim) step(agent, title, detail string, findings int) {
	// The name and role ride along on every step: a report with five anonymous
	// handles is a scanner with extra steps, and the UI colours a strip by them.
	m := Member(agent)
	st := Step{
		Agent: agent, Name: m.Name, Role: m.Role,
		Title: title, Detail: detail, At: time.Now().UTC(), Findings: findings,
	}
	s.steps = append(s.steps, st)
	if s.opts.OnStep != nil {
		s.opts.OnStep(st)
	}
}

// note records something the report should say but that is not a finding.
func (s *sim) note(n string) { s.notes = append(s.notes, n) }

// add appends a finding and returns it so a caller can adjust one field.
func (s *sim) add(f Finding) {
	// Stamp the stage's depth before the finding leaves the stage: it is how the
	// store knows a later, shallower run could not have looked for it.
	if f.Depth == 0 && s.depth > 0 {
		f.Depth = s.depth
	}
	// A stable sequence number, because evidence recorded now must find this
	// finding after dedupe. A pointer into the slice would go stale on the next
	// append, and a proof that silently detaches from its row is worse than none.
	f.Seq = s.nextSeq
	s.nextSeq++
	s.findings = append(s.findings, f)
}

// fetch performs one bounded GET with the given client. Every request the
// simulation makes goes through send, so the budget is exact.
func (s *sim) fetch(ctx context.Context, c *http.Client, method, target string, hdr map[string]string) (int, http.Header, []byte, error) {
	return s.send(ctx, c, method, target, "", nil, hdr)
}

// charge takes one request from the budget, against the operator that is
// working. It answers false when that operator's share, the per-lead cap or the
// whole run is spent, and it records why in lastRefusal so a lead can close with
// a reason instead of failing silently.
func (s *sim) charge() bool {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	if s.requests >= s.max {
		s.lastRefusal = "the run's request cap is reached"
		return false
	}
	// The ledger is the team's accounting; the soft cap above is the backstop if a
	// request escapes it (a transport retry, a redirect chain).
	if s.ledger != nil {
		if ok, reason := s.ledger.Charge(s.currentOp, s.currentLead); !ok {
			s.lastRefusal = reason
			return false
		}
	}
	s.requests++
	return true
}

// spent reports the count so far, for the report and for a stop decision.
func (s *sim) spent() int {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	return s.requests
}

// runAs sets the operator a stage works as, so every request it makes is charged
// to that share. It returns a function that restores the previous operator, which
// is how a stage nested inside another (the static read inside a run) does not
// steal its parent's budget.
func (s *sim) runAs(op string, leadID int64) (restore func()) {
	s.reqMu.Lock()
	prevOp, prevLead := s.currentOp, s.currentLead
	s.currentOp, s.currentLead = op, leadID
	s.reqMu.Unlock()
	return func() {
		s.reqMu.Lock()
		s.currentOp, s.currentLead = prevOp, prevLead
		s.reqMu.Unlock()
	}
}

// send is the one place a request is built: it applies the budget, the UA, an
// optional Host override (deep mode's host-header check) and a body.
func (s *sim) send(ctx context.Context, c *http.Client, method, target, host string, body io.Reader, hdr map[string]string) (int, http.Header, []byte, error) {
	if !s.charge() {
		return 0, nil, nil, errBudget
	}

	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	// The session goes on before the caller's headers, so a check that sets its
	// own Cookie (the CSRF probe does) replaces it deliberately rather than by
	// accident.
	s.opts.Auth.Apply(req)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if host != "" {
		req.Host = host
	}
	// The transport charges anything it does not recognise as send()'s own
	// request; this context value is that recognition. It is per-request rather
	// than a field, because a parallel scan runs several requests at once.
	if c == s.follow {
		req = req.WithContext(context.WithValue(req.Context(), inSendKey{}, true))
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, maxBodyBytes))
	if err != nil {
		return res.StatusCode, res.Header, nil, err
	}
	return res.StatusCode, res.Header, out, nil
}

// get follows redirects; probe does not.
func (s *sim) get(ctx context.Context, target string) (int, http.Header, []byte, error) {
	return s.fetch(ctx, s.follow, http.MethodGet, target, nil)
}

func (s *sim) probeGet(ctx context.Context, target string, hdr map[string]string) (int, http.Header, []byte, error) {
	return s.fetch(ctx, s.raw, http.MethodGet, target, hdr)
}

// postJSON sends one JSON body without following a redirect: a deep check reads
// the answer, and a 302 is itself an answer.
func (s *sim) postJSON(ctx context.Context, target string, payload []byte) (int, http.Header, []byte, error) {
	return s.send(ctx, s.raw, http.MethodPost, target, "", bytes.NewReader(payload),
		map[string]string{"Content-Type": "application/json"})
}

// --- URL helpers -----------------------------------------------------------

var (
	linkRe   = regexp.MustCompile(`(?is)href\s*=\s*["']([^"'>]+)`)
	scriptRe = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"'>]+)`)
	// inlineScriptRe captures a page's own script text: a framework bootstrap
	// puts the first token and the route table there, and a scanner that only
	// reads .js files never sees them.
	inlineScriptRe = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	formRe         = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	actionRe       = regexp.MustCompile(`(?is)\baction\s*=\s*["']([^"']*)`)
	methodRe       = regexp.MustCompile(`(?is)\bmethod\s*=\s*["']([^"']*)`)
	inputRe        = regexp.MustCompile(`(?is)<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)`)
	quotedPath     = regexp.MustCompile("[\"'`](/[A-Za-z0-9._~!$&'()*+,;=:@%/?{}-]{1,160})[\"'`]")
	assetExt       = regexp.MustCompile(`(?i)\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|mp4|webm|pdf|zip|map)$`)
)

// resolve turns a reference into an absolute same-origin URL, dropping the
// fragment. An empty string means "not ours" or "not a request".
func (s *sim) resolve(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return ""
	}
	low := strings.ToLower(ref)
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "blob:"} {
		if strings.HasPrefix(low, p) {
			return ""
		}
	}
	u, err := url.Parse(ref)
	if err != nil || s.base == nil {
		return ""
	}
	abs := s.base.ResolveReference(u)
	abs.Fragment = ""
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	if !strings.EqualFold(abs.Scheme, s.base.Scheme) || !strings.EqualFold(abs.Host, s.base.Host) {
		return ""
	}
	return abs.String()
}

// pageLike reports whether a same-origin URL is worth crawling as a page.
func pageLike(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	if strings.HasPrefix(p.Path, "/api/") {
		return false
	}
	if assetExt.MatchString(p.Path) {
		return false
	}
	low := strings.ToLower(p.Path)
	for _, bad := range []string{"/logout", "/signout", "/login?"} {
		if strings.HasPrefix(low, bad) {
			return false
		}
	}
	return true
}

// endpoint records one discovered route and the parameter names it accepts.
func (s *sim) endpoint(raw string, params []string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return
	}
	key := u.Scheme + "://" + u.Host + u.EscapedPath()
	if key == "" {
		return
	}
	if s.endpoints[key] == nil {
		s.endpoints[key] = map[string]bool{}
	}
	for _, p := range params {
		p = strings.TrimSpace(p)
		if p != "" {
			s.endpoints[key][p] = true
		}
	}
}

// endpointFromLiteral records a quoted path found in a script. Placeholders in
// a template literal become "1" so the route can be requested at all.
func (s *sim) endpointFromLiteral(lit string) {
	lit = strings.TrimSpace(lit)
	if lit == "" || s.base == nil {
		return
	}
	lit = strings.NewReplacer("${", "", "}", "").Replace(lit)
	if !strings.HasPrefix(lit, "/") {
		return
	}
	u, err := url.Parse(lit)
	if err != nil {
		return
	}
	params := []string{}
	for k := range u.Query() {
		params = append(params, k)
	}
	s.endpoint(s.base.Scheme+"://"+s.base.Host+u.EscapedPath(), params)
}

// --- recon agent -----------------------------------------------------------

// recon fetches the target, walks its same-origin pages and scripts, and
// records the routes and parameters the probe agent will exercise.
func (s *sim) recon(ctx context.Context) {
	status, hdr, body, err := s.get(ctx, s.target.URL)
	if err != nil {
		s.note("recon: could not fetch the target: " + err.Error())
		s.step("recon", "Target unreachable", err.Error(), 0)
		return
	}
	s.rootStatus, s.rootHeader, s.rootBody = status, hdr, body
	s.pageBodies[s.target.URL] = body
	s.step("recon", "Reached the target",
		fmt.Sprintf("GET %s → %d, %d bytes", s.target.URL, status, len(body)), 0)

	// A session that the app does not accept is worse than no session: every
	// later check would report the login page as if it were the app. Say so once,
	// loudly, and keep going — the public surface is still worth testing.
	if name := s.opts.Auth.Describe(); name != "" {
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			s.sessionRejected = true
			s.note(fmt.Sprintf("session: the app answered %d on %s with the %s you supplied. "+
				"The checks below see the logged-out app: an expired session, a wrong slot, or a "+
				"route that refuses every credential.", status, s.target.URL, name))
			s.step("recon", "Session refused", fmt.Sprintf("GET %s → %d with a %s", s.target.URL, status, name), 0)
		} else {
			s.step("recon", "Session sent", fmt.Sprintf("every request carries the %s you supplied", name), 0)
		}
	}

	s.endpoint(s.target.URL, nil)

	seenPage := map[string]bool{canonicalPath(s.target.URL): true}
	var queue []string
	enqueue := func(ref string) {
		u := s.resolve(ref)
		if u == "" || !pageLike(u) {
			return
		}
		key := canonicalPath(u)
		if seenPage[key] {
			return
		}
		seenPage[key] = true
		queue = append(queue, u)
	}

	seenScript := map[string]bool{}
	seenInline := map[string]bool{}
	var scripts []string
	scanPage := func(pageURL string, pageBody []byte) {
		for _, m := range linkRe.FindAllStringSubmatch(string(pageBody), -1) {
			if abs := s.resolve(m[1]); abs != "" {
				if u, err := url.Parse(abs); err == nil {
					params := []string{}
					for k := range u.Query() {
						params = append(params, k)
					}
					s.endpoint(u.Scheme+"://"+u.Host+u.EscapedPath(), params)
				}
				enqueue(m[1])
			}
		}
		for _, m := range formRe.FindAllStringSubmatch(string(pageBody), -1) {
			attrs, inner := m[1], m[2]
			action := ""
			if a := actionRe.FindStringSubmatch(attrs); a != nil {
				action = a[1]
			}
			if action == "" {
				action = pageURL
			}
			method := "GET"
			if mm := methodRe.FindStringSubmatch(attrs); mm != nil {
				method = strings.ToUpper(mm[1])
			}
			var names []string
			for _, in := range inputRe.FindAllStringSubmatch(inner, -1) {
				names = append(names, in[1])
			}
			if abs := s.resolve(action); abs != "" {
				if method == "GET" {
					s.endpoint(abs, names)
				} else {
					// Recorded for the transcript, never submitted: a POST could
					// change data, and the simulation does not write.
					s.endpoint(abs, nil)
				}
			}
		}
		for _, m := range inlineScriptRe.FindAllStringSubmatch(string(pageBody), -1) {
			// m[1] is the attributes, m[2] the body. A tag with src has not loaded
			// its text yet, and it is already queued as a file.
			if strings.Contains(strings.ToLower(m[1]), "src") {
				continue
			}
			text := strings.TrimSpace(m[2])
			if len(text) < 24 {
				continue
			}
			if !seenInline[pageURL] {
				seenInline[pageURL] = true
				s.inlineScripts = append(s.inlineScripts, text)
			}
			// The bootstrap's own literals are routes too. An SPA that loads its
			// data with fetch("/api/keys") has named that route, and a scanner
			// that only mines .js files never hears it.
			for _, lit := range quotedPath.FindAllStringSubmatch(text, -1) {
				clean := strings.ReplaceAll(lit[1], "${", "")
				clean = strings.ReplaceAll(clean, "}", "")
				if looksLikeEndpoint(clean) {
					s.endpointFromLiteral(clean)
				}
			}
		}
		for _, m := range scriptRe.FindAllStringSubmatch(string(pageBody), -1) {
			u := s.resolve(m[1])
			if u == "" || seenScript[u] {
				continue
			}
			seenScript[u] = true
			if len(scripts) < maxScripts {
				scripts = append(scripts, u)
			}
		}
	}

	scanPage(s.target.URL, body)

	// robots.txt is a map of what the app would rather nobody read.
	if robots := s.resolve("/robots.txt"); robots != "" {
		if status, _, rb, err := s.get(ctx, robots); err == nil && status == 200 {
			var allowed []string
			for _, line := range strings.Split(string(rb), "\n") {
				line = strings.TrimSpace(line)
				low := strings.ToLower(line)
				if strings.HasPrefix(low, "disallow:") {
					p := strings.TrimSpace(line[len("disallow:"):])
					if p != "" && p != "/" {
						s.robots = append(s.robots, p)
						allowed = append(allowed, p)
					}
				}
			}
			if len(allowed) > 0 {
				s.step("recon", "Read robots.txt",
					fmt.Sprintf("%d disallowed path(s), e.g. %s", len(allowed), strings.Join(head(allowed, 3), ", ")), 0)
			}
		}
	}

	// A sitemap lists routes a link crawl may miss.
	if sm := s.resolve("/sitemap.xml"); sm != "" {
		if status, _, sb, err := s.get(ctx, sm); err == nil && status == 200 {
			for _, m := range regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`).FindAllStringSubmatch(string(sb), -1) {
				enqueue(m[1])
			}
		}
	}

	pages := 0
	for len(queue) > 0 && pages < maxPages {
		if ctx.Err() != nil || s.requests >= s.max {
			break
		}
		u := queue[0]
		queue = queue[1:]
		status, _, pb, err := s.get(ctx, u)
		if err != nil || status >= 400 {
			continue
		}
		pages++
		s.pageBodies[u] = pb
		scanPage(u, pb)
		if s.requests >= s.max {
			break
		}
	}

	// Scripts map the API the page calls, which is the surface worth probing.
	found := 0
	for _, u := range scripts {
		if ctx.Err() != nil || s.requests >= s.max {
			break
		}
		status, _, body, err := s.get(ctx, u)
		if err != nil || status != 200 {
			continue
		}
		s.scriptBodies[u] = body
		before := s.endpointCount()
		for _, m := range quotedPath.FindAllStringSubmatch(string(body), -1) {
			lit := strings.ReplaceAll(m[1], "${", "")
			lit = strings.ReplaceAll(lit, "}", "")
			if !looksLikeEndpoint(lit) {
				continue
			}
			s.endpointFromLiteral(lit)
		}
		if n := s.endpointCount() - before; n > 0 {
			found += n
		}
	}

	s.step("recon", "Mapped the app",
		fmt.Sprintf("%d page(s) crawled, %d script(s) read, %d route(s) recorded, %d disallowed path(s) in robots.txt",
			pages+1, len(scripts), s.endpointCount(), len(s.robots)), 0)
	if found > 0 {
		s.note(fmt.Sprintf("recon: scripts named %d additional API route(s)", found))
	}
	// Every route discovery recorded is coverage: the report has to be able to
	// say the run knew about six routes, not just that it found two findings.
	for route, params := range s.endpoints {
		detail := route
		if len(params) > 0 {
			names := make([]string, 0, len(params))
			for p := range params {
				names = append(names, p)
			}
			sort.Strings(names)
			detail = route + " ?" + strings.Join(names, "&")
		}
		s.coverage = append(s.coverage, CoverageItem{Kind: "route", State: "reached", Detail: detail})
	}
}

// endpointCount is how many routes recon recorded, for the transcript.
func (s *sim) endpointCount() int { return len(s.endpoints) }

// looksLikeEndpoint keeps quoted imports and asset paths out of the route map.
func looksLikeEndpoint(lit string) bool {
	if !strings.HasPrefix(lit, "/") || len(lit) < 3 {
		return false
	}
	if assetExt.MatchString(lit) {
		return false
	}
	low := strings.ToLower(lit)
	if strings.HasPrefix(low, "/assets/") || strings.HasPrefix(low, "/static/") ||
		strings.HasPrefix(low, "/node_modules/") || strings.HasPrefix(low, "/@") {
		return false
	}
	if strings.HasPrefix(lit, "/api/") {
		return true
	}
	// A path with a query or a segment after a known verb is worth a request.
	return strings.Contains(lit, "?")
}

// canonicalPath dedupes crawl candidates by origin+path, ignoring the query.
func canonicalPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Scheme + "://" + u.Host + path.Clean("/"+u.Path)
}

func head(xs []string, n int) []string {
	if len(xs) <= n {
		return xs
	}
	return xs[:n]
}

// sortedKeys returns a map's keys in a stable order.
func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
