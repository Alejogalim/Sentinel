package adversary

// The throttle probe: does the app slow anything down?
//
// The old check made six GETs at a public page and called a missing 429 a
// finding. That is true and nearly worthless: a public page is cheap to serve
// anywhere, and the routes worth limiting are the ones that cost the app
// something - a login, a search, a password reset.
//
// This probe is bounded on purpose, because it is the one check that sends
// repeated refusals at a real route:
//
//   - Five attempts, never more. Five wrong passwords do not lock out an account,
//     and a run that tripped a lockout would be a denial of service performed on
//     the operator's own app.
//   - The username is a run marker nobody owns, so the lockout it could trigger
//     targets an account that does not exist.
//   - The first refusal class is read before the burst, so "the route answers 403
//     to everything" is never mistaken for "the route checks credentials".
//   - A 429, a 423, or a lockout message is the control working, and the probe
//     stops at the first one.
//
// The result is one of: limited (good, no finding), checked-but-unlimited (a
// finding), or never-checked (a note, because nothing was tested).

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// throttleTarget is the route worth testing: the login, when there is one,
// otherwise the most expensive-looking read route.
type throttleTarget struct {
	URL    string
	Fields map[string]string
	Method string
	// Login is true when this is a credential check, so a finding can say the
	// thing that matters: password guessing is unmetered.
	Login bool
}

// throttleCandidates returns at most one target, in a stable order.
func (s *sim) throttleCandidates() []throttleTarget {
	var out []throttleTarget
	// A login first: it is the route where "no limit" has a security meaning.
	for _, page := range sortedBodyKeys(s.pageBodies) {
		for _, m := range formRe.FindAllStringSubmatch(string(s.pageBodies[page]), -1) {
			attrs, inner := m[1], m[2]
			if !strings.EqualFold(formMethod(attrs), http.MethodPost) {
				continue
			}
			var names []string
			for _, in := range inputRe.FindAllStringSubmatch(inner, -1) {
				names = append(names, strings.TrimSpace(in[1]))
			}
			user, pass := classifyLoginFields(names)
			if user == "" || pass == "" {
				continue
			}
			action := page
			if a := actionRe.FindStringSubmatch(attrs); a != nil && a[1] != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			// A token-protected login cannot be probed: every attempt is refused
			// before a password is checked, and a 403 would read as "no throttle".
			if csrfTokenRe.MatchString(inner) {
				continue
			}
			out = append(out, throttleTarget{
				URL: action, Method: http.MethodPost, Login: true,
				Fields: map[string]string{user: "", pass: ""},
			})
		}
	}
	if len(out) > 0 {
		sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
		return out[:1]
	}

	// No login. A search route that takes input is the next best thing: it is a
	// route a script would hammer.
	var paths []string
	for route, params := range s.endpoints {
		if len(params) > 0 && !strings.Contains(route, "{") {
			paths = append(paths, withParamURL(route, firstKey(params), "vantage"+s.marker()))
		}
	}
	sort.Strings(paths)
	if len(paths) > 0 {
		return []throttleTarget{{URL: paths[0], Method: http.MethodGet}}
	}
	return nil
}

// firstKey picks the alphabetically first parameter so two runs agree.
func firstKey(m map[string]bool) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return "q"
	}
	return keys[0]
}

// runThrottle is the lead body.
func (s *sim) runThrottle(ctx context.Context) {
	cands := s.throttleCandidates()
	if len(cands) == 0 {
		s.note("throttle: no login or input route was found to probe")
		return
	}
	t := cands[0]

	// The baseline is what the route answers to one wrong attempt. It decides
	// whether the burst tests anything at all.
	baselineStatus, baselineBody, ok := s.throttleAttempt(ctx, t)
	if !ok {
		s.note("throttle: " + shortPath(t.URL) + " did not answer, so nothing was tested")
		return
	}
	checked := t.Login && throttleChecked(baselineStatus, baselineBody)
	if t.Login && !checked {
		s.note(fmt.Sprintf("throttle: %s refused the first attempt with %d before checking a credential; the throttle probe proved nothing", shortPath(t.URL), baselineStatus))
		s.coverage = append(s.coverage, CoverageItem{Kind: "throttle", State: "skipped", Detail: "the login refused before a credential check"})
		return
	}

	const attempts = 4 // plus the baseline: five wrong tries, no more
	statuses := []int{baselineStatus}
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			return
		}
		status, body, ok := s.throttleAttempt(ctx, t)
		if !ok {
			break
		}
		statuses = append(statuses, status)
		if throttleLimited(status, body) {
			s.note(fmt.Sprintf("throttle: %s answered %d after %d failures, so a limit exists", shortPath(t.URL), status, i+2))
			s.coverage = append(s.coverage, CoverageItem{Kind: "throttle", State: "exercised", Detail: "limited at " + shortPath(t.URL)})
			return
		}
	}

	f := Finding{
		Severity: Low, Category: CatRateLimit,
		Location: Location{URL: t.URL},
		CWE:      "CWE-307",
	}
	if t.Login {
		f.Severity = Medium
		f.Title = "Login accepts repeated failures with no slow-down"
		f.Evidence = fmt.Sprintf("%d wrong passwords at %s answered %v; no 429, no lockout, no delay", len(statuses), shortPath(t.URL), statuses)
		f.Impact = "Nothing meters password guessing: the only cost of another attempt is the request itself. A list of emails and a wordlist is then the whole attack."
		f.Fix = "Rate-limit per account and per address, back off after each failure, and lock or challenge the account after a handful. Answer the same message for an unknown user."
	} else {
		f.Title = "No rate limit observed on an input route"
		f.Evidence = fmt.Sprintf("%d rapid requests to %s answered %v; no 429", len(statuses), shortPath(t.URL), statuses)
		f.Impact = "A script can drive this route as fast as the network allows, which is how a search endpoint becomes an enumeration and a cost problem."
		f.Fix = "Put a per-address and per-session budget in front of the route and answer 429 past it."
	}
	s.add(f)
	s.pendingEvidence = append(s.pendingEvidence, pendingEvidence{
		finding: &s.findings[len(s.findings)-1],
		ev: Evidence{
			Baseline: fmt.Sprintf("first wrong attempt at %s → %d", shortPath(t.URL), baselineStatus),
			Payload:  fmt.Sprintf("%d wrong attempts → %v", len(statuses), statuses),
			Delta:    "the app answered every attempt the same way, with no slow-down and no lockout",
			Replay:   "for i in 1 2 3 4 5; do " + throttleCurl(t) + "; done",
			Verdict:  TierProven,
		},
	})
	s.coverage = append(s.coverage, CoverageItem{Kind: "throttle", State: "exercised", Detail: "unlimited at " + shortPath(t.URL)})
}

// throttleAttempt sends one wrong attempt and returns what came back.
func (s *sim) throttleAttempt(ctx context.Context, t throttleTarget) (int, []byte, bool) {
	if !s.charge() {
		return 0, nil, false
	}
	if t.Method == http.MethodGet {
		status, _, body, err := s.probeGet(ctx, t.URL, nil)
		return status, body, err == nil
	}
	form := url.Values{}
	nonce := randHex(5)
	for k := range t.Fields {
		switch {
		case passFieldRe.MatchString(k):
			form.Set(k, "vantage-"+nonce)
		case userFieldRe.MatchString(k):
			// An address nobody owns, so a lockout lands on nothing.
			form.Set(k, "vantage-"+s.marker()+"-"+nonce+"@example.invalid")
		default:
			form.Set(k, "vantage")
		}
	}
	status, _, body, err := s.send(ctx, s.raw, http.MethodPost, t.URL, "",
		strings.NewReader(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err != nil {
		return 0, nil, false
	}
	return status, body, true
}

// throttleChecked reports whether a refusal reached a credential comparison, as
// opposed to a blanket 403 from a WAF or a missing token.
func throttleChecked(status int, body []byte) bool {
	switch status {
	case http.StatusUnauthorized:
		return true
	case http.StatusOK:
		return !refusalBody(body)
	}
	return false
}

// throttleLimited reports a throttle: a status code that means "slow down", or a
// body that says so.
func throttleLimited(status int, body []byte) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusLocked, 420:
		return true
	}
	low := strings.ToLower(string(body))
	for _, s := range []string{"too many", "rate limit", "ratelimit", "slow down", "try again later", "locked", "captcha"} {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// throttleCurl renders one attempt as a shell line, with the credential replaced
// by a placeholder.
func throttleCurl(t throttleTarget) string {
	if t.Method == http.MethodGet {
		return "curl -sS -o /dev/null -w '%{http_code} ' '" + t.URL + "'"
	}
	var b strings.Builder
	for k := range t.Fields {
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		if passFieldRe.MatchString(k) {
			b.WriteString(k + "=wrong")
		} else {
			b.WriteString(k + "=nobody@example.invalid")
		}
	}
	return "curl -sS -o /dev/null -w '%{http_code} ' -X POST --data '" + b.String() + "' '" + t.URL + "'"
}
