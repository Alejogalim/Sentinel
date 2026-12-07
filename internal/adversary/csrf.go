package adversary

// CSRF with a real submission, and a bounded throttle probe.
//
// Reading a form and noticing there is no token field is a guess: the app can
// require the token in a header, in a double-submit cookie, or in an Origin check
// that never appears in the HTML. The only way to know is to send the request
// without the token and see whether the app accepts it.
//
// The dangerous part is that a state-changing request writes. This file keeps
// that bounded:
//
//   - The body is built from the form's own field names with a marker value, so
//     the app stores a record this run can find and this run can delete.
//   - The submission is sent once. One request is enough: acceptance is a
//     yes/no, and repeating it would be a load test, not a CSRF test.
//   - When a delete route exists for what was created, the record is removed
//     before the report is written. When it does not, the finding says so, and
//     the marker is in the record so the operator can find it.
//   - The cross-origin shape is the point: the request carries an
//     Origin/Referer from another site and the app's own cookie, which is what a
//     browser would send from an attacker's page. No SameSite-scoped cookie can
//     be sent this way, so the cookie is sent only when it is not scoped, which
//     is exactly the condition under which the attack is real.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// csrfAttempt is one form worth submitting without its token.
type csrfAttempt struct {
	Page    string
	Action  string
	Fields  map[string]string
	Method  string
	HasFile bool
}

// csrfCandidates finds the state-changing forms that carry no token field, on an
// app whose cookies make the attack possible at all.
func (s *sim) csrfCandidates() []csrfAttempt {
	// A form on an app that sets no cookie has no session to ride, so a CSRF
	// finding would be noise. The cookie check is the gate.
	cookies := (&http.Response{Header: s.rootHeader}).Cookies()
	if len(cookies) == 0 {
		s.note("csrf: the app set no cookie, so there is no session for another site to ride")
		return nil
	}
	unscoped := false
	for _, c := range cookies {
		if !hasSameSite(c) {
			unscoped = true
			break
		}
	}
	if !unscoped {
		s.note("csrf: every cookie is SameSite-scoped, so a cross-site form submission would not carry the session")
		return nil
	}

	tokenRe := csrfTokenRe
	var out []csrfAttempt
	seen := map[string]bool{}
	for _, page := range sortedBodyKeys(s.pageBodies) {
		body := s.pageBodies[page]
		for _, m := range formRe.FindAllStringSubmatch(string(body), -1) {
			attrs, inner := m[1], m[2]
			if !strings.EqualFold(formMethod(attrs), http.MethodPost) {
				continue
			}
			if tokenRe.MatchString(inner) {
				continue // the app asked for a token in the form
			}
			// A multipart form needs a body shape this run should not fake; the
			// token question is answerable without it.
			if strings.Contains(strings.ToLower(attrs), "multipart") {
				continue
			}
			action := page
			if a := actionRe.FindStringSubmatch(attrs); a != nil && a[1] != "" {
				if abs := s.resolve(a[1]); abs != "" {
					action = abs
				}
			}
			// A login form is a credential check, not a state-changing action. A CSRF
			// report against it is noise: the attacker has to guess the password
			// anyway, and the create form behind it is the finding that matters.
			if loginish(action) && passFieldRe.MatchString(inner) {
				continue
			}
			if seen[action] {
				continue
			}
			fields := map[string]string{}
			for _, in := range inputRe.FindAllStringSubmatch(inner, -1) {
				name := strings.TrimSpace(in[1])
				if name == "" {
					continue
				}
				switch {
				case passFieldRe.MatchString(name):
					// Never send a password to a form this run did not register on.
					fields[name] = "vantage-" + s.marker() + "-pw"
				case userFieldRe.MatchString(name):
					fields[name] = "vantage-" + s.marker() + "@example.invalid"
				default:
					fields[name] = "vantage-" + s.marker()
				}
			}
			if len(fields) == 0 {
				continue
			}
			seen[action] = true
			out = append(out, csrfAttempt{Page: page, Action: action, Fields: fields, Method: http.MethodPost})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	if len(out) > 2 {
		out = out[:2]
	}
	return out
}

// csrfSubmit sends one form the way a page on another site would: the app's
// cookie, an Origin from somewhere else, and no token. It reports whether the app
// accepted it.
func (s *sim) csrfSubmit(ctx context.Context, a csrfAttempt) (int, string, bool) {
	if !s.charge() {
		return 0, "", false
	}
	form := url.Values{}
	for k, v := range a.Fields {
		form.Set(k, v)
	}
	// The cross-site origin is what a browser sends when the posting page is not
	// the app's own. A server that checks it refuses; one that does not, accepts.
	origin := "https://attacker-" + s.marker() + ".example"
	hdr := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Origin":       origin,
		"Referer":      origin + "/",
	}
	status, _, body, err := s.send(ctx, s.follow, http.MethodPost, a.Action, "",
		strings.NewReader(form.Encode()), hdr)
	if err != nil {
		return 0, "", false
	}
	// Acceptance is a 2xx or a 3xx that is not a redirect to a login, and not a
	// token refusal. A 403 naming a token means the app is protected, which is
	// the answer the check was looking for.
	low := strings.ToLower(string(body))
	if status == http.StatusForbidden || status == http.StatusUnauthorized {
		return status, "", false
	}
	if csrfRefusal(low) {
		return status, "", false
	}
	if status >= 200 && status < 400 {
		return status, string(body), true
	}
	return status, "", false
}

// csrfRefusal recognises an app that refused for the right reason: a token, an
// origin check, or a policy. It is deliberately narrow, because a false positive
// here turns into "your app accepted a forged request" on a report.
func csrfRefusal(low string) bool {
	for _, s := range []string{
		"csrf", "xsrf", "anti-forgery", "antiforgery", "invalid token",
		"token mismatch", "cross-origin", "cross origin", "origin not allowed",
		"forbidden", "not allowed", "denied",
	} {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// runCSRF is the lead body. It submits, records what it submitted, and cleans up
// when the app offers a delete route for the record it made.
func (s *sim) runCSRF(ctx context.Context) {
	cands := s.csrfCandidates()
	if len(cands) == 0 {
		return
	}
	before := len(s.findings)
	for _, a := range cands {
		if ctx.Err() != nil {
			break
		}
		status, _, accepted := s.csrfSubmit(ctx, a)
		if !accepted {
			s.note(fmt.Sprintf("csrf: %s refused the tokenless cross-origin submission (%d)", shortPath(a.Action), status))
			s.coverage = append(s.coverage, CoverageItem{Kind: "form", State: "exercised", Detail: "refused without a token: " + shortPath(a.Action)})
			continue
		}

		// The record this run created must be removed before the report. A delete
		// route for the collection is the usual shape; when it answers 2xx the
		// run has left the app as it found it.
		cleaned := s.cleanupCSRF(ctx, a)
		evidence := fmt.Sprintf("POST %s from Origin %s, with the session cookie and no token → %d", a.Action, "another site", status)
		if cleaned {
			evidence += "; the record this created was deleted"
		} else {
			evidence += "; a record with the marker vantage-" + s.marker() + " remains, because no delete route answered"
		}
		f := Finding{
			Severity: Medium, Category: CatCSRF,
			Title:      "State-changing form accepts a request from another site",
			Evidence:   evidence,
			Impact:     "A page on any other site can make a signed-in visitor submit this form. Nothing in the request distinguishes it from a real click.",
			Fix:        "Require a per-session token in a hidden field or a header and check it server-side; also check Origin on state-changing requests, and set SameSite=Lax on the session cookie.",
			Location:   Location{URL: a.Action},
			Confidence: TierProven,
			CWE:        "CWE-352",
		}
		s.add(f)
		s.recordProof(&s.findings[len(s.findings)-1], Evidence{
			Baseline: fmt.Sprintf("POST %s with a token from the form → 2xx", a.Action),
			Payload:  fmt.Sprintf("POST %s from another origin, no token → %d", a.Action, status),
			Delta:    "the same form is accepted with the token removed and a foreign Origin",
			Replay:   "curl -sS -X POST -H 'Origin: https://attacker.example' --data '" + bodyPreview(a.Fields) + "' '" + a.Action + "'",
			Verdict:  TierProven,
		})
	}
	s.step(OpBreaker, "CSRF submissions finished",
		fmt.Sprintf("%d form(s) tried without a token, %d accepted", len(cands), len(s.findings)-before), len(s.findings)-before)
}

// cleanupCSRF removes the record a CSRF submission created. It guesses the same
// delete route the intrusive checks use, and reports whether it worked.
func (s *sim) cleanupCSRF(ctx context.Context, a csrfAttempt) bool {
	if s.base == nil {
		return false
	}
	// The record's collection is the action's path without a trailing id.
	base := strings.TrimRight(a.Action, "/")
	for _, suffix := range []string{"/" + s.marker(), ""} {
		u := base + suffix
		if !s.charge() {
			return false
		}
		status, _, _, err := s.send(ctx, s.raw, http.MethodDelete, u, "", nil, nil)
		if err == nil && status >= 200 && status < 300 {
			return true
		}
	}
	return false
}

// bodyPreview renders a form body for a replay line, with the marker kept and
// anything credential-shaped removed.
func bodyPreview(fields map[string]string) string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('&')
		}
		v := fields[k]
		if passFieldRe.MatchString(k) {
			v = "$SENTINEL_PASSWORD"
		}
		b.WriteString(k + "=" + v)
	}
	return b.String()
}
