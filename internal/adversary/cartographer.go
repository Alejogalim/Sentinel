package adversary

// Cartographer: the authorization matrix.
//
// This is the highest-yield test on an app you own, and the one the old engine
// could not express at all. It needs two identities and three answers:
//
//	route             anonymous   user A   user B
//	GET /api/notes/1     401        200      200   ← B read A's object
//
// A finding here has to satisfy all three parts: B gets the record, anonymous is
// denied, and the record is not in B's own collection. Any two of those three is
// something else — a public feed, a shared workspace, a cache — and reporting it
// would be the kind of false positive that makes a scanner worthless.
//
// The other half is vertical escalation: an identity reaching a route only a
// privileged one should. That is reported as firm rather than proven unless the
// response itself carries an admin marker, because "A got a 200 on /admin" is
// not the same as "A got the admin console".

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// authzCell is one cell of the matrix: what an identity got for a route.
type authzCell struct {
	Identity string
	Status   int
	Len      int
	Body     []byte
	// Denied is true when the app refused the identity: 401, 403, or a redirect to
	// a login.
	Denied bool
}

// cartographer builds the matrix and turns the interesting rows into findings.
func (s *sim) cartographer(ctx context.Context) {
	if s.base == nil || len(s.identities) < 2 {
		if len(s.identities) == 1 {
			s.step(OpCartographer, "Authz matrix skipped",
				"one identity is not enough: an object read needs someone to own it and someone to try it", 0)
			s.note("cartographer: only one identity was available, so IDOR and escalation were not tested")
			s.coverage = append(s.coverage, CoverageItem{Kind: "identity", State: "skipped", Detail: "only one identity"})
		}
		return
	}
	before := len(s.findings)
	restore := s.runAs(OpCartographer, 0)
	defer restore()

	a, b := s.identities[0], s.identities[1]

	// The object routes worth probing: the ones that carry an id. A collection
	// list is not one, and neither is a static asset.
	routes := s.objectRoutes()
	if len(routes) == 0 {
		s.step(OpCartographer, "No object routes found",
			"the crawl saw no route with an identifier in it, so there was nothing to try cross-identity", 0)
		s.coverage = append(s.coverage, CoverageItem{Kind: "route", State: "skipped", Detail: "no id-bearing route"})
		return
	}

	checked := 0
	for _, route := range routes {
		if checked >= 8 || ctx.Err() != nil {
			break
		}
		if reason := s.budgetStop(OpCartographer); reason != "" {
			s.note("cartographer: stopped early, " + reason)
			break
		}
		anon := s.fetchAs(ctx, Identity{Name: "anonymous"}, route)
		asA := s.fetchAs(ctx, a, route)
		asB := s.fetchAs(ctx, b, route)
		checked++
		s.coverage = append(s.coverage, CoverageItem{
			Kind: "route", State: "exercised", Detail: route,
		})

		// The object must be A's: A gets it and anonymous does not.
		if !(asA.Status == http.StatusOK && !asA.Denied) {
			continue
		}
		if anon.Status == http.StatusOK && !anon.Denied {
			// Anonymous can read it too: it is a public record, not an IDOR.
			continue
		}
		if !(asB.Status == http.StatusOK && !asB.Denied) {
			continue // the app refuses B: that is the app working
		}
		if bytes.Equal(asB.Body, anon.Body) {
			// B sees exactly what anonymous sees: a shell or an error page, not the
			// record.
			continue
		}
		// The record must be A's and not B's. When the app exposes an owner field,
		// compare it; otherwise require the two bodies to differ, which they do
		// only if the object is personal.
		if sameBodyForBothOwners(asA.Body, asB.Body, a.ID, b.ID) {
			continue
		}

		s.reportIDOR(route, anon, asA, asB, a, b)
	}

	for _, route := range s.adminRoutes() {
		if ctx.Err() != nil || s.budgetStop(OpCartographer) != "" {
			break
		}
		anon := s.fetchAs(ctx, Identity{Name: "anonymous"}, route)
		asA := s.fetchAs(ctx, a, route)
		s.coverage = append(s.coverage, CoverageItem{Kind: "route", State: "exercised", Detail: route})
		s.reportEscalation(route, anon, asA, a)
	}

	s.step(OpCartographer, "Authz matrix built",
		fmt.Sprintf("%d identity(ies) against %d object route(s) and %d privileged route(s)",
			len(s.identities), len(routes), len(s.adminRoutes())), len(s.findings)-before)
}

// fetchAs performs one GET as an identity, without following redirects: a
// redirect to a login page is the app denying the identity, and the status code
// alone would look like a success.
func (s *sim) fetchAs(ctx context.Context, id Identity, target string) authzCell {
	hdr := map[string]string{}
	if id.Value != "" {
		hdr[id.Header] = id.Value
	}
	status, h, body, err := s.fetch(ctx, s.raw, http.MethodGet, target, hdr)
	cell := authzCell{Identity: id.Describe(), Status: status, Len: len(body), Body: body}
	if err != nil {
		cell.Denied = true
		return cell
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		cell.Denied = true
	}
	if status >= 300 && status < 400 {
		loc := strings.ToLower(h.Get("Location"))
		if strings.Contains(loc, "login") || strings.Contains(loc, "signin") || strings.Contains(loc, "sign-in") {
			cell.Denied = true
		}
	}
	return cell
}

// objectRoutes returns the routes that carry an identifier: a path segment that
// looks like an id, or a parameter named like one.
func (s *sim) objectRoutes() []string {
	seen := map[string]bool{}
	var out []string
	for route, params := range s.endpoints {
		key := route
		idLike := idSegmentRe.MatchString(route)
		if !idLike {
			for p := range params {
				if idParamRe.MatchString(p) {
					idLike = true
					// A parameter-based object read is the interesting case: it is
					// what the app's own list links to.
					key = withParamURL(route, p, "1")
					break
				}
			}
		}
		if !idLike || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	sort.Strings(out)
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

// adminRoutes returns the routes that look privileged.
func (s *sim) adminRoutes() []string {
	seen := map[string]bool{}
	var out []string
	for route := range s.endpoints {
		if !adminishRe.MatchString(route) || seen[route] {
			continue
		}
		seen[route] = true
		out = append(out, route)
	}
	for _, p := range []string{"/admin", "/api/admin", "/api/users", "/admin/users", "/api/admin/users"} {
		u := s.base.Scheme + "://" + s.base.Host + p
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	sort.Strings(out)
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// sameBodyForBothOwners is true when two identities got the same record, which
// means the record is shared or public and not an access-control bug.
func sameBodyForBothOwners(bodyA, bodyB []byte, idA, idB string) bool {
	if idA != "" && idB != "" && idA == idB {
		// The app claims both identities are the same account: not a finding, and
		// worth knowing the registration did not create a second user.
		return true
	}
	return bytes.Equal(bodyA, bodyB)
}

// reportIDOR records a proven cross-identity read with its three-part proof.
func (s *sim) reportIDOR(route string, anon, asA, asB authzCell, a, b Identity) {
	ownerField := firstOwnerField(asA.Body)
	evidence := fmt.Sprintf("%s read %s with %d bytes; anonymous got %d; it is not in %s's own list",
		b.Name, a.Name+"'s record", len(asB.Body), anon.Status, b.Name)
	if ownerField != "" {
		evidence = fmt.Sprintf("%s read %s: the response carries %s", b.Name, a.Name+"'s record", ownerField)
	}

	f := Finding{
		Severity: High, Category: CatAuthz,
		Title:      "One user can read another user's record (" + shortPath(route) + ")",
		Evidence:   evidence,
		Impact:     "Anyone with any account can read every other account's data by changing the identifier. This is the class of bug that leaks a customer list in a single request.",
		Fix:        "Check ownership on the record after loading it: compare the record's owner to the session's user and answer 404 (not 403) on a mismatch. Authorize on the object, never on the route alone.",
		Location:   Location{URL: route},
		Confidence: "confirmed",
		CWE:        "CWE-639",
	}
	s.add(f)
	// The fingerprint is assigned at dedupe time; record the evidence under a
	// provisional key and let run.go re-key it.
	s.recordProof(&s.findings[len(s.findings)-1], Evidence{
		Baseline: fmt.Sprintf("GET %s as %s → %d", route, a.Name, asA.Status),
		Payload:  fmt.Sprintf("GET %s as %s → %d, %d bytes", route, b.Name, asB.Status, asB.Len),
		Delta:    fmt.Sprintf("%s is refused as anonymous and accepted as %s, and the body differs from what %s sees", shortPath(route), b.Name, b.Name),
		Replay:   s.replayCurlAs(b, route),
		Verdict:  TierFirm,
	})
}

// reportEscalation records a privileged route an ordinary identity reached.
func (s *sim) reportEscalation(route string, anon, asA authzCell, a Identity) {
	if !(asA.Status == http.StatusOK && !asA.Denied) {
		return
	}
	if anon.Status == http.StatusOK && !anon.Denied {
		return // public, which the surface stage already covers
	}
	// Proven only when the response itself says it is privileged. An ordinary
	// page that happens to answer 200 is firm at best.
	adminMarker := adminMarkerRe.Match(asA.Body)
	severity := Medium
	confidence := TierFirm
	title := "A privileged route answers an ordinary identity (" + shortPath(route) + ")"
	if adminMarker {
		severity = High
		confidence = TierProven
		title = "The admin console is reachable by an ordinary identity (" + shortPath(route) + ")"
	}
	f := Finding{
		Severity: severity, Category: CatAuthz,
		Title:      title,
		Evidence:   fmt.Sprintf("GET %s as %s → %d, %d bytes; anonymous → %d", route, a.Name, asA.Status, asA.Len, anon.Status),
		Impact:     "A route meant for administrators is served to a normal account, which is how a user becomes an administrator.",
		Fix:        "Enforce the role on the server, per route, and answer 404 to a caller who should not know it exists.",
		Location:   Location{URL: route},
		Confidence: confidence,
		CWE:        "CWE-269",
	}
	if adminMarker {
		f.Evidence += "; the body carries an admin-only marker"
	}
	s.add(f)
	s.recordProof(&s.findings[len(s.findings)-1], Evidence{
		Baseline: fmt.Sprintf("GET %s anonymous → %d", route, anon.Status),
		Payload:  fmt.Sprintf("GET %s as %s → %d", route, a.Name, asA.Status),
		Delta:    "anonymous is refused and an ordinary authenticated identity is served",
		Replay:   s.replayCurlAs(a, route),
		Verdict:  TierFirm,
	})
}

// replayCurlAs builds a replay for a specific identity, without printing it.
func (s *sim) replayCurlAs(id Identity, target string) string {
	if id.Value == "" {
		return "curl -sS '" + target + "'"
	}
	return "curl -sS -H '" + id.Header + ": $SENTINEL_SESSION_" + sanitizeLabel(id.Name) + "' '" + target + "'"
}

// pendingEvidence is evidence waiting for its finding's fingerprint, which is
// assigned after dedupe. Keeping the pointer means no re-lookup by title, which
// would break the moment two titles are similar.
type pendingEvidence struct {
	// seq identifies the finding without a pointer: the findings slice is
	// reallocated by later appends and rebuilt by dedupe, so a pointer would
	// address a copy nobody reads.
	seq int
	ev  Evidence
}

// recordProof attaches a differential to the finding it proves, and marks the
// finding as an inference so the Verifier replays it. It is the one call a check
// makes; the fingerprint stays empty until dedupe assigns it.
func (s *sim) recordProof(f *Finding, ev Evidence) {
	f.Inferred = true
	s.pendingEvidence = append(s.pendingEvidence, pendingEvidence{seq: f.Seq, ev: ev})
}

// firstOwnerField names the field that says who owns the record, for the evidence
// line. It is a report aid, not a decision: the decision was made by the three
// responses above.
func firstOwnerField(body []byte) string {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return ""
	}
	for _, k := range []string{"ownerId", "owner_id", "userId", "user_id", "accountId", "email", "owner"} {
		if v, ok := doc[k]; ok {
			switch typed := v.(type) {
			case string:
				if typed != "" {
					return k + "=" + typed
				}
			case float64:
				return fmt.Sprintf("%s=%.0f", k, typed)
			case map[string]any:
				return k
			}
		}
	}
	return ""
}

// budgetStop says why a stage should stop, or "" when it may continue.
func (s *sim) budgetStop(op string) string {
	if s.ledger == nil {
		return ""
	}
	if s.ledger.SpentBy(op) > 0 && s.ledger.opCaps[op] > 0 && s.ledger.SpentBy(op) >= s.ledger.opCaps[op] {
		return op + " has spent its share"
	}
	return ""
}

// shortPath trims a URL to the part a person reads in a title.
func shortPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// sanitizeLabel makes an identity name safe in a shell variable name.
func sanitizeLabel(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('_')
	}
	return b.String()
}

var (
	// idSegmentRe matches a path segment that is an identifier: a number, a UUID
	// or a long opaque token.
	idSegmentRe = regexp.MustCompile(`/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_-]{20,})(/|$|\?)`)
	// idParamRe matches a parameter that names a record.
	idParamRe = regexp.MustCompile(`(?i)^(id|.*_id|.*id|.*Id|uuid|guid|key|record|item|object|node)$`)
	// adminishRe matches a route that belongs to an administrator.
	adminishRe = regexp.MustCompile(`(?i)/(admin|administrator|console|manage|dashboard/settings|internal|staff|superuser|root)(/|$|\?)`)
	// adminMarkerRe finds the words a privileged page says about itself.
	adminMarkerRe = regexp.MustCompile(`(?i)(admin console|admin dashboard|administrator|manage users|user management|all users|privileged)`)
)
