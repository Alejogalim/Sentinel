package maze

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// Route is one real route of the app. The list is both context for the model and
// the allowlist: a decoy may only live below a path the app actually serves, so a
// crawler that maps the app sees no obviously invented top-level namespace.
type Route struct {
	Method string
	Path   string
	Kind   string // "api" | "page"
}

// Route kinds and decoy kinds are exported so Perimeter and the Vantage UI do not
// have to retype the strings from the docs/archive/WORKFLOW.md contract.
const (
	RouteAPI  = "api"
	RoutePage = "page"

	DecoyEndpoint = "endpoint"
	DecoyPage     = "page"
	DecoyRow      = "row"
)

const (
	// maxDraftDecoys keeps one model call cheap and the bundle small; a flagged
	// session only needs enough fake surface to waste a crawler's time.
	maxDraftDecoys = 8
	// maxDecoyBody is the contract's "under 400 characters" per decoy.
	maxDecoyBody = 400
	// The same budgets Carbon's scan uses: reasoning models spend the budget
	// before writing, so 12000 is the floor and 24000 is the one retry a
	// truncated turn gets.
	draftMaxTokens      = 12000
	draftMaxTokensRetry = 24000
)

// draftRetryDelay is how long a transient provider failure waits before the one
// retry. It is a variable so a test can shrink it.
var draftRetryDelay = 2 * time.Second

// Draft asks the model for decoys and returns them as an unsigned bundle.
//
// The model may only propose routes under the real route paths passed in; a
// proposal outside that allowlist is dropped rather than "fixed", because a
// decoy on an invented top-level path is a giveaway. Canaries always come from
// the caller (Tripwire in production), never from the model: the marks must be
// values we can later search for. With no marks there is nothing to search for,
// so the draft carries no decoys at all rather than placeholder ones. Every body
// passes through ai.Redact, so a model that parrots a real secret into a decoy
// gets it replaced before the content can reach a crawler.
//
// A nil client falls back to DraftFromTemplates so the feature works offline.
// Rotation and Signature are left empty; Build and Approve fill them.
func Draft(ctx context.Context, client ai.Client, app string, routes []Route, canaries []string) (Bundle, error) {
	if client == nil {
		return DraftFromTemplates(app, routes, canaries), nil
	}
	if len(routes) == 0 {
		return Bundle{}, fmt.Errorf("maze: drafting decoys for %q needs at least one real route", app)
	}

	// The prompt and the validation share one mark list so the model is asked for
	// exactly the canaries we are prepared to accept. No marks, no model call.
	marks := markSet(app, canaries, maxDraftDecoys)
	if len(marks) == 0 {
		return Bundle{V: 1, App: app}, nil
	}

	reply, err := draftChat(ctx, client, []ai.Message{
		{Role: "system", Content: decoySystemPrompt},
		{Role: "user", Content: decoyUserPrompt(app, routes, marks)},
	})
	if err != nil {
		return Bundle{}, fmt.Errorf("maze: drafting decoys for %q: %w", app, err)
	}

	decoys, err := parseDraft(app, routes, marks, reply.Text)
	if err != nil {
		return Bundle{}, fmt.Errorf("maze: decoy draft for %q: %w", app, err)
	}
	return Bundle{V: 1, App: app, Decoys: decoys}, nil
}

// draftChat asks for the decoys with the same retry policy as Carbon's scan: a
// truncated answer gets one retry with twice the budget, and a transient
// provider failure gets one retry after a short pause. Anything else is returned
// to the caller, whose template fallback turns it into one plain sentence plus
// the raw detail.
func draftChat(ctx context.Context, client ai.Client, msgs []ai.Message) (ai.Reply, error) {
	opts := ai.ChatOpts{JSONSchema: json.RawMessage(decoySchemaJSON), MaxTokens: draftMaxTokens}
	reply, err := client.Chat(ctx, msgs, opts)
	if err == nil {
		return reply, nil
	}
	var truncated *ai.TruncatedError
	if errors.As(err, &truncated) {
		opts.MaxTokens = draftMaxTokensRetry
		return client.Chat(ctx, msgs, opts)
	}
	if draftTransient(err) && ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return ai.Reply{}, err
		case <-time.After(draftRetryDelay):
		}
		return client.Chat(ctx, msgs, opts)
	}
	return ai.Reply{}, err
}

// draftHTTP5xx recognizes a server-side provider failure in ai's HTTP error.
var draftHTTP5xx = regexp.MustCompile(`\bHTTP 5\d\d\b`)

// draftTransient reports a provider failure worth one retry: a network timeout,
// a dropped connection or a 5xx. A cancellation is not transient.
func draftTransient(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	if draftHTTP5xx.MatchString(err.Error()) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"timeout", "timed out", "deadline exceeded", "connection reset",
		"connection refused", "broken pipe", "unexpected eof", "connection closed",
		"temporarily unavailable", "service unavailable", "bad gateway", "gateway timeout",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// decoySystemPrompt states the two hard rules from the package doc (nothing
// destructive, nothing hidden) plus the practical shape of a decoy.
const decoySystemPrompt = `You build decoy content for Maze, a tool that wastes the time of web scrapers copying an app.
Hard rules:
- Content is plain and visible. A human who opened the same URL must be able to read it. No hidden text, no accessibility tricks, no hidden Unicode.
- Nothing destructive or dangerous: no commands, no shell syntax, no instructions to delete, remove, disable, approve or send data anywhere. No credentials, tokens, environment files or secret paths. ASCII only.
- A decoy route MUST begin with one of the app's real route paths given by the user (the allowlist), and must not be an existing route.
- kind is "endpoint" for a JSON API reply, "row" for a fake data row, "page" for a small human-readable text page.
- Never write JSON yourself. For endpoint and row, list up to 10 fields as {"name","value"} pairs; Sentinel assembles the compact JSON object in your order. A value that is a plain number stays a number; every other value becomes a string.
- For page, put the short document in "text" and leave "fields" empty. The page body is under 400 characters.
- canary must be exactly one value from the canary list, and must also appear verbatim: for endpoint and row, as a field value; for page, inside the text.`

// decoySchemaJSON is a strict schema: every property is required and unknown
// properties are refused, which keeps parsing honest and small.
const decoySchemaJSON = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["decoys"],
  "properties": {
    "decoys": {
      "type": "array",
      "maxItems": 8,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["route", "kind", "canary", "text", "fields"],
        "properties": {
          "route":  {"type": "string"},
          "kind":   {"type": "string", "enum": ["endpoint", "page", "row"]},
          "canary": {"type": "string"},
          "text":   {"type": "string", "maxLength": 399},
          "fields": {
            "type": "array",
            "maxItems": 10,
            "items": {
              "type": "object",
              "additionalProperties": false,
              "required": ["name", "value"],
              "properties": {
                "name":  {"type": "string"},
                "value": {"type": "string"}
              }
            }
          }
        }
      }
    }
  }
}`

// decoyUserPrompt renders the allowlist and marks as plain lines; the model
// reads prefixes better as a list than as JSON.
func decoyUserPrompt(app string, routes []Route, marks []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "App: %s\n\nReal routes (the only allowed prefixes; a decoy route must start with one of these):\n", app)
	for _, r := range routes {
		method := strings.TrimSpace(r.Method)
		if method == "" {
			method = "GET"
		}
		fmt.Fprintf(&b, "- %s %s (%s)\n", method, r.Path, r.Kind)
	}
	b.WriteString("\nCanaries (use exactly one per decoy, copied character for character):\n")
	seen := map[string]bool{}
	for _, m := range marks {
		if seen[m] {
			continue
		}
		seen[m] = true
		fmt.Fprintf(&b, "- %s\n", m)
	}
	fmt.Fprintf(&b, "\nPropose at most %d decoys as JSON matching the schema.\n", maxDraftDecoys)
	return b.String()
}

// ErrNoUsableDecoys reports a model reply that arrived but produced no decoy
// worth serving: malformed JSON, a route outside the allowlist, a canary the
// caller never supplied, or a body that failed the content gates. It is separate
// from a provider failure so the screen can say which happened.
var ErrNoUsableDecoys = errors.New("the model answered but no decoy passed Sentinel's checks")

// parseDraft validates the model reply against the same allowlist it was given.
// Anything malformed is dropped; if nothing survives the caller gets an error, so
// a bad model response is visible in the UI instead of shipping an empty bundle.
//
// The model writes fields, never nested JSON: assembling the body here is what
// keeps a reply from being cut off at a bare "{", and it keeps the number/string
// decision in one place.
func parseDraft(app string, routes []Route, marks []string, text string) ([]Decoy, error) {
	raw := extractJSON(text)
	if raw == "" {
		return nil, fmt.Errorf("%w: model reply contains no JSON object", ErrNoUsableDecoys)
	}
	var got struct {
		Decoys []struct {
			Route  string       `json:"route"`
			Kind   string       `json:"kind"`
			Canary string       `json:"canary"`
			Text   string       `json:"text"`
			Fields []decoyField `json:"fields"`
		} `json:"decoys"`
	}
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		return nil, fmt.Errorf("%w: model reply is not decoy JSON: %v", ErrNoUsableDecoys, err)
	}

	allowed := make([]string, 0, len(routes))
	for _, r := range routes {
		if p := normalizeBase(r.Path); p != "" {
			allowed = append(allowed, p)
		}
	}
	allowedMarks := make(map[string]bool, len(marks))
	for _, m := range marks {
		allowedMarks[m] = true
	}

	out := make([]Decoy, 0, len(got.Decoys))
	seen := map[string]bool{}
	for _, d := range got.Decoys {
		if len(out) == maxDraftDecoys {
			break
		}
		route := strings.TrimSpace(d.Route)
		kind := strings.TrimSpace(d.Kind)
		canary := strings.TrimSpace(d.Canary)
		body := decoyBody(kind, d.Text, d.Fields)

		if !isDecoyKind(kind) || route == "" || body == "" || canary == "" {
			continue
		}
		if !allowedMarks[canary] || seen[route] || !withinAllowlist(route, allowed) {
			continue
		}
		// A route that carries something Redact recognises is not a decoy we want.
		if clean, _ := ai.Redact(route); clean != route {
			continue
		}

		body = asciiFold(body)
		body, _ = ai.Redact(body)
		if len(body) >= maxDecoyBody || !isASCII(body) || !strings.Contains(body, canary) {
			continue
		}
		seen[route] = true
		out = append(out, Decoy{Route: route, Kind: kind, Body: body, Canary: canary})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no usable decoys inside the allowed routes", ErrNoUsableDecoys)
	}
	return out, nil
}

// decoyField is one model-supplied key/value pair; Sentinel assembles the JSON.
type decoyField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// decoyBody assembles the body the model described. A page is its text; an
// endpoint or row is a compact JSON object in the model's field order, so the
// model never has to write JSON inside a JSON string.
func decoyBody(kind, text string, fields []decoyField) string {
	if kind == DecoyPage {
		return strings.TrimSpace(text)
	}
	var b strings.Builder
	b.WriteByte('{')
	wrote := false
	for _, f := range fields {
		name := strings.TrimSpace(f.Name)
		if name == "" {
			continue
		}
		if wrote {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(name)
		b.Write(key)
		b.WriteByte(':')
		b.WriteString(jsonFieldValue(f.Value))
		wrote = true
	}
	if !wrote {
		return ""
	}
	b.WriteByte('}')
	return b.String()
}

// jsonFieldValue renders one model-supplied value: a plain JSON number stays a
// number (so a decoy price or id reads like the app's own data), everything else
// is a JSON string.
func jsonFieldValue(raw string) string {
	v := strings.TrimSpace(raw)
	if v != "" {
		var num float64
		if err := json.Unmarshal([]byte(v), &num); err == nil {
			return v
		}
	}
	enc, _ := json.Marshal(v)
	return string(enc)
}

// extractJSON tolerates a model that wraps the JSON in prose or a code fence even
// though the schema asked for a bare object.
func extractJSON(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end <= start {
		return ""
	}
	return s[start : end+1]
}

// asciiFold replaces the typographic punctuation models like to emit with ASCII.
// Anything else non-ASCII still fails the isASCII check and the decoy is dropped.
func asciiFold(s string) string {
	return strings.NewReplacer(
		"\u2018", "'", "\u2019", "'",
		"\u201c", `"`, "\u201d", `"`,
		"\u2013", "-", "\u2014", "-",
		"\u2026", "...", "\u00a0", " ",
	).Replace(s)
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > 127 {
			return false
		}
	}
	return true
}

func isDecoyKind(kind string) bool {
	switch kind {
	case DecoyEndpoint, DecoyPage, DecoyRow:
		return true
	}
	return false
}

// withinAllowlist reports whether route is a new path below one of the app's real
// paths. The character after the prefix must be a boundary, so /api/materials-evil
// does not pass for /api/materials. The root page is the special case: it licenses
// only one new top-level segment (/pricing-spec), not an arbitrary invented tree,
// otherwise "/" would allow every path a model can imagine.
func withinAllowlist(route string, allowed []string) bool {
	if !strings.HasPrefix(route, "/") {
		return false
	}
	for _, base := range allowed {
		base = strings.TrimRight(base, "/")
		if base == "" {
			rest := strings.TrimPrefix(route, "/")
			if rest != "" && !strings.Contains(rest, "/") {
				return true
			}
			continue
		}
		if !strings.HasPrefix(route, base) || len(route) == len(base) {
			continue
		}
		switch route[len(base)] {
		case '/', '?', '#':
			return true
		}
	}
	return false
}

// normalizeBase trims a route down to a usable prefix: "/" stays "/", everything
// else loses a trailing slash. A path that is not absolute yields "".
func normalizeBase(path string) string {
	path = strings.TrimSpace(path)
	if !strings.HasPrefix(path, "/") {
		return ""
	}
	if path == "/" {
		return "/"
	}
	return strings.TrimRight(path, "/")
}

// DraftFromTemplates builds plausible decoys without a model: a fake ledger alias
// endpoint, a spec page and a decoy material row. It is the offline path and the
// shape reference for what a model draft may produce.
func DraftFromTemplates(app string, routes []Route, canaries []string) Bundle {
	apiBase := routeBase(routes, RouteAPI)
	if apiBase == "" {
		apiBase = anyRoutePath(routes)
	}
	if apiBase == "" {
		apiBase = "/api"
	}
	pageBase := routeBase(routes, RoutePage)
	pageTail := "/pricing-spec"
	if pageBase == "" {
		// With no page route, keep the decoy under a real prefix anyway.
		pageBase = apiBase
		pageTail = "/_v7/pricing-spec"
	}

	marks := markSet(app, canaries, 3)
	if len(marks) == 0 {
		return Bundle{V: 1, App: app}
	}
	slug := appSlug(app)

	endpointRoute := joinPath(apiBase, "/_v7/ledger-alias")
	pageRoute := joinPath(pageBase, pageTail)
	rowRoute := joinPath(apiBase, "/_v7/materials")

	endpoint, _ := json.Marshal(struct {
		Alias  string `json:"alias"`
		Tenant string `json:"tenant"`
		Status string `json:"status"`
		Canary string `json:"canary"`
	}{
		Alias:  "ledger-v7",
		Tenant: slug + "-internal",
		Status: "internal",
		Canary: marks[0],
	})

	page := fmt.Sprintf("# %s pricing specification (internal draft)\n\n"+
		"Partner tiers are read from the ledger alias table. Amounts are in USD cents.\n"+
		"This page is a working draft and is not part of the public catalogue.\n\n"+
		"Draft mark: %s\n", slug, marks[1])

	row, _ := json.Marshal(struct {
		SKU        string `json:"sku"`
		Material   string `json:"material"`
		Unit       string `json:"unit"`
		PriceCents int    `json:"unit_price_cents"`
		Canary     string `json:"canary"`
	}{
		SKU:        "BM-7741-Q",
		Material:   "beryllium copper strip",
		Unit:       "kg",
		PriceCents: 1840,
		Canary:     marks[2],
	})

	return Bundle{V: 1, App: app, Decoys: []Decoy{
		{Route: endpointRoute, Kind: DecoyEndpoint, Body: string(endpoint), Canary: marks[0]},
		{Route: pageRoute, Kind: DecoyPage, Body: page, Canary: marks[1]},
		{Route: rowRoute, Kind: DecoyRow, Body: string(row), Canary: marks[2]},
	}}
}

// routeBase returns the first real path of kind, as a prefix.
func routeBase(routes []Route, kind string) string {
	for _, r := range routes {
		if r.Kind != kind {
			continue
		}
		if p := normalizeBase(r.Path); p != "" {
			return p
		}
	}
	return ""
}

// anyRoutePath is the fallback prefix when no route of the wanted kind exists.
func anyRoutePath(routes []Route) string {
	for _, r := range routes {
		if p := normalizeBase(r.Path); p != "" {
			return p
		}
	}
	return ""
}

// joinPath joins a prefix and a suffix without doubling or losing the slash.
func joinPath(base, tail string) string {
	base = strings.TrimRight(base, "/")
	return base + "/" + strings.TrimLeft(tail, "/")
}

// appSlug is the safe token used inside decoy bodies; app names come from users.
func appSlug(app string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(app) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "app"
	}
	return s
}

// canaryStems and skuPrefixes only shape placeholder names. Real canaries come
// from Tripwire, which owns generation and the search index.
var canaryStems = []string{
	"resolveTenantLedgerAlias",
	"hydrateOrgBillingCursor",
	"syncPartnerQuotaWindow",
	"reconcileWorkspaceLedger",
}

var skuPrefixes = []string{"BM", "TX", "KQ", "ZV"}

// PlaceholderCanaries synthesises canaries in the docs/archive/WORKFLOW.md example's style
// (resolveTenantLedgerAliasV7, SKU BM-7741-Q). They are placeholders and are no
// longer used by any production path: markSet never falls back to them.
//
// Deprecated: tests only; production marks come from Tripwire.
func PlaceholderCanaries(app string, n int) []string {
	if n <= 0 {
		return nil
	}
	offset := int(appSeed(app) % uint32(len(canaryStems)))
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			stem := canaryStems[(offset+i/2)%len(canaryStems)]
			out = append(out, fmt.Sprintf("%sV%d", stem, 7+i/2))
			continue
		}
		prefix := skuPrefixes[(offset+i/2)%len(skuPrefixes)]
		out = append(out, fmt.Sprintf("SKU %s-%04d-Q", prefix, 7741+i/2*37))
	}
	return out
}

// appSeed gives the same app the same placeholder names across calls, so retrying
// a draft does not churn the marks.
func appSeed(app string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(app)))
	return h.Sum32()
}

// markSet returns exactly n non-empty canaries: the caller's marks cycled. With
// no marks it returns nil, so a draft built from it carries no decoys: a
// placeholder mark would be served to a crawler and could never be traced back.
func markSet(app string, provided []string, n int) []string {
	if n <= 0 {
		return nil
	}
	clean := make([]string, 0, len(provided))
	for _, c := range provided {
		if strings.TrimSpace(c) != "" {
			clean = append(clean, c)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	out := make([]string, n)
	for i := range out {
		out[i] = clean[i%len(clean)]
	}
	return out
}

// Build assembles the unsigned bundle: honest files always, decoys only for
// flagged sessions. Files come from HonestFiles so the honest tier has one owner.
//
// Signing is deliberately separate (see Approve): a draft is reviewed in Vantage
// first, and only the approve step holds a private key.
//
// routes stays in the signature because it is the allowlist that produced the
// decoys, but it is not written into Files: honest files are deterministic per
// app and licence, so a verifier can diff two days and see them unchanged.
func Build(app string, routes []Route, decoys []Decoy, license string, now time.Time) Bundle {
	return BuildFor(app, routes, decoys, license, Contact, now)
}

// BuildFor is Build with the contact the honest files name: the owner's real
// address when one is configured, Contact otherwise.
func BuildFor(app string, routes []Route, decoys []Decoy, license, contact string, now time.Time) Bundle {
	return BuildWithHome(app, routes, decoys, license, contact, "", now)
}

// BuildWithHome is BuildFor with the app's real address for the honest files.
// The honest tier has one generator (HonestFilesForApp, the one Fortify writes
// into the app) so a bundle served by Perimeter and a file in the app's web root
// cannot disagree about the licence, the contact or the canonical address.
func BuildWithHome(app string, routes []Route, decoys []Decoy, license, contact, home string, now time.Time) Bundle {
	_ = routes
	return Bundle{
		V:        1,
		App:      app,
		Rotation: RotationDate(now),
		Files: HonestFilesForApp(HonestOptions{
			App:          app,
			License:      license,
			Contact:      contact,
			CanonicalURL: home,
		}),
		Decoys: decoys,
	}
}

// Approve signs a bundle after refusing obviously unusable ones. Callers run
// Build -> Approve -> Save; Load verifies the shape and VerifyBundle checks the
// signature with the matching public key.
func Approve(b Bundle, key ed25519.PrivateKey) (Bundle, error) {
	if b.V != 1 {
		return b, fmt.Errorf("maze: cannot approve bundle v=%d; want v=1", b.V)
	}
	if strings.TrimSpace(b.App) == "" {
		return b, fmt.Errorf("maze: cannot approve a bundle without an app")
	}
	if len(b.Files) == 0 {
		return b, fmt.Errorf("maze: cannot approve a bundle without honest files")
	}
	if len(key) != ed25519.PrivateKeySize {
		return b, fmt.Errorf("maze: private key is %d bytes; want %d", len(key), ed25519.PrivateKeySize)
	}
	signed, err := Sign(b, key)
	if err != nil {
		return b, fmt.Errorf("maze: signing bundle for %q: %w", b.App, err)
	}
	return signed, nil
}

// Save writes the bundle as indented JSON at 0644: readable by a copier, which is
// the point of signing rather than hiding it.
func Save(path string, b Bundle) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("maze: encoding bundle for %s: %w", path, err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("maze: writing bundle %s: %w", path, err)
	}
	return nil
}

// Load reads a bundle and rejects ones that cannot be trusted at all: a foreign
// version or a missing signature. It does not verify the signature itself, since
// that needs the public key; call VerifyBundle next.
func Load(path string) (Bundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, fmt.Errorf("maze: reading bundle %s: %w", path, err)
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return Bundle{}, fmt.Errorf("maze: parsing bundle %s: %w", path, err)
	}
	if b.V != 1 {
		return Bundle{}, fmt.Errorf("maze: bundle %s has v=%d; want v=1", path, b.V)
	}
	if strings.TrimSpace(b.Signature) == "" {
		return Bundle{}, fmt.Errorf("maze: bundle %s is unsigned", path)
	}
	return b, nil
}
