package dragnet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// probeSpec is one well-known path a deployed site should not serve. A hit needs
// status 200 and a body that matches re. HTML bodies are rejected unless htmlOK,
// because SPA catch-alls answer every path with the app shell.
type probeSpec struct {
	path   string
	sev    Severity
	cat    Category
	kind   string
	re     *regexp.Regexp
	htmlOK bool
	why    string
}

var probeSpecs = []probeSpec{
	{path: "/.env", sev: Critical, cat: CatSecret, kind: "an env file", re: regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`),
		why: "A live .env file exposes every secret it holds to anyone who requests the URL."},
	{path: "/.env.production", sev: Critical, cat: CatSecret, kind: "an env file", re: regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`),
		why: "A live .env file exposes every secret it holds to anyone who requests the URL."},
	{path: "/.git/HEAD", sev: Critical, cat: CatDebug, kind: "a git HEAD", re: regexp.MustCompile(`^ref: refs/`),
		why: "A public .git folder lets anyone download the full source history, including secrets deleted later."},
	{path: "/.git/config", sev: Critical, cat: CatDebug, kind: "a git config", re: regexp.MustCompile(`\[core\]`),
		why: "A public .git folder lets anyone download the full source history, including secrets deleted later."},
	{path: "/.DS_Store", sev: High, cat: CatDebug, kind: "a .DS_Store file", re: regexp.MustCompile(`^\x00\x00\x00\x01Bud1`),
		why: "A .DS_Store file lists the names of every file in its folder, which maps the server layout."},
	{path: "/.npmrc", sev: Critical, cat: CatSecret, kind: "an npm config", re: regexp.MustCompile(`_authToken|//registry`),
		why: "An npm config with a token lets anyone publish or install from your private registry as you."},
	{path: "/terraform.tfstate", sev: Critical, cat: CatSecret, kind: "a Terraform state", re: regexp.MustCompile(`"terraform_version"`),
		why: "Terraform state holds resource attributes in plain text, often including passwords and keys."},
	{path: "/backup.zip", sev: High, cat: CatSecret, kind: "a zip archive", re: regexp.MustCompile(`^PK\x03\x04`),
		why: "A public backup archive hands over the whole site, including its config and secrets."},
	{path: "/backup.sql", sev: High, cat: CatSecret, kind: "a SQL dump", re: regexp.MustCompile(`-- (?:MySQL|MariaDB|PostgreSQL)(?: database)? dump`),
		why: "A public database dump hands over every user row and the schema."},
	{path: "/dump.sql", sev: High, cat: CatSecret, kind: "a SQL dump", re: regexp.MustCompile(`-- (?:MySQL|MariaDB|PostgreSQL)(?: database)? dump`),
		why: "A public database dump hands over every user row and the schema."},
	{path: "/db.sqlite", sev: High, cat: CatSecret, kind: "a SQLite database", re: regexp.MustCompile(`^SQLite format 3\x00`),
		why: "A public SQLite file hands over every row it stores."},
	{path: "/server-status", sev: High, cat: CatDebug, kind: "an Apache status page", re: regexp.MustCompile(`Apache Server Status`), htmlOK: true,
		why: "Apache server-status shows live request details, client addresses and the server layout."},
	{path: "/actuator/env", sev: High, cat: CatDebug, kind: "a Spring env dump", re: regexp.MustCompile(`"propertySources"`),
		why: "Spring's env endpoint returns configuration values, which often include passwords and keys."},
	{path: "/phpinfo.php", sev: High, cat: CatDebug, kind: "a phpinfo page", re: regexp.MustCompile(`PHP Version`), htmlOK: true,
		why: "phpinfo prints the server's full configuration, paths and environment variables."},
}

// probeAPIDocPaths are API description documents. They are reported together,
// once, as an endpoint map.
var probeAPIDocPaths = []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/docs"}

var (
	probeAPIDocRe = regexp.MustCompile(`"openapi"\s*:\s*"3|"swagger"\s*:\s*"2`)
	probeHTMLRe   = regexp.MustCompile(`(?i)<html|<!doctype|<body|<head`)
	probeSlugRe   = regexp.MustCompile(`[^a-z0-9]+`)
)

// probeFindings checks the origin root of a deployed site for paths it should
// not serve. get fetches one absolute URL and returns its status and body; the
// caller supplies the transport and its timeouts. Probes run in order and stop
// when ctx is done. Findings never include body content.
func probeFindings(ctx context.Context, base *url.URL, get func(ctx context.Context, u string) (status int, body []byte, err error)) []Finding {
	if base == nil || base.Host == "" || get == nil {
		return nil
	}
	origin := url.URL{Scheme: base.Scheme, Host: base.Host}
	var out []Finding
	for _, spec := range probeSpecs {
		if ctx.Err() != nil {
			return out
		}
		u := origin
		u.Path = spec.path
		full := u.String()
		status, body, err := get(ctx, full)
		if err != nil || status != 200 || (!spec.htmlOK && probeIsHTML(body)) || !spec.re.Match(body) {
			continue
		}
		out = append(out, Finding{
			Severity: spec.sev,
			Category: spec.cat,
			Rule:     probeRule(spec.path),
			Location: Location{URL: full},
			Evidence: redactEvidence(fmt.Sprintf("%s returned 200 with %s", spec.path, spec.kind)),
			Why:      spec.why,
			Fix:      probeFix(spec.cat),
			Autofix:  false,
		})
	}
	if f, ok := probeAPIDocs(ctx, origin, get); ok {
		out = append(out, f)
	}
	if f, ok := probeGraphQL(ctx, origin, get); ok {
		out = append(out, f)
	}
	return out
}

// probeAPIDocs reports public OpenAPI or Swagger documents as one endpoint-map
// finding. The path count comes from the largest document, when it parses.
func probeAPIDocs(ctx context.Context, origin url.URL, get func(ctx context.Context, u string) (int, []byte, error)) (Finding, bool) {
	var hits []string
	var first string
	paths := -1
	for _, p := range probeAPIDocPaths {
		if ctx.Err() != nil {
			break
		}
		u := origin
		u.Path = p
		full := u.String()
		status, body, err := get(ctx, full)
		if err != nil || status != 200 || probeIsHTML(body) || !probeAPIDocRe.Match(body) {
			continue
		}
		hits = append(hits, p)
		if first == "" {
			first = full
		}
		if n, ok := probeCountPaths(body); ok && n > paths {
			paths = n
		}
	}
	if len(hits) == 0 {
		return Finding{}, false
	}
	ev := fmt.Sprintf("API docs at %s are public", strings.Join(hits, ", "))
	if paths >= 0 {
		ev = fmt.Sprintf("API docs at %s are public and list %d paths", strings.Join(hits, ", "), paths)
	}
	return Finding{
		Severity: Medium,
		Category: CatEndpoints,
		Rule:     "probe.apidocs",
		Location: Location{URL: first},
		Evidence: redactEvidence(ev),
		Why:      "Public API docs list every endpoint, including the ones the UI never calls.",
		Fix:      "Serve API docs only in development, or put them behind auth.",
		Autofix:  false,
	}, true
}

// probeRule names a probe's finding by its path, so a rule id stays stable when
// the wording changes: /.git/HEAD is probe.git-head.
func probeRule(p string) string {
	return "probe." + strings.Trim(probeSlugRe.ReplaceAllString(strings.ToLower(p), "-"), "-")
}

// probeGraphQL asks /graphql for __typename and nothing else. A JSON answer with
// data.__typename means the endpoint answers anonymous queries. Introspection is
// never sent.
func probeGraphQL(ctx context.Context, origin url.URL, get func(ctx context.Context, u string) (int, []byte, error)) (Finding, bool) {
	u := origin
	u.Path = "/graphql"
	u.RawQuery = url.Values{"query": {"{__typename}"}}.Encode()
	full := u.String()
	status, body, err := get(ctx, full)
	if err != nil || status != 200 || probeIsHTML(body) {
		return Finding{}, false
	}
	var doc struct {
		Data struct {
			Typename *string `json:"__typename"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &doc) != nil || doc.Data.Typename == nil {
		return Finding{}, false
	}
	return Finding{
		Severity: Low,
		Category: CatEndpoints,
		Rule:     "probe.graphql",
		Location: Location{URL: full},
		Evidence: redactEvidence("GraphQL answers a __typename query at /graphql"),
		Why:      "A GraphQL endpoint that answers anonymous queries shows its schema surface to anyone, and introspection is often left on.",
		Fix:      "Require auth on the GraphQL endpoint and turn introspection off in production.",
		Autofix:  false,
	}, true
}

func probeCountPaths(body []byte) (int, bool) {
	var doc struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.Paths == nil {
		return 0, false
	}
	return len(doc.Paths), true
}

// probeIsHTML reports whether the first kilobyte of body is an HTML document.
func probeIsHTML(body []byte) bool {
	if len(body) > 1024 {
		body = body[:1024]
	}
	return probeHTMLRe.Match(body)
}

func probeFix(cat Category) string {
	if cat == CatSecret {
		return "Remove the file from the web root, rotate anything it exposed, and block the path at the server."
	}
	return "Turn the debug page off in production or restrict it to internal networks."
}
