package notice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Provider names who serves a page. It is the smallest fact a takedown needs:
// which form to fill, which agent answers, and whether the address actually
// hosts the copy or only forwards to whoever does.
const (
	ProviderVercel      = "vercel"
	ProviderNetlify     = "netlify"
	ProviderCloudflare  = "cloudflare"
	ProviderAWS         = "aws"
	ProviderGitHubPages = "github_pages"
	ProviderGitHubRepo  = "github_repo"
	ProviderFly         = "fly"
	ProviderRender      = "render"
	ProviderHeroku      = "heroku"
	ProviderUnknown     = "unknown"
)

// Host is what DetectHost found: the provider, the observations behind that
// answer, and the published contact for it. Evidence is not decoration — a
// draft that says "Vercel" without saying why is a guess.
type Host struct {
	Provider     string   `json:"provider"`
	Evidence     []string `json:"evidence"`
	AbuseContact string   `json:"abuseContact,omitempty"`
	Form         string   `json:"form,omitempty"`
}

// detectTimeout bounds the whole lookup: a host screen must answer while the
// user is still looking at it, and RDAP endpoints are notoriously slow.
const detectTimeout = 5 * time.Second

// lookup is the DNS surface a detection needs. *net.Resolver satisfies it; a
// test supplies a map so provider rules are checked without the network.
type lookup interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Detector is DetectHost with its two outside dependencies injectable. The zero
// value is the real thing.
type Detector struct {
	DNS lookup
	// Client fetches the response headers and the RDAP record. Zero means a
	// five-second client.
	Client *http.Client
	// RDAPBase is the RDAP service; zero means rdap.org, which bootstraps to the
	// registry that owns the address.
	RDAPBase string
}

// DetectHost names the host of rawURL, using the address's shape, DNS, the
// response headers, and — when none of those answer — the abuse contact of the
// network that owns the IP. An unknown provider is not an error: the evidence
// and whatever RDAP found are the answer.
func DetectHost(ctx context.Context, rawURL string) (Host, error) {
	return Detector{}.Detect(ctx, rawURL)
}

// CheckPublicURL refuses an http(s) address that names this machine or a
// private network. It is the static half of the guard DetectHost applies: a
// literal loopback or RFC1918 host is refused before any request, and a name
// that resolves into a private range is refused by the dialer at connect time,
// so a suspect cannot steer Sentinel at a local service. Callers that start a
// capture or a clone with a user-supplied URL use it for the same reason.
func CheckPublicURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("notice: %q is not an address", oneLine(raw, 120))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("notice: %q is not an http(s) address", oneLine(raw, 120))
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("notice: %q has no host", oneLine(raw, 120))
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("notice: %q names this machine, not a public site", oneLine(raw, 120))
	}
	if ip := net.ParseIP(host); ip != nil && !publicIP(ip) {
		return fmt.Errorf("notice: %q is not a public address", oneLine(raw, 120))
	}
	return nil
}

// ResolvePublic is CheckPublicURL plus the DNS answer. A capture starts a
// browser, which does not use Sentinel's dialer, so the caller resolves the
// suspect's host first and refuses the run when any address it would reach is
// loopback, private, link-local or otherwise not public.
func ResolvePublic(ctx context.Context, raw string) error {
	if err := CheckPublicURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("notice: %q is not an address", oneLine(raw, 120))
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return nil // CheckPublicURL already judged the literal
	}
	ctx, cancel := context.WithTimeout(ctx, detectTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("notice: %q does not resolve to a public address", oneLine(raw, 120))
	}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip == nil || !publicIP(ip) {
			return fmt.Errorf("notice: %q resolves to a private address", oneLine(raw, 120))
		}
	}
	return nil
}

// publicIP reports whether ip is a globally routable address. Loopback, private,
// link-local, unspecified, multicast, carrier-grade NAT, and reserved or
// benchmarking ranges are refused: none of them is a site a takedown can act on,
// and allowing one turns a header lookup into a probe of the local network.
func publicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0: // 0.0.0.0/8
			return false
		case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127: // 100.64.0.0/10
			return false
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0.0/24
			return false
		case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19): // 198.18.0.0/15
			return false
		case v4[0] >= 240: // 240.0.0.0/4
			return false
		}
		return true
	}
	// Remaining IPv6 addresses are public only when global unicast; private,
	// link-local and documentation ranges are excluded above.
	return ip.IsGlobalUnicast()
}

// guardedDialer is the dynamic half of the guard: every connection, including
// each redirect, is checked after DNS, because a public name can point at a
// private address.
func guardedDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !publicIP(ip) {
				return fmt.Errorf("notice: refusing to connect to %s", address)
			}
			return nil
		},
	}
}

// detectClient is the HTTP client a lookup uses: no proxy (a proxy would
// reconnect wherever it likes), the guarded dialer, and at most three redirects,
// each re-checked against the public-address rule.
func detectClient() *http.Client {
	dial := guardedDialer(detectTimeout)
	return &http.Client{
		Timeout: detectTimeout,
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: dial.DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("notice: too many redirects")
			}
			return CheckPublicURL(req.URL.String())
		},
	}
}

// published is the address each known provider publishes for takedowns, taken
// from the market research (§2.2, lines 171-175). A provider missing here has no
// verified address in that report, so the draft names none rather than inventing
// one.
var published = map[string]struct{ form, abuse string }{
	ProviderVercel:      {form: "https://vercel.com/abuse", abuse: "dmca@vercel.com"},
	ProviderNetlify:     {form: "https://www.netlify.com/dmca-submit/", abuse: "copyright@netlify.com"},
	ProviderCloudflare:  {form: "https://abuse.cloudflare.com/"},
	ProviderAWS:         {form: "https://support.aws.com/#/contacts/report-abuse", abuse: "trustandsafety@support.aws.com"},
	ProviderGitHubRepo:  {form: "https://github.com/contact/dmca", abuse: "copyright@github.com"},
	ProviderGitHubPages: {form: "https://github.com/contact/dmca", abuse: "copyright@github.com"},
}

// Detect runs one lookup.
func (d Detector) Detect(ctx context.Context, rawURL string) (Host, error) {
	if err := CheckPublicURL(rawURL); err != nil {
		return Host{}, err
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return Host{}, fmt.Errorf("notice: %q has no host to look up", oneLine(rawURL, 120))
	}
	if d.DNS == nil {
		d.DNS = net.DefaultResolver
	}
	if d.Client == nil {
		d.Client = detectClient()
	}
	if d.RDAPBase == "" {
		d.RDAPBase = "https://rdap.org"
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, detectTimeout)
		defer cancel()
	}

	host := strings.ToLower(u.Hostname())
	out := Host{Provider: ProviderUnknown}
	seen := map[string]bool{}
	// add records an observation and, for a provider that is still unknown,
	// settles it. The first signal wins because the checks run most-specific
	// first: an application header beats a CDN's ray id.
	add := func(provider, evidence string) {
		if out.Provider == ProviderUnknown && provider != ProviderUnknown {
			out.Provider = provider
		}
		if evidence != "" && !seen[evidence] {
			seen[evidence] = true
			out.Evidence = append(out.Evidence, evidence)
		}
	}

	// A repository URL is the strongest possible locator: it is the thing
	// GitHub's form acts on, not a rendered page.
	if host == "github.com" || host == "www.github.com" {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			add(ProviderGitHubRepo, "repository "+parts[0]+"/"+strings.TrimSuffix(parts[1], ".git"))
		}
	}

	for _, sfx := range []struct{ domain, provider string }{
		{"github.io", ProviderGitHubPages},
		{"vercel.app", ProviderVercel},
		{"netlify.app", ProviderNetlify},
		{"netlify.com", ProviderNetlify},
		{"fly.dev", ProviderFly},
		{"onrender.com", ProviderRender},
		{"herokuapp.com", ProviderHeroku},
		{"cloudfront.net", ProviderAWS},
		{"amazonaws.com", ProviderAWS},
		{"pages.dev", ProviderCloudflare},
	} {
		if hasDomain(host, sfx.domain) {
			add(sfx.provider, "address "+host+" is on "+sfx.domain)
		}
	}

	// DNS: a custom domain in front of a platform is the common case, and the
	// CNAME names the platform even when the headers are stripped.
	if cname, err := d.DNS.LookupCNAME(ctx, host); err == nil && cname != "" && !strings.EqualFold(strings.TrimSuffix(cname, "."), host) {
		cname = strings.ToLower(strings.TrimSuffix(cname, "."))
		for _, cf := range []struct{ domain, provider string }{
			{"vercel-dns.com", ProviderVercel},
			{"vercel.app", ProviderVercel},
			{"netlify.app", ProviderNetlify},
			{"netlify.com", ProviderNetlify},
			{"github.io", ProviderGitHubPages},
			{"fly.dev", ProviderFly},
			{"onrender.com", ProviderRender},
			{"herokuapp.com", ProviderHeroku},
			{"herokudns.com", ProviderHeroku},
			{"cloudfront.net", ProviderAWS},
			{"amazonaws.com", ProviderAWS},
			{"cloudflare.net", ProviderCloudflare},
			{"pages.dev", ProviderCloudflare},
		} {
			if hasDomain(cname, cf.domain) {
				add(cf.provider, "CNAME "+host+" -> "+cname)
				break
			}
		}
	}

	// Headers: only the platform's own header proves the platform, because a
	// CDN in front of the site adds one too. Every matching header is recorded
	// as evidence; the provider is the most specific match, which is why the
	// table is ordered before the CDN's ray id.
	if hdr, err := d.headers(ctx, rawURL); err == nil {
		server := strings.ToLower(hdr.Get("server"))
		for _, sig := range []struct {
			provider string
			name     string
			match    bool
		}{
			{ProviderVercel, "x-vercel-id", hdr.Get("x-vercel-id") != ""},
			{ProviderNetlify, "x-nf-request-id", hdr.Get("x-nf-request-id") != ""},
			{ProviderFly, "fly-request-id", hdr.Get("fly-request-id") != ""},
			{ProviderRender, "rndr-id", hdr.Get("rndr-id") != ""},
			{ProviderGitHubPages, "x-github-request-id", hdr.Get("x-github-request-id") != ""},
			{ProviderVercel, "server", strings.Contains(server, "vercel")},
			{ProviderAWS, "x-amz-cf-id", hdr.Get("x-amz-cf-id") != ""},
			{ProviderAWS, "x-amz-request-id", hdr.Get("x-amz-request-id") != "" || strings.Contains(server, "amazons3")},
			{ProviderHeroku, "via", strings.Contains(strings.ToLower(hdr.Get("via")), "vegur")},
			{ProviderCloudflare, "cf-ray", hdr.Get("cf-ray") != ""},
			{ProviderCloudflare, "server", strings.Contains(server, "cloudflare")},
		} {
			if sig.match {
				add(sig.provider, "header "+sig.name+" (claimed by the site): "+oneLine(hdr.Get(sig.name), 80))
			}
		}
	} else {
		add(ProviderUnknown, "no response headers: "+oneLine(err.Error(), 120))
	}

	// Unknown: ask the registry that owns the IP who its abuse contact is. That
	// is the only route left, and it is the one the host's policy answers. The
	// reason is recorded either way, so "unknown" is never just a shrug.
	if out.Provider == ProviderUnknown {
		email, err := d.rdapAbuse(ctx, host)
		switch {
		case err != nil:
			add(ProviderUnknown, "RDAP: "+oneLine(err.Error(), 140))
		case email == "":
			add(ProviderUnknown, "RDAP: the network's record publishes no abuse address")
		default:
			out.AbuseContact = email
			add(ProviderUnknown, "RDAP abuse contact: "+email)
		}
	}

	if p, ok := published[out.Provider]; ok {
		out.Form, out.AbuseContact = p.form, p.abuse
	}
	return out, nil
}

// headers fetches the response headers for rawURL without keeping the body. A
// failed fetch is not fatal: DNS and the address's shape still answer.
func (d Detector) headers(ctx context.Context, rawURL string) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Sentinel/Lineup (host identification; contact the app owner)")
	req.Header.Set("Accept", "*/*")
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// Drain a little so the connection can be reused, then stop: this request
	// exists for the headers, not the page.
	_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
	return resp.Header, nil
}

// rdapAbuse resolves host and asks RDAP for the network's abuse address.
func (d Detector) rdapAbuse(ctx context.Context, host string) (string, error) {
	ips, err := d.DNS.LookupHost(ctx, host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("notice: no address for %s", host)
	}
	ip := net.ParseIP(ips[0])
	if ip == nil || !publicIP(ip) {
		return "", fmt.Errorf("notice: %s is not a public address, so no network owner can be asked", ips[0])
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(d.RDAPBase, "/")+"/ip/"+ip.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/rdap+json")
	resp, err := d.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("notice: RDAP answered %d", resp.StatusCode)
	}
	var record rdapRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&record); err != nil {
		return "", fmt.Errorf("notice: RDAP record: %w", err)
	}
	return record.abuseEmail(), nil
}

// rdapRecord is the part of an RDAP response a takedown needs: the entities and
// their vCards. Everything else is registry bookkeeping.
type rdapRecord struct {
	Entities []rdapEntity `json:"entities"`
}

type rdapEntity struct {
	Roles      []string          `json:"roles"`
	VCardArray []json.RawMessage `json:"vcardArray"`
	Entities   []rdapEntity      `json:"entities"`
}

// abuseEmail walks the entity tree: an abuse role wins, then any address the
// record publishes, because a registry that omits the role still names someone.
func (r rdapRecord) abuseEmail() string {
	var fallback string
	var walk func([]rdapEntity) (abuse, anyEmail string)
	walk = func(entities []rdapEntity) (string, string) {
		for _, e := range entities {
			email := e.email()
			abuse := ""
			for _, role := range e.Roles {
				if role == "abuse" {
					abuse = email
				}
			}
			childAbuse, childAny := walk(e.Entities)
			if abuse == "" {
				abuse = childAbuse
			}
			if fallback == "" && email != "" {
				fallback = email
			}
			if abuse != "" {
				return abuse, childAny
			}
			if childAny != "" {
				return "", childAny
			}
		}
		return "", ""
	}
	abuse, anyEmail := walk(r.Entities)
	if abuse != "" {
		return abuse
	}
	if anyEmail != "" {
		return anyEmail
	}
	return fallback
}

// email reads the first email property of an entity's vCard.
func (e rdapEntity) email() string {
	if len(e.VCardArray) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if err := json.Unmarshal(e.VCardArray[1], &props); err != nil {
		return ""
	}
	for _, prop := range props {
		if len(prop) < 4 {
			continue
		}
		var name, value string
		if json.Unmarshal(prop[0], &name) != nil || name != "email" {
			continue
		}
		if json.Unmarshal(prop[3], &value) == nil && strings.Contains(value, "@") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// hasDomain reports whether host is domain or a subdomain of it, so
// "notvercel.app" does not match "vercel.app".
func hasDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// githubRepoOf returns owner/repo from a GitHub URL, or "" for anything else.
func githubRepoOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host != "github.com" && host != "www.github.com" {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
}

// oneLine flattens untrusted text to one readable line, bounded.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}
