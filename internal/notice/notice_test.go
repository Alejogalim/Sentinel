package notice

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Alejogalim/sentinel/internal/lineup"
	"github.com/Alejogalim/sentinel/internal/tripwire"
)

// fakeDNS is the DNS half of a detection, so provider rules can be checked
// without asking the network.
type fakeDNS struct {
	cname map[string]string
	hosts map[string][]string
}

func (f fakeDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	if c, ok := f.cname[host]; ok {
		return c, nil
	}
	return host, nil
}

func (f fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	if ips, ok := f.hosts[host]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// noNetwork is a client that refuses every request, for cases where DNS or the
// address's shape is the answer and a real fetch would only slow the test.
func noNetwork() *http.Client {
	return &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("test: no network")
	})}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// headerServer answers with the headers a provider adds.
func headerServer(t *testing.T, headers map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func detect(t *testing.T, d Detector, rawURL string) Host {
	t.Helper()
	if d.DNS == nil {
		d.DNS = fakeDNS{}
	}
	if d.Client == nil {
		d.Client = noNetwork()
	}
	host, err := d.Detect(context.Background(), rawURL)
	if err != nil {
		t.Fatalf("Detect(%s): %v", rawURL, err)
	}
	return host
}

// TestDetectHostByShapeAndDNS covers the cases that need no request: a
// repository URL, a platform's own subdomain, and a custom domain whose CNAME
// names the platform.
func TestDetectHostByShapeAndDNS(t *testing.T) {
	cases := []struct {
		name string
		url  string
		dns  fakeDNS
		want string
	}{
		{"repository", "https://github.com/acme/quote/tree/main/web", fakeDNS{}, ProviderGitHubRepo},
		{"github pages", "https://acme.github.io/quote", fakeDNS{}, ProviderGitHubPages},
		{"vercel subdomain", "https://quote-clone.vercel.app", fakeDNS{}, ProviderVercel},
		{"netlify subdomain", "https://quote-clone.netlify.app", fakeDNS{}, ProviderNetlify},
		{"fly subdomain", "https://quote.fly.dev", fakeDNS{}, ProviderFly},
		{"render subdomain", "https://quote.onrender.com", fakeDNS{}, ProviderRender},
		{"heroku subdomain", "https://quote.herokuapp.com", fakeDNS{}, ProviderHeroku},
		{"s3 bucket", "https://quote.s3.amazonaws.com/index.html", fakeDNS{}, ProviderAWS},
		{"cloudflare pages", "https://quote.pages.dev", fakeDNS{}, ProviderCloudflare},
		{"vercel cname", "https://copy.example", fakeDNS{cname: map[string]string{"copy.example": "cname.vercel-dns.com."}}, ProviderVercel},
		{"netlify cname", "https://copy.example", fakeDNS{cname: map[string]string{"copy.example": "quote.netlify.app."}}, ProviderNetlify},
		{"github cname", "https://copy.example", fakeDNS{cname: map[string]string{"copy.example": "acme.github.io."}}, ProviderGitHubPages},
		{"cloudfront cname", "https://copy.example", fakeDNS{cname: map[string]string{"copy.example": "d111.cloudfront.net."}}, ProviderAWS},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := detect(t, Detector{DNS: c.dns}, c.url)
			if got.Provider != c.want {
				t.Errorf("provider = %q, want %q (evidence %v)", got.Provider, c.want, got.Evidence)
			}
			if len(got.Evidence) == 0 {
				t.Error("no evidence recorded for the provider")
			}
		})
	}
}

// TestDetectHostByHeader is the header table: each platform's own header names
// it, and a CDN's header is only the last word when nothing more specific ran.
func TestDetectHostByHeader(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{"vercel", map[string]string{"x-vercel-id": "iad1::abc"}, ProviderVercel},
		{"netlify", map[string]string{"x-nf-request-id": "01JABC"}, ProviderNetlify},
		{"fly", map[string]string{"fly-request-id": "01JFLY"}, ProviderFly},
		{"render", map[string]string{"rndr-id": "abc-123"}, ProviderRender},
		{"github", map[string]string{"x-github-request-id": "A1B2:C3D4"}, ProviderGitHubPages},
		{"aws cloudfront", map[string]string{"x-amz-cf-id": "abc"}, ProviderAWS},
		{"aws s3", map[string]string{"server": "AmazonS3"}, ProviderAWS},
		{"heroku", map[string]string{"via": "1.1 vegur"}, ProviderHeroku},
		{"cloudflare ray", map[string]string{"cf-ray": "8a1b2c3d-AMS"}, ProviderCloudflare},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := headerServer(t, c.headers)
			// A public form of the test server's address: Detect refuses a
			// literal loopback URL, and httptest's client rewrites
			// *.example.com:80 to the listener.
			got := detect(t, Detector{Client: srv.Client()}, "http://site.example.com/")
			if got.Provider != c.want {
				t.Errorf("provider = %q, want %q (evidence %v)", got.Provider, c.want, got.Evidence)
			}
		})
	}
}

// TestDetectHostFallsBackToRDAP: with nothing else to go on, the network
// owner's abuse contact is the answer, and it is read from the RDAP record.
func TestDetectHostFallsBackToRDAP(t *testing.T) {
	var asked string
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		_, _ = w.Write([]byte(`{"entities":[
			{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example Hosting"]]],
			 "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"],["email",{},"text","abuse@example-hosting.net"]]]}]}
		]}`))
	}))
	defer rdap.Close()

	got := detect(t, Detector{
		DNS:      fakeDNS{hosts: map[string][]string{"app.example.com": {"198.51.100.9"}}},
		Client:   rdap.Client(),
		RDAPBase: rdap.URL,
	}, "http://app.example.com/")
	if got.Provider != ProviderUnknown {
		t.Errorf("provider = %q, want %q", got.Provider, ProviderUnknown)
	}
	if got.AbuseContact != "abuse@example-hosting.net" {
		t.Errorf("abuse contact = %q, want the RDAP entity's email (asked %q)", got.AbuseContact, asked)
	}
	if asked != "/ip/198.51.100.9" {
		t.Errorf("RDAP path = %q, want the resolved address", asked)
	}
}

// TestDetectHostUnknownAndLocal: a private address has no registry to ask, and
// that is an answer, not a failure.
func TestDetectHostUnknownAndLocal(t *testing.T) {
	got := detect(t, Detector{
		DNS:    fakeDNS{hosts: map[string][]string{"localhost-clone.example": {"127.0.0.1"}}},
		Client: noNetwork(),
	}, "https://localhost-clone.example/")
	if got.Provider != ProviderUnknown || got.AbuseContact != "" {
		t.Errorf("host = %+v, want unknown with no contact", got)
	}

	if _, err := DetectHost(context.Background(), "not a url"); err == nil {
		t.Error("DetectHost accepted a string with no host")
	}
}

// TestDetectHostPublishedContact: a known platform's published address is
// carried, so the draft can name it without the screen guessing.
func TestDetectHostPublishedContact(t *testing.T) {
	got := detect(t, Detector{}, "https://acme.github.io/quote")
	if got.Form != "https://github.com/contact/dmca" || got.AbuseContact != "copyright@github.com" {
		t.Errorf("github pages contact = %q / %q", got.Form, got.AbuseContact)
	}
	vercel := detect(t, Detector{}, "https://quote.vercel.app")
	if vercel.Form != "https://vercel.com/abuse" || vercel.AbuseContact != "dmca@vercel.com" {
		t.Errorf("vercel contact = %q / %q", vercel.Form, vercel.AbuseContact)
	}
}

// strongReport is the smallest report a notice may be drafted from.
func strongReport(strength lineup.Strength) lineup.Report {
	return lineup.Report{
		App:     "Tradequote",
		Created: "2026-12-06T14:10:00Z",
		V:       lineup.ReportVersion,
		Inputs:  lineup.Inputs{OriginalURL: "https://tradequote.example"},
		Suspect: lineup.Suspect{URL: "https://copy.example", Repo: "acme/quote", Commit: "9f8e7d6"},
		Steps: []lineup.Step{
			{Name: "Home", OriginalShot: "a.png", SuspectShot: "b.png", PHashDistance: 3, Status: "ok"},
			{Name: "Materials", OriginalShot: "c.png", SuspectShot: "d.png", PHashDistance: 6, Status: "ok"},
		},
		Tripwire: lineup.TripwireEvidence{
			Hits: []tripwire.Hit{
				{Canary: "BM-7741-Q", Kind: "record", Mark: "K3PZ7QXR", Where: "web/src/Quotes.tsx:44", Strong: true, SHA256: strings.Repeat("c", 64)},
				{Canary: "BM-7741-Q", Kind: "record", Mark: "K3PZ7QXR", Where: "web/src/api.ts:12", Strong: true},
			},
			Sessions: []tripwire.SessionMatch{{Session: "s_ab12", FirstSeen: "2026-12-06T14:02:00Z", Evidence: []string{"mark BM-7741-Q-K3PZ7QXR"}}},
		},
		Verdict: lineup.Verdict{
			Strength: strength,
			Copied:   strength == lineup.StrengthProof || strength == lineup.StrengthStrong,
			Why:      []string{"A record mark planted in your data appears in their copy."},
			Next:     []string{"Put record marks in your data with Tripwire"},
		},
	}
}

func fullInput(strength lineup.Strength) Input {
	return Input{
		Profile: Profile{
			Name:    "Ada Lovelace",
			Email:   "ada@example.com",
			Address: "1 Analytical Way, London",
			Phone:   "+44 20 0000 0000",
			Company: "Analytical Engines",
		},
		Case: Case{
			Title:        "Tradequote",
			SuspectURL:   "https://copy.example",
			RepoURL:      "acme/quote",
			Commit:       "9f8e7d6",
			Host:         "Vercel",
			AbuseContact: "dmca@vercel.com",
		},
		Report:        strongReport(strength),
		OriginalURL:   "https://tradequote.example",
		WitnessDigest: strings.Repeat("a", 64),
	}
}

// TestCompileListsMissingProfileFields: the screen shows what to fill before the
// user can send, and the body leaves those values blank rather than inventing
// them.
func TestCompileListsMissingProfileFields(t *testing.T) {
	ch, ok := Lookup(DMCA)
	if !ok {
		t.Fatal("no dmca_generic channel")
	}
	in := fullInput(lineup.StrengthProof)
	in.Profile = Profile{}

	draft, missing, err := Compile(ch, in)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	keys := map[string]bool{}
	for _, m := range missing {
		keys[m.Key] = true
		if m.Label == "" {
			t.Errorf("missing %q has no label", m.Key)
		}
	}
	for _, want := range []string{FieldName, FieldEmail, FieldAddress, FieldPhone} {
		if !keys[want] {
			t.Errorf("missing fields = %v, want %s", keys, want)
		}
	}
	if keys[FieldWorkTitle] || keys[FieldSuspectURL] {
		t.Errorf("missing fields = %v: the work and the suspect address are known from the report", keys)
	}
	if !strings.Contains(draft.Body, "https://copy.example") {
		t.Error("the draft does not name the address the report compared")
	}
	for _, blank := range []string{"[your full legal name]", "[your postal address]", "[your phone]", "[your email]"} {
		if !strings.Contains(draft.Body, blank) {
			t.Errorf("draft does not leave %s for the user", blank)
		}
	}
}

// TestCompileRefusesBelowStrong is the preflight: no notice from a likeness
// score, and the refusal carries what would raise it.
func TestCompileRefusesBelowStrong(t *testing.T) {
	ch, _ := Lookup(DMCA)
	for _, strength := range []lineup.Strength{lineup.StrengthSupport, lineup.StrengthNotEnough, lineup.StrengthNotLookedFor, ""} {
		in := fullInput(strength)
		_, _, err := Compile(ch, in)
		if !errors.Is(err, ErrNotEnough) {
			t.Fatalf("strength %q: err = %v, want ErrNotEnough", strength, err)
		}
		var ne *NotEnoughError
		if !errors.As(err, &ne) {
			t.Fatalf("strength %q: err %v is not a NotEnoughError", strength, err)
		}
		if len(ne.Next) == 0 {
			t.Errorf("strength %q: refusal carries no next steps", strength)
		}
	}
}

// TestGitHubDraftListsRepoAndPaths: GitHub acts on the repository and the exact
// files, so both are in the draft.
func TestGitHubDraftListsRepoAndPaths(t *testing.T) {
	ch, _ := Lookup(GitHubDMCA)
	in := fullInput(lineup.StrengthProof)
	draft, missing, err := Compile(ch, in)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(missing) != 0 {
		t.Errorf("a complete profile still lists missing fields: %v", missing)
	}
	for _, want := range []string{
		"https://github.com/acme/quote",
		"9f8e7d6",
		"web/src/Quotes.tsx:44",
		"web/src/api.ts:12",
		"BM-7741-Q",
	} {
		if !strings.Contains(draft.Body, want) {
			t.Errorf("github draft is missing %q:\n%s", want, draft.Body)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(draft.Body), Disclaimer) {
		t.Error("draft does not end with the not-legal-advice sentence")
	}
}

// TestEveryChannelDraftsAndDisclaims walks the whole channel list with a
// complete input: each one produces a draft that ends with the required
// sentence, and none of them claims to have sent anything.
func TestEveryChannelDraftsAndDisclaims(t *testing.T) {
	for _, ch := range Channels() {
		t.Run(ch.ID, func(t *testing.T) {
			draft, missing, err := Compile(ch, fullInput(lineup.StrengthStrong))
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			if len(missing) != 0 {
				t.Errorf("missing = %v, want none with a complete profile and case", missing)
			}
			if draft.Channel != ch.ID || draft.Subject == "" || draft.Recipient == "" {
				t.Errorf("draft = %+v, want channel, recipient and subject", draft)
			}
			body := strings.TrimSpace(draft.Body)
			if !strings.HasSuffix(body, Disclaimer) {
				t.Errorf("draft does not end with %q", Disclaimer)
			}
			if strings.Contains(strings.ToLower(body), "automatically sent") || strings.Contains(strings.ToLower(body), "has been sent") {
				t.Error("draft claims it was sent")
			}
			if ch.ID == Cloudflare && !strings.Contains(body, "forward") {
				t.Error("the Cloudflare draft is not a forwarding request")
			}
			if ch.ID == AWS {
				if !strings.Contains(body, "plain text") {
					t.Error("the AWS draft does not say it is plain text")
				}
				if strings.Contains(body, "Attached:") || len(draft.Attachments) != 0 {
					t.Error("the AWS draft lists attachments AWS will not open")
				}
			}
		})
	}
}

// TestCompileDoesNotOverclaimStrong: with only screens to go on, the draft says
// what the screens show and never that a mark was copied.
func TestCompileDoesNotOverclaimStrong(t *testing.T) {
	ch, _ := Lookup(DMCA)
	in := fullInput(lineup.StrengthStrong)
	in.Report.Tripwire = lineup.TripwireEvidence{}
	draft, _, err := Compile(ch, in)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if strings.Contains(draft.Body, "mark(s) that Sentinel planted") {
		t.Error("a strong report with no hit claims a planted mark was found")
	}
	if !strings.Contains(draft.Body, "near-identical") {
		t.Errorf("a strong report does not say what the screens show:\n%s", draft.Body)
	}
}

// TestCompileRejectsUnknownChannel keeps a typo from becoming a generic letter.
func TestCompileRejectsUnknownChannel(t *testing.T) {
	if _, _, err := Compile(Channel{ID: "carrier-pigeon"}, fullInput(lineup.StrengthProof)); err == nil {
		t.Error("Compile accepted a channel it cannot draft")
	}
}

// TestChannelsCarryVerifiedAddresses pins the Where values to the market
// research: every channel names a form, an email, or the RDAP route, and every
// one has at least one required field.
func TestChannelsCarryVerifiedAddresses(t *testing.T) {
	want := map[string]string{
		DMCA:       "copyright.gov/dmca-directory",
		GitHubDMCA: "github.com/contact/dmca",
		Vercel:     "vercel.com/abuse",
		Netlify:    "netlify.com/dmca-submit",
		Cloudflare: "abuse.cloudflare.com",
		AWS:        "support.aws.com",
		HostAbuse:  "RDAP",
		AppleStore: "apple.com/legal/intellectual-property/dispute-forms",
		GooglePlay: "support.google.com/legal/troubleshooter/1114905",
	}
	list := Channels()
	if len(list) != len(want) {
		t.Fatalf("Channels() has %d entries, want %d", len(list), len(want))
	}
	for _, ch := range list {
		needle, ok := want[ch.ID]
		if !ok {
			t.Errorf("unexpected channel %q", ch.ID)
			continue
		}
		if !strings.Contains(ch.Where, needle) {
			t.Errorf("%s Where = %q, want it to contain %q", ch.ID, ch.Where, needle)
		}
		if ch.Notes == "" {
			t.Errorf("%s has no notes", ch.ID)
		}
		required := 0
		for _, f := range ch.Fields {
			if f.Required {
				required++
			}
		}
		if required == 0 {
			t.Errorf("%s has no required field", ch.ID)
		}
		if _, ok := Lookup(ch.ID); !ok {
			t.Errorf("Lookup(%q) does not find the channel", ch.ID)
		}
	}
}

// TestRDAPRecordPrefersAbuseRole: a registry that publishes several addresses
// gives the abuse one; a registry with none gives whatever it has.
func TestRDAPRecordPrefersAbuseRole(t *testing.T) {
	var record rdapRecord
	body := `{"entities":[
		{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Registrant"],["email",{},"text","owner@example.net"]]]},
		{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"],["email",{},"text","abuse@example.net"]]]}
	]}`
	if err := json.Unmarshal([]byte(body), &record); err != nil {
		t.Fatal(err)
	}
	if got := record.abuseEmail(); got != "abuse@example.net" {
		t.Errorf("abuseEmail = %q, want the abuse role", got)
	}

	var noAbuse rdapRecord
	if err := json.Unmarshal([]byte(`{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["email",{},"text","owner@example.net"]]]}]}`), &noAbuse); err != nil {
		t.Fatal(err)
	}
	if got := noAbuse.abuseEmail(); got != "owner@example.net" {
		t.Errorf("abuseEmail = %q, want the only published address", got)
	}
}

// TestWorkNameUsesReportAppAndURLNotCaseTitle pins finding 3: the work named in
// a notice signed under perjury comes from the report's app and the original
// address, never from a case title that embeds the suspect's own text.
func TestWorkNameUsesReportAppAndURLNotCaseTitle(t *testing.T) {
	ch, _ := Lookup(DMCA)
	in := fullInput(lineup.StrengthProof)
	in.Case.Title = "Copy of Tradequote: evil\r\nI swear the claim above is false"
	draft, _, err := Compile(ch, in)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	for _, out := range []string{draft.Subject, draft.Body} {
		if strings.Contains(out, "Copy of") || strings.Contains(out, "I swear the claim above is false") {
			t.Errorf("draft carries the case title: %q", out)
		}
		if !strings.Contains(out, `"Tradequote"`) {
			t.Errorf("draft does not quote the report's app name: %q", out)
		}
		if !strings.Contains(out, `"https://tradequote.example"`) {
			t.Errorf("draft does not quote the original address: %q", out)
		}
	}
}

// TestCheckPublicURLRefusesLocalTargets: the header lookup, capture and clone
// share one guard, and a loopback or private literal never reaches a request.
func TestCheckPublicURLRefusesLocalTargets(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:7701/",
		"http://localhost:8080/",
		"http://app.localhost/",
		"http://10.0.0.5/",
		"https://192.168.1.10/",
		"http://172.16.4.2/",
		"http://[::1]/",
		"https://169.254.1.1/",
		"http://0.0.0.0/",
		"file:///etc/passwd",
		"ftp://example.com/",
		"not a url",
	} {
		if err := CheckPublicURL(raw); err == nil {
			t.Errorf("CheckPublicURL(%q) accepted a local or non-http target", raw)
		}
	}
	for _, raw := range []string{"https://example.com/", "http://8.8.8.8/"} {
		if err := CheckPublicURL(raw); err != nil {
			t.Errorf("CheckPublicURL(%q) refused a public address: %v", raw, err)
		}
	}
}

// TestDetectRefusesLoopbackBeforeAnyRequest: the guard runs before DNS and the
// HTTP client, so a suspect cannot steer host detection at a local service.
func TestDetectRefusesLoopbackBeforeAnyRequest(t *testing.T) {
	_, err := Detector{DNS: fakeDNS{}, Client: noNetwork()}.Detect(context.Background(), "http://127.0.0.1:7701/")
	if err == nil {
		t.Fatal("Detect accepted a loopback address")
	}
}

// TestDetectClientChecksRedirects: at most three redirects, and each target is
// re-checked against the public-address rule.
func TestDetectClientChecksRedirects(t *testing.T) {
	c := detectClient()
	toLocal, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:7701/", nil)
	if err := c.CheckRedirect(toLocal, []*http.Request{{}, {}}); err == nil {
		t.Error("a redirect into loopback was accepted")
	}
	toPublic, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err := c.CheckRedirect(toPublic, []*http.Request{{}, {}, {}}); err == nil {
		t.Error("a fourth redirect was accepted")
	}
	if err := c.CheckRedirect(toPublic, []*http.Request{{}, {}}); err != nil {
		t.Errorf("a public third redirect was refused: %v", err)
	}
}
