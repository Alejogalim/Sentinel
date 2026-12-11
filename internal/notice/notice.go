// Package notice drafts a takedown request and names the place to send it.
//
// It is deliberately narrow: a comparison report says what was found, and this
// package turns that into the words a host or an app store expects, for the
// channel the copy actually lives on. It never sends anything and never decides
// that a copy is infringing — the preflight refuses to draft below a strong
// comparison, and every draft ends by saying it is not legal advice.
//
// The per-channel requirements come from
// docs/archive/superpowers/specs/2026-12-09-lineup-research-market.md, whose §2.1-2.4
// and §5.3-5.6 are cited at each channel and each rule below.
package notice

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Alejogalim/sentinel/internal/lineup"
)

// Channel is one place a takedown request can go, with what it requires and the
// address the research report verified for it.
type Channel struct {
	ID string `json:"id"`
	// Name is what the screen calls it: "DMCA notice (any US host)".
	Name string `json:"name"`
	// Where is the published address — a form URL, an email, or both.
	Where string `json:"where"`
	// Fields are the values the draft fills from the user's notice profile and
	// the case. Required ones are checked before the draft is offered.
	Fields []Field `json:"fields"`
	Notes  string  `json:"notes"`
}

// Field is one value a channel wants. Key is stable (the screen groups by it);
// Label is what a person reads.
type Field struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Required bool   `json:"required"`
}

// Well-known field keys. The first four are the notice profile; the rest come
// from the case and the comparison report.
const (
	FieldName          = "profile.name"
	FieldEmail         = "profile.email"
	FieldAddress       = "profile.address"
	FieldPhone         = "profile.phone"
	FieldCompany       = "profile.company"
	FieldSignature     = "profile.signature"
	FieldWorkTitle     = "case.title"
	FieldOriginalURL   = "original.url"
	FieldSuspectURL    = "case.suspect_url"
	FieldRepoURL       = "case.repo_url"
	FieldHost          = "case.host"
	FieldAbuseContact  = "case.abuse_contact"
	FieldHostedPackage = "case.package"
)

func field(key, label string, required bool) Field {
	return Field{Key: key, Label: label, Required: required}
}

// The channel identifiers the case screen, the store and the pack file names
// share. They are the contract's list, in the order a copy case usually needs.
const (
	DMCA       = "dmca_generic"
	GitHubDMCA = "github_dmca"
	Vercel     = "vercel"
	Netlify    = "netlify"
	Cloudflare = "cloudflare"
	AWS        = "aws"
	HostAbuse  = "host_abuse"
	AppleStore = "apple_app_store"
	GooglePlay = "google_play"
)

// Channels lists every channel this build drafts for. Each Where value is the
// address the market research verified, not a guess: a draft that points at a
// page which no longer exists is worse than no draft.
func Channels() []Channel {
	return []Channel{
		{
			ID:   DMCA,
			Name: "DMCA notice (US host)",
			// 17 U.S.C. §512(c)(3); the Copyright Office directory is where the
			// host's designated agent is published (market report §2.1, line 154).
			Where: "https://www.copyright.gov/dmca-directory/ (the host's designated agent)",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldAddress, "Your postal address", true),
				field(FieldPhone, "Your phone", true),
				field(FieldWorkTitle, "The work's title", false),
				field(FieldOriginalURL, "Where your work is published", false),
				field(FieldSuspectURL, "The suspect's address", true),
			},
			Notes: "Send it to the designated agent, not the site's general contact; a notice to support@ is not reliably a §512(c)(3) notice. A host checks completeness and location, not merit. A counter-notice can restore the material in 10-14 business days unless you file a court action, and a knowing misrepresentation carries damages under §512(f).",
		},
		{
			ID:   GitHubDMCA,
			Name: "GitHub copyright claim",
			// GitHub's copyright claims form (market report §2.2, line 175).
			Where: "https://github.com/contact/dmca",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldRepoURL, "The suspect repository", true),
				field(FieldSuspectURL, "The suspect's address", false),
				field(FieldWorkTitle, "The work's title", false),
			},
			Notes: "Name the repository, the commit and the specific files: the repository is the unit GitHub acts on, not the whole app. Forks are not disabled automatically, and GitHub may publish the notice at github.com/github/dmca, so remove personal data you do not need to state.",
		},
		{
			ID:   Vercel,
			Name: "Vercel",
			// vercel.com/abuse and dmca@vercel.com (market report §2.2, line 171).
			Where: "https://vercel.com/abuse (DMCA agent: dmca@vercel.com)",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldSuspectURL, "The suspect's address", true),
				field(FieldWorkTitle, "The work's title", false),
			},
			Notes: "Vercel's policy requires that you first tried to resolve the issue with the site's owner or administrator, so the draft states the date you contacted them. Vercel can disable a deployment or specific pages, and warns that a new deployment can put the copy back.",
		},
		{
			ID:   Netlify,
			Name: "Netlify",
			// copyright@netlify.com and the DMCA submit form (market report §2.2, line 172).
			Where: "https://www.netlify.com/dmca-submit/ (copyright@netlify.com)",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldSuspectURL, "The suspect's address", true),
			},
			Notes: "Netlify asks for the six statutory elements plus a statement that you have read its Guide to Filing a DMCA Notice. It may publish the notice at github.com/netlify/dmca and share it with Lumen, so redact what the claim does not need.",
		},
		{
			ID:   Cloudflare,
			Name: "Cloudflare (forwards to the host)",
			// Cloudflare's abuse route; it forwards and does not host pass-through
			// traffic (market report §2.2, line 173).
			Where: "https://abuse.cloudflare.com/",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldSuspectURL, "The suspect's address", true),
				field(FieldHost, "The host behind Cloudflare", false),
			},
			Notes: "For a site behind Cloudflare's CDN, Cloudflare does not host the content: it forwards the report to the site operator and the hosting provider, and only removes content in products that store it (Pages, Workers, Stream, Images). This draft is a forwarding request, not a takedown.",
		},
		{
			ID:   AWS,
			Name: "Amazon Web Services",
			// The abuse form and address; AWS refuses attachments (market report
			// §2.2, line 174).
			Where: "https://support.aws.com/#/contacts/report-abuse (trustandsafety@support.aws.com)",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldSuspectURL, "The suspect's address", true),
			},
			Notes: "AWS will not open attachments under any circumstance, so paste the whole notice into the form or email body. Name the bucket or host and the exact address; the plain-text claim is what their team reads.",
		},
		{
			ID:   HostAbuse,
			Name: "The host's abuse team",
			// The address comes from the IP's RDAP record at detection time, not
			// from a table: there is no single abuse address for the internet.
			Where: "the abuse contact in the host's RDAP record",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldSuspectURL, "The suspect's address", true),
				field(FieldHost, "The host serving the copy", true),
				field(FieldAbuseContact, "The host's abuse contact", true),
			},
			Notes: "This is the non-copyright route: the host's acceptable-use policy, not §512. It works when the copy is on a host whose terms forbid it, and it is discretionary — name the exact URL and what was copied, and expect the host to decide.",
		},
		{
			ID:   AppleStore,
			Name: "Apple App Store (Guideline 5.2)",
			// Apple's intellectual-property dispute forms (market report §2.4,
			// line 199).
			Where: "https://www.apple.com/legal/intellectual-property/dispute-forms/",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldWorkTitle, "Your app's name", false),
				field(FieldOriginalURL, "Your App Store listing", false),
				field(FieldSuspectURL, "The suspect app's listing", true),
			},
			Notes: "Guideline 5.2 is a review guideline, not a statute: reviewers decide. The form asks you to identify the protectable expression that was copied, not the idea or function, and to represent under penalty of perjury that you hold or represent the rights. Keep it short and factual.",
		},
		{
			ID:   GooglePlay,
			Name: "Google Play (copyright)",
			// Google's copyright troubleshooter (market report §2.4, line 201).
			Where: "https://support.google.com/legal/troubleshooter/1114905",
			Fields: []Field{
				field(FieldName, "Your full legal name", true),
				field(FieldEmail, "Your email", true),
				field(FieldHostedPackage, "Your app's package name", false),
				field(FieldSuspectURL, "The suspect app's listing", true),
			},
			Notes: "Google Play runs a copyright procedure and a separate trademark form. Name both package names and the listing URLs; the copyright route takes a clear notice, the trademark route needs a registration.",
		},
	}
}

// Lookup returns one channel by ID. The screen and the route share it so an
// unknown channel is a validation error rather than a silently generic draft.
func Lookup(id string) (Channel, bool) {
	for _, ch := range Channels() {
		if ch.ID == id {
			return ch, true
		}
	}
	return Channel{}, false
}

// ErrUnknownChannel refuses an id this build cannot draft for.
var ErrUnknownChannel = errors.New("notice: unknown channel")

// ErrNotEnough is the preflight refusal: below a strong comparison there is no
// notice to send, and a draft that overclaims would be the user's liability.
var ErrNotEnough = errors.New("notice: not enough evidence to send a notice")

// NotEnoughError carries what would raise the strength, so the screen can offer
// the next action instead of a dead end.
type NotEnoughError struct {
	Strength lineup.Strength
	Next     []string
}

func (e *NotEnoughError) Error() string {
	strength := string(e.Strength)
	if strength == "" {
		strength = "unscored"
	}
	return fmt.Sprintf("%s: this comparison is %s", ErrNotEnough.Error(), strength)
}

// Unwrap makes errors.Is(err, ErrNotEnough) true for the typed refusal.
func (e *NotEnoughError) Unwrap() error { return ErrNotEnough }

// Missing is one required value the draft does not have. Key matches Field.Key,
// so the screen can link it to the profile section that fills it.
type Missing struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// Draft is a notice ready to be reviewed, copied and sent by the user. Nothing
// here is sent: the product's anti-goal is auto-sending takedowns (market
// report §5.6, rule 14).
type Draft struct {
	Channel string `json:"channel"`
	// Recipient is the address line the user sends to.
	Recipient string `json:"recipient"`
	Subject   string `json:"subject"`
	// Body is plain text with no Markdown tables: hosts paste it into forms.
	Body string `json:"body"`
	// Attachments are the pack's file names the body points at.
	Attachments []string `json:"attachments"`
}

// Disclaimer is the last line of every draft. It is not decoration: the
// product's whole honesty story rests on the user knowing they sign it.
const Disclaimer = "This draft was prepared by Sentinel; it is not legal advice."

// DraftBanner opens every draft. The header makes it clear in a mail client
// that this is a draft and that sending it is the user's act.
const DraftBanner = "> DRAFT - review and send it yourself; this is not legal advice"

// Profile is the user's notice identity: the values every channel asks for and
// that Sentinel must never invent (market report §5.6, rule 5). It is filled in
// Settings once and reused.
type Profile struct {
	Name      string `json:"name"`
	Email     string `json:"email"`
	Address   string `json:"address"`
	Phone     string `json:"phone"`
	Company   string `json:"company"`
	Signature string `json:"signature"`
}

// Case is the suspect the notice is about: what was compared, where it lives,
// and who hosts it. The store's LineupCase maps onto it one field at a time.
type Case struct {
	Title string `json:"title"`
	// SuspectURL is the exact address the notice names. A decode-only case has
	// the repository or folder instead.
	SuspectURL  string `json:"suspectUrl"`
	SuspectRoot string `json:"suspectRoot"`
	RepoURL     string `json:"repoUrl"`
	Commit      string `json:"commit"`
	// Host and AbuseContact come from notice.DetectHost.
	Host         string `json:"host"`
	AbuseContact string `json:"abuseContact"`
	// Package names an app store listing's identifier when the user has it.
	Package string `json:"package"`
}

// Input is everything a draft is written from: the user's identity, the case,
// and the comparison report that proves the claim.
type Input struct {
	Profile Profile
	Case    Case
	Report  lineup.Report
	// OriginalURL is the work's public address; it falls back to the URL the
	// report was captured from.
	OriginalURL string
	// WitnessDigest names the timestamped bundle that proves the work predates
	// the copy; empty means no bundle is cited.
	WitnessDigest string
	// Evidence lists the pack's files so the draft can point at them.
	Evidence []string
}

// value resolves one field key from the profile, the case and the report, so
// the required-field check and the rendered body cannot disagree.
func (in Input) value(key string) string {
	switch key {
	case FieldName:
		return strings.TrimSpace(in.Profile.Name)
	case FieldEmail:
		return strings.TrimSpace(in.Profile.Email)
	case FieldAddress:
		return strings.TrimSpace(in.Profile.Address)
	case FieldPhone:
		return strings.TrimSpace(in.Profile.Phone)
	case FieldCompany:
		return strings.TrimSpace(in.Profile.Company)
	case FieldSignature:
		return strings.TrimSpace(in.Profile.Signature)
	case FieldWorkTitle:
		// The report's app name, never the case title: an auto title carries the
		// suspect's own text and this value can reach a signed notice.
		return strings.TrimSpace(in.Report.App)
	case FieldOriginalURL:
		return firstNonEmpty(in.OriginalURL, in.Report.Inputs.OriginalURL)
	case FieldSuspectURL:
		return firstNonEmpty(in.Case.SuspectURL, in.Report.Suspect.URL, in.Case.RepoURL, in.Report.Suspect.Repo)
	case FieldRepoURL:
		return firstNonEmpty(in.Case.RepoURL, in.Report.Suspect.Repo, githubRepoOf(in.Case.SuspectURL), githubRepoOf(in.Report.Suspect.URL))
	case FieldHost:
		return firstNonEmpty(in.Case.Host)
	case FieldAbuseContact:
		return firstNonEmpty(in.Case.AbuseContact)
	case FieldHostedPackage:
		return strings.TrimSpace(in.Case.Package)
	}
	return ""
}

// firstNonEmpty returns the first value that has content.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
