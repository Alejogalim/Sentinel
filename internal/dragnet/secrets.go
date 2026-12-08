package dragnet

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"

	"github.com/Alejogalim/sentinel/internal/ai"
)

// secretRule is a named credential pattern. Group 1 of re is the secret value;
// the whole match is what the scan claims. Rules are ordered specific first:
// once a span is claimed, later rules and the entropy pass skip it.
type secretRule struct {
	name     string
	re       *regexp.Regexp
	severity Severity
	why      string
	fix      string
	autofix  bool
	// bound rejects a value preceded by an identifier or base64 character,
	// so a key buried inside a longer token is not reported.
	bound bool
	// keywords is a cheap prefilter: the line must contain one before the
	// regex runs. Empty means always run. fold compares them case-insensitively
	// (keywords must then be lower case).
	keywords []string
	fold     bool
	// grade may demote or drop a regex hit. nil keeps severity as given.
	grade func(c secretCand) (Severity, bool)
	// codeOnly marks a heuristic that reads a name and a literal, the way docs
	// write examples. The docs path skips it.
	codeOnly bool
}

// secretCand is one regex hit handed to a grade function.
type secretCand struct {
	line, prev, match, val string
}

const (
	whyLeakedKey   = "Anyone who opens devtools or reads the shipped bundle can use this credential."
	fixServerKey   = "Move the call behind your server and keep the credential in the server environment."
	fixRotateKey   = "Revoke or rotate the credential, then load its replacement from a secret store."
	jwtSampleSigil = "SflKxw" + "RJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)

var secretRules = []secretRule{
	{
		name: "Anthropic API key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})`),
		keywords: []string{"sk-ant-"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		name: "OpenRouter API key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(sk-or-v1-[0-9a-f]{64,})`),
		keywords: []string{"sk-or-v1-"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		// Covers project, service-account and admin keys, legacy hyphen-free
		// keys, and keys with the T3BlbkFJ marker. Excludes sk-ant-/sk-or-.
		name: "OpenAI-style API key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-[A-Za-z0-9]{32,})`),
		keywords: []string{"sk-"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		name: "Groq API key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(gsk_[A-Za-z0-9]{40,})`),
		keywords: []string{"gsk_"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		name: "Perplexity API key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(pplx-[A-Za-z0-9]{40,})`),
		keywords: []string{"pplx-"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		name: "xAI API key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(xai-[A-Za-z0-9]{60,})`),
		keywords: []string{"xai-"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		name: "Replicate API token", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(r8_[A-Za-z0-9_-]{30,})`),
		keywords: []string{"r8_"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		name: "Hugging Face token", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(hf_[A-Za-z]{34,})`),
		keywords: []string{"hf_"},
		why:      whyLeakedKey, fix: fixServerKey,
	},
	{
		name: "Supabase secret key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(sb_secret_[A-Za-z0-9_-]{20,})`),
		keywords: []string{"sb_secret_"},
		why:      "A Supabase secret key bypasses row-level security on every table.",
		fix:      fixServerKey,
	},
	{
		name: "Supabase access token", severity: High, autofix: true, bound: true,
		re:       regexp.MustCompile(`(sbp_[0-9a-f]{40})`),
		keywords: []string{"sbp_"},
		why:      "A Supabase personal access token manages every project on the account.",
		fix:      fixRotateKey,
	},
	{
		name: "AWS access key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(AKIA[A-Z2-7]{16})`),
		keywords: []string{"AKIA"},
		why:      "A leaked AWS key is a billing incident waiting to happen.",
		fix:      "Rotate the key, remove it from the client, and put signing on the server.",
	},
	{
		name: "AWS temporary access key", severity: High, autofix: true, bound: true,
		re:       regexp.MustCompile(`((?:ASIA|ABIA|ACCA)[A-Z2-7]{16})`),
		keywords: []string{"ASIA", "ABIA", "ACCA"},
		why:      "A temporary AWS credential still grants access until it expires.",
		fix:      "Revoke the session, remove it from the client, and use short-lived roles on the server.",
	},
	{
		name: "AWS secret access key", severity: Critical, autofix: false,
		re:       regexp.MustCompile(`(?i)aws[\w.-]{0,30}secret[\w.-]{0,20}["'\s:=]{1,6}["']?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|$)`),
		keywords: []string{"aws"}, fold: true,
		grade: awsSecretGrade,
		why:   "The AWS secret key signs requests for the whole account.",
		fix:   "Rotate the key pair and load the secret from a server-side store.",
	},
	{
		name: "GCP service account key", severity: Medium, autofix: false,
		re:       regexp.MustCompile(`"private_key_id"\s*:\s*"([0-9a-f]{40})"`),
		keywords: []string{"private_key_id"},
		grade:    gcpKeyGrade,
		why:      "A Google service account key authenticates as that account with no further check.",
		fix:      fixRotateKey,
	},
	{
		name: "Google OAuth client secret", severity: High, autofix: false,
		re:       regexp.MustCompile(`(GOCSPX-[A-Za-z0-9_-]{28})`),
		keywords: []string{"GOCSPX-"},
		why:      "An OAuth client secret lets anyone impersonate your app to Google.",
		fix:      fixRotateKey,
	},
	{
		name: "Google OAuth refresh token", severity: High, autofix: false,
		re:       regexp.MustCompile(`(1//0[A-Za-z0-9_-]{40,})`),
		keywords: []string{"1//0"},
		why:      "A refresh token mints new access tokens for the user's Google account.",
		fix:      fixRotateKey,
	},
	{
		name: "Google API key", severity: Medium, autofix: true, bound: true,
		re:       regexp.MustCompile(`(AIza[0-9A-Za-z_-]{35})`),
		keywords: []string{"AIza"},
		grade:    googleKeyGrade,
		why:      "Quota theft: anyone can bill your project until the key is capped or removed.",
		fix:      "Restrict the key by referrer/API and move privileged calls to the server.",
	},
	{
		name: "Stripe secret key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`((?:sk|rk)_live_[A-Za-z0-9]{16,})`),
		keywords: []string{"sk_live_", "rk_live_"},
		why:      "A secret key in the bundle can move money.",
		fix:      "Use a publishable key in the client and keep the secret key server-side.",
	},
	{
		name: "Stripe test key", severity: Medium, autofix: true, bound: true,
		re:       regexp.MustCompile(`((?:sk|rk)_test_[A-Za-z0-9]{16,})`),
		keywords: []string{"sk_test_", "rk_test_"},
		why:      "A test secret key still authenticates to the Stripe test account.",
		fix:      fixServerKey,
	},
	{
		name: "Stripe webhook secret", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(whsec_[A-Za-z0-9]{32,})`),
		keywords: []string{"whsec_"},
		why:      "A webhook signing secret lets anyone forge Stripe events to your server.",
		fix:      fixRotateKey,
	},
	{
		name: "Sentry auth token", severity: High, autofix: false,
		re:       regexp.MustCompile(`(sntryu_[a-f0-9]{64}|sntrys_eyJpYXQiO[A-Za-z0-9+/=_]{40,})`),
		keywords: []string{"sntryu_", "sntrys_"},
		why:      "A Sentry auth token reads and edits the organization's projects.",
		fix:      fixRotateKey,
	},
	{
		name: "GitHub token", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(gh[por]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{70,})`),
		keywords: []string{"ghp_", "gho_", "ghr_", "github_pat_"},
		why:      "This token can read or write your repositories.",
		fix:      "Revoke it, then issue a scoped token to a backend service only.",
	},
	{
		name: "GitHub app token", severity: Medium, autofix: true, bound: true,
		re:       regexp.MustCompile(`(gh[su]_[A-Za-z0-9]{36,255}|ghs_\d+_eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)`),
		keywords: []string{"ghs_", "ghu_"},
		why:      "A GitHub app or user-to-server token acts on the repositories it was granted.",
		fix:      "Revoke it and mint tokens on the server only.",
	},
	{
		name: "GitLab token", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(glpat-[A-Za-z0-9_-]{20,})`),
		keywords: []string{"glpat-"},
		why:      "This token can read or write your GitLab projects.",
		fix:      "Revoke it, then issue a scoped token to a backend service only.",
	},
	{
		name: "Slack token", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(xox[bpe]-(?:[0-9]{8,13}-[0-9]{8,13}[A-Za-z0-9-]*|[A-Za-z0-9]{32,})|xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+)`),
		keywords: []string{"xoxb-", "xoxp-", "xoxe-", "xapp-"},
		why:      "A Slack token reads and posts in the workspace it belongs to.",
		fix:      fixRotateKey,
	},
	{
		name: "Linear API key", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(lin_api_[A-Za-z0-9]{40})`),
		keywords: []string{"lin_api_"},
		why:      "A Linear key reads and edits every issue the owner can see.",
		fix:      fixRotateKey,
	},
	{
		name: "Telegram bot token", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`([0-9]{5,10}:[A-Za-z0-9_-]{35})`),
		keywords: []string{":"},
		why:      "A Telegram bot token lets anyone act as the bot and read its messages.",
		fix:      fixRotateKey,
	},
	{
		name: "Doppler personal token", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(dp\.(?:pt|st|sa)\.[A-Za-z0-9]{40,50})`),
		keywords: []string{"dp.pt.", "dp.st.", "dp.sa."},
		why:      "A Doppler token reads every secret in the projects it can reach.",
		fix:      fixRotateKey,
	},
	{
		name: "PyPI upload token", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})`),
		keywords: []string{"pypi-AgEI"},
		why:      "A PyPI token publishes releases of the package it is scoped to.",
		fix:      fixRotateKey,
	},
	{
		name: "Chat webhook URL", severity: High, autofix: false,
		re: regexp.MustCompile(`(https://(?:hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}` +
			`|discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{17,20}/[A-Za-z0-9_-]{60,80}` +
			`|[a-z0-9-]+\.webhook\.office\.com/webhookb2/[0-9a-f@-]+/IncomingWebhook/[0-9a-f]{32}/[0-9a-f-]{36}))`),
		keywords: []string{"hooks.slack.com", "/webhooks/", "webhook.office.com"},
		why:      "Anyone with this URL can post into the channel as your bot.",
		fix:      "Rotate the webhook and call it from the server only.",
	},
	{
		name: "Twilio auth token", severity: Critical, autofix: false,
		re:       regexp.MustCompile(`(?i)twilio[\w .-]{0,30}(?:auth[_-]?token|secret)["'\s:=]{1,6}["']?([0-9a-f]{32})\b`),
		keywords: []string{"twilio"}, fold: true,
		why: "A Twilio auth token sends SMS and calls billed to your account.",
		fix: fixRotateKey,
	},
	{
		name: "Twilio API key", severity: Medium, autofix: false, bound: true,
		re:       regexp.MustCompile(`(SK[0-9a-f]{32})`),
		keywords: []string{"SK"},
		why:      "A Twilio API key sends messages and calls billed to your account.",
		fix:      fixRotateKey,
	},
	{
		name: "SendGrid API key", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(SG\.[A-Za-z0-9_=.-]{60,80})`),
		keywords: []string{"SG."},
		why:      "A SendGrid key sends mail as your domain.",
		fix:      fixRotateKey,
	},
	{
		name: "Mailgun API key", severity: High, autofix: false,
		re:       regexp.MustCompile(`(?i)mailgun[\w .-]{0,30}["'\s:=]{1,6}["']?(key-[0-9a-f]{32})\b`),
		keywords: []string{"mailgun"}, fold: true,
		why: "A Mailgun private key sends mail and reads event logs.",
		fix: fixRotateKey,
	},
	{
		name: "Mailgun API key", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(key-[0-9a-f]{32})\b`),
		keywords: []string{"key-"},
		why:      "A Mailgun private key sends mail and reads event logs.",
		fix:      fixRotateKey,
	},
	{
		name: "Private key", severity: Critical, autofix: true,
		re:       regexp.MustCompile(`-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----(?:\\[rn]|\s)*([A-Za-z0-9+/=]{40,})`),
		keywords: []string{"PRIVATE KEY"},
		why:      "A private key in a shipped file compromises everything it signs.",
		fix:      "Remove the key from the repo, rotate it, and load it from a secret store.",
	},
	{
		name: "Database URL", severity: High, autofix: false,
		re:       regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^\s:@/'"<>]{0,64}:([^\s@/'"<>]{3,100})@[A-Za-z0-9._-]+`),
		keywords: []string{"://"},
		grade:    databaseGrade,
		why:      "A database password in a URL lets anyone who reads the bundle reach the database.",
		fix:      "Move the connection string to the server environment and rotate the password.",
	},
	{
		name: "Basic-auth URL", severity: Medium, autofix: false,
		re:       regexp.MustCompile(`(?i)https?://[^\s:@/'"<>]{1,64}:([^\s@/'"<>]{3,64})@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
		keywords: []string{"@"},
		grade:    basicAuthGrade,
		why:      "A password embedded in a URL is readable by anyone who sees the page source.",
		fix:      "Remove the credentials from the URL and send them in a header from the server.",
	},
	{
		name: "npm token", severity: Critical, autofix: true, bound: true,
		re:       regexp.MustCompile(`(npm_[A-Za-z0-9]{36})`),
		keywords: []string{"npm_"},
		why:      "An npm token publishes packages under your account.",
		fix:      fixRotateKey,
	},
	{
		name: "npm auth token", severity: Critical, autofix: false,
		re:       regexp.MustCompile(`_authToken\s*=\s*([^\s$"'{}]{8,})`),
		keywords: []string{"_authToken"},
		why:      "An npm auth token in .npmrc publishes packages under your account.",
		fix:      fixRotateKey,
	},
	{
		name: "Mapbox secret token", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(sk\.[A-Za-z0-9_.-]{80,240})`),
		keywords: []string{"sk."},
		why:      "A Mapbox secret token can manage the account's tokens and styles.",
		fix:      fixRotateKey,
	},
	{
		name: "Algolia admin key", severity: High, autofix: false,
		re:       regexp.MustCompile(`(?i)algolia[\w .-]{0,30}admin[\w .-]{0,20}["'\s:=]{1,6}["']?([a-f0-9]{32})\b`),
		keywords: []string{"algolia"}, fold: true,
		why: "An Algolia admin key can change and delete every index.",
		fix: fixRotateKey,
	},
	{
		name: "Shopify access token", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})`),
		keywords: []string{"shp"},
		why:      "A Shopify token reads and writes the store's data.",
		fix:      fixRotateKey,
	},
	{
		name: "DigitalOcean token", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(dop_v1_[a-f0-9]{64})`),
		keywords: []string{"dop_v1_"},
		why:      "A DigitalOcean token manages the account's servers and data.",
		fix:      fixRotateKey,
	},
	{
		name: "Databricks token", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(dapi[a-f0-9]{32})`),
		keywords: []string{"dapi"},
		why:      "A Databricks token runs jobs and reads data in the workspace.",
		fix:      fixRotateKey,
	},
	{
		name: "age secret key", severity: High, autofix: false, bound: true,
		re:       regexp.MustCompile(`(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})`),
		keywords: []string{"AGE-SECRET-KEY-1"},
		why:      "An age secret key decrypts every file encrypted to its public half.",
		fix:      fixRotateKey,
	},
	{
		// Last and generic: a JWT is claimed here, so it never double-reports.
		name: "JSON Web Token", severity: Medium, autofix: false, bound: true,
		re:       regexp.MustCompile(`(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`),
		keywords: []string{"eyJ"},
		grade:    jwtGrade,
		why:      "A token with no expiry stays valid for as long as the issuer allows.",
		fix:      "Shorten the lifetime, keep signing on the server, and revoke this token.",
	},
	{
		// Named credential assignments, as a last resort. The grade rejects
		// identifiers, paths, prose and low-entropy values.
		name: "Credential assignment", severity: High, autofix: true, codeOnly: true,
		re:       regexp.MustCompile(`(?i)(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|password|passwd|pwd)["']?\s*[:=]\s*["']([^"'\s]{12,200})["']`),
		keywords: []string{"key", "secret", "token", "pass", "pwd"}, fold: true,
		grade: credentialGrade,
		why:   "A credential literal in client code is readable by every visitor.",
		fix:   "Read it from the environment on the server; never ship it to the browser.",
	},
}

// Grade functions. Each returns the severity to report, or ok=false to drop
// the hit (the span stays claimed so no other rule reports it).

func awsSecretGrade(c secretCand) (Severity, bool) {
	digit, upper, lower := charClasses(c.val)
	return Critical, digit && upper && lower
}

var gcpServiceAccountWord = "service_account"

func gcpKeyGrade(c secretCand) (Severity, bool) {
	if strings.Contains(c.line, gcpServiceAccountWord) || strings.Contains(c.prev, gcpServiceAccountWord) {
		return Critical, true
	}
	return Medium, true
}

var (
	googleGeminiWords   = []string{"gemini", "generativelanguage", "genai", "google_api_key"}
	googleFirebaseWords = []string{"authdomain", "projectid", "messagingsenderid", "firebase"}
)

func googleKeyGrade(c secretCand) (Severity, bool) {
	line, prev := strings.ToLower(c.line), strings.ToLower(c.prev)
	if containsAny(line, googleGeminiWords) || containsAny(prev, googleGeminiWords) {
		return High, true
	}
	if strings.Contains(line, "maps.googleapis.com") {
		return Low, true
	}
	if containsAny(line, googleFirebaseWords) || containsAny(prev, googleFirebaseWords) {
		return Low, true
	}
	return Medium, true
}

func databaseGrade(c secretCand) (Severity, bool) {
	host := c.match[strings.LastIndex(c.match, "@")+1:]
	if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") {
		return Low, true
	}
	return High, true
}

func basicAuthGrade(c secretCand) (Severity, bool) {
	return Medium, !strings.Contains(c.line, "sentry.io")
}

func jwtGrade(c secretCand) (Severity, bool) {
	if strings.Contains(c.val, jwtSampleSigil) {
		return "", false
	}
	parts := strings.Split(c.val, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var p struct {
		Role string `json:"role"`
		Exp  any    `json:"exp"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return "", false
	}
	switch {
	case p.Role == "service_role":
		return Critical, true
	case p.Role == "anon", p.Exp != nil:
		return "", false
	}
	return Medium, true
}

func credentialGrade(c secretCand) (Severity, bool) {
	v := c.val
	if len(v) < 16 {
		return "", false
	}
	digit, upper, lower := charClasses(v)
	if !digit && !(upper && lower) {
		return "", false
	}
	if !digit && entropyIdentRe.MatchString(v) {
		return "", false
	}
	if mostlyLowercase(v) && strings.ContainsAny(v, "/.") {
		return "", false
	}
	if entropyWordChain(v) || entropyOf(v) < 2.5 {
		return "", false
	}
	return High, true
}

// charClasses reports which character classes appear in v.
func charClasses(v string) (digit, upper, lower bool) {
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		}
	}
	return digit, upper, lower
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// redactEvidence scrubs anything secret-shaped out of a finding's evidence so
// the UI can show it and a cloud call can send it.
func redactEvidence(s string) string {
	s = maskSecretValues(strings.Join(strings.Fields(s), " "))
	if len(s) > 160 {
		s = s[:157] + "…"
	}
	red, _ := ai.Redact(s)
	return red
}
