package dragnet

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Fake credentials are assembled at runtime so no provider-shaped literal sits
// in the source tree. alnum8 and hex8 are the building blocks.
const (
	alnum8 = "aB3dE5fG"
	hex8   = "0a1b2c3d"
)

// jwtLike builds a three-part token whose payload is the JSON text given.
func jwtLike(payload string) string {
	return "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + "aB3-aB3-aB3-aB3-"
}

type secretCase struct {
	name  string
	rule  string // the named rule whose Why/Fix/Autofix the finding must carry
	prev  string
	line  string
	sev   Severity
	match bool
}

func secretCases() []secretCase {
	const ctx = `const k = "`
	const q = `"`
	return []secretCase{
		// Anthropic and OpenRouter keep their own prefixes and never fall into the OpenAI rule.
		{name: "anthropic key", rule: "Anthropic API key", line: ctx + "sk" + "-ant-api03-" + strings.Repeat(alnum8, 10) + q, sev: Critical, match: true},
		{name: "anthropic short body", line: ctx + "sk" + "-ant-api03-abc" + q},
		{name: "openrouter key", rule: "OpenRouter API key", line: ctx + "sk" + "-or-v1-" + strings.Repeat(hex8, 8) + q, sev: Critical, match: true},
		{name: "openrouter short body", line: ctx + "sk" + "-or-v1-0a1b" + q},

		{name: "openai project key", rule: "OpenAI-style API key", line: ctx + "sk" + "-proj-" + strings.Repeat("a1B2", 6) + q, sev: Critical, match: true},
		{name: "openai legacy key", rule: "OpenAI-style API key", line: ctx + "sk-" + strings.Repeat("aB3", 12) + q, sev: Critical, match: true},
		{name: "openai T3BlbkFJ key", rule: "OpenAI-style API key", line: ctx + "sk-" + alnum8 + "T3BlbkFJ" + alnum8 + "aB3dE5fG7h" + q, sev: Critical, match: true},
		{name: "openai example placeholder", line: ctx + "sk" + "-proj-" + "EXAMPLE" + strings.Repeat("0", 8) + q},
		{name: "openai all x placeholder", line: ctx + "sk" + "-proj-" + "xxxxxxxxxxxxxxxxxxxx" + q},

		{name: "groq key", rule: "Groq API key", line: ctx + "gsk" + "_" + strings.Repeat(alnum8, 5) + q, sev: Critical, match: true},
		{name: "groq short body", line: ctx + "gsk" + "_abc" + q},
		{name: "perplexity key", rule: "Perplexity API key", line: ctx + "pplx" + "-" + strings.Repeat(alnum8, 5) + q, sev: Critical, match: true},
		{name: "perplexity short body", line: ctx + "pplx" + "-abc" + q},
		{name: "xai key", rule: "xAI API key", line: ctx + "xai" + "-" + strings.Repeat(alnum8, 8) + q, sev: Critical, match: true},
		{name: "xai short body", line: ctx + "xai" + "-abc" + q},
		{name: "replicate token", rule: "Replicate API token", line: ctx + "r8" + "_" + strings.Repeat("aB3_dE5-", 5) + q, sev: Critical, match: true},
		{name: "replicate short body", line: ctx + "r8" + "_abc" + q},
		{name: "hugging face token", rule: "Hugging Face token", line: ctx + "hf" + "_" + strings.Repeat("aBcDeFgHiJ", 4) + q, sev: Critical, match: true},
		{name: "hugging face short body", line: ctx + "hf" + "_abc" + q},

		{name: "supabase secret key", rule: "Supabase secret key", line: ctx + "sb" + "_secret_" + strings.Repeat(alnum8, 3) + q, sev: Critical, match: true},
		{name: "supabase publishable key is public", line: ctx + "sb" + "_publishable_" + strings.Repeat(alnum8, 3) + q},
		{name: "supabase access token", rule: "Supabase access token", line: ctx + "sbp" + "_" + strings.Repeat(hex8, 5) + q, sev: High, match: true},
		{name: "supabase access token one hex short", line: ctx + "sbp" + "_" + strings.Repeat(hex8, 5)[:39] + q},

		// AWS keys: the bound check rejects an id buried in a longer token.
		{name: "aws access key", rule: "AWS access key", line: ctx + "AK" + "IA" + "QYLPMN5HHHFQ7TRE" + q, sev: Critical, match: true},
		{name: "aws access key glued to base64", line: ctx + "X" + "AK" + "IA" + "QYLPMN5HHHFQ7TRE" + q},
		{name: "aws temporary key", rule: "AWS temporary access key", line: ctx + "AS" + "IA" + "QYLPMN5HHHFQ7TRE" + q, sev: High, match: true},
		{name: "aws secret access key", rule: "AWS secret access key", line: `aws_secret_access_key = "` + "wJa" + "lrXUtnFEMI" + "K7MDENG" + "bPxRfiCYzQ9Lk3Vm2Nb8" + q, sev: Critical, match: true},
		{name: "aws secret lowercase only", line: `aws_secret_access_key = "abcdefghijklmnopqrstuvwxyzabcdefghijklmn"`},

		{name: "gcp service account key", rule: "GCP service account key", line: `  "private_key_id": "` + strings.Repeat(hex8, 5) + `",`, sev: Medium, match: true},
		{name: "gcp service account key in service account file", prev: `{ "type": "service_account",`, rule: "GCP service account key", line: `  "private_key_id": "` + strings.Repeat(hex8, 5) + `",`, sev: Critical, match: true},
		{name: "gcp key id short", line: `"private_key_id": "short"`},

		{name: "google oauth client secret", rule: "Google OAuth client secret", line: ctx + "GOCSPX" + "-" + strings.Repeat("aB3-dE5_", 4)[:28] + q, sev: High, match: true},
		{name: "google oauth client secret short", line: ctx + "GOCSPX" + "-abc" + q},
		{name: "google oauth refresh token", rule: "Google OAuth refresh token", line: ctx + "1//0" + strings.Repeat("aB3-dE5_", 5) + q, sev: High, match: true},
		{name: "google oauth refresh short", line: ctx + "1//0abc" + q},

		{name: "google api key generic", rule: "Google API key", line: ctx + "AIza" + strings.Repeat("aB3-dE5_", 4) + "abc" + q, sev: Medium, match: true},
		{name: "google api key gemini", rule: "Google API key", line: `const GEMINI_API_KEY = "` + "AIza" + strings.Repeat("aB3-dE5_", 4) + "abc" + q, sev: High, match: true},
		{name: "google api key maps is low", rule: "Google API key", line: `<script src="https://maps.googleapis.com/maps/api/js?key=` + "AIza" + strings.Repeat("aB3-dE5_", 4) + "abc" + `"></script>`, sev: Low, match: true},
		{name: "google api key firebase is low", rule: "Google API key", line: `apiKey: "` + "AIza" + strings.Repeat("aB3-dE5_", 4) + "abc" + `", authDomain: "app.firebaseapp.com"`, sev: Low, match: true},
		{name: "google api key short body", line: ctx + "AIza" + "abc" + q},

		{name: "stripe live secret key", rule: "Stripe secret key", line: ctx + "sk" + "_live_" + strings.Repeat(alnum8, 2) + q, sev: Critical, match: true},
		{name: "stripe publishable key is public", line: ctx + "pk" + "_live_" + strings.Repeat(alnum8, 4) + q},
		{name: "stripe test secret key", rule: "Stripe test key", line: ctx + "sk" + "_test_" + strings.Repeat(alnum8, 2) + q, sev: Medium, match: true},
		{name: "stripe webhook secret", rule: "Stripe webhook secret", line: ctx + "whsec" + "_" + strings.Repeat(alnum8, 4) + q, sev: High, match: true},
		{name: "stripe webhook secret short", line: ctx + "whsec" + "_abc" + q},

		{name: "sentry auth token", rule: "Sentry auth token", line: ctx + "sntryu" + "_" + strings.Repeat(hex8, 8) + q, sev: High, match: true},
		{name: "sentry auth token short", line: ctx + "sntryu" + "_0a1b" + q},

		{name: "github token", rule: "GitHub token", line: ctx + "ghp" + "_" + strings.Repeat(alnum8, 5) + q, sev: Critical, match: true},
		{name: "github fine-grained token", rule: "GitHub token", line: ctx + "github" + "_pat_" + strings.Repeat("aB3_dE5f", 9) + q, sev: Critical, match: true},
		{name: "github token short", line: ctx + "ghp" + "_abc" + q},
		{name: "github app token", rule: "GitHub app token", line: ctx + "ghs" + "_" + strings.Repeat(alnum8, 5) + q, sev: Medium, match: true},
		{name: "gitlab token", rule: "GitLab token", line: ctx + "glpat" + "-" + strings.Repeat("aB3-dE5_", 3) + q, sev: Critical, match: true},
		{name: "gitlab token short", line: ctx + "glpat" + "-abc" + q},
		{name: "slack bot token", rule: "Slack token", line: ctx + "xox" + "b-" + "123456789012" + "-" + "123456789012" + "-" + alnum8 + alnum8 + q, sev: Critical, match: true},
		{name: "slack token short", line: ctx + "xox" + "b-12-34" + q},
		{name: "slack bot token, benchmark shape", rule: "Slack token", line: ctx + "xox" + "b-" + strings.Repeat(alnum8, 5) + q, sev: Critical, match: true},
		{name: "linear api key", rule: "Linear API key", line: ctx + "lin" + "_api_" + strings.Repeat(alnum8, 5) + q, sev: High, match: true},
		{name: "linear api key short", line: ctx + "lin" + "_api_" + "TooShort1" + q},
		{name: "telegram bot token", rule: "Telegram bot token", line: ctx + "71" + "23456" + ":" + strings.Repeat("aB3-dE5_", 5)[:35] + q, sev: High, match: true},
		{name: "telegram token short secret part", line: ctx + "7123456:" + "aB3dE5" + q},
		{name: "doppler personal token", rule: "Doppler personal token", line: ctx + "dp.pt." + strings.Repeat(alnum8, 6)[:43] + q, sev: High, match: true},
		{name: "doppler token short", line: ctx + "dp.pt." + "abc123" + q},
		{name: "pypi upload token", rule: "PyPI upload token", line: ctx + "pypi-AgEIcHlwaS5vcmc" + strings.Repeat(alnum8, 8) + q, sev: High, match: true},
		{name: "pypi prefix alone", line: ctx + "pypi-AgEIcHlwaS5vcmc" + "abc" + q},
		{name: "mailgun key bare in comment", rule: "Mailgun API key", line: "// old key: key-" + strings.Repeat(hex8, 4), sev: High, match: true},
		{name: "mailgun key bare short", line: ctx + "key-" + strings.Repeat(hex8, 3) + q},

		{name: "slack webhook url", rule: "Chat webhook URL", line: `url: "https://hooks.slack.com/services/` + strings.Repeat(alnum8, 6) + q, sev: High, match: true},
		{name: "slack webhook short", line: `url: "https://hooks.slack.com/services/short` + q},
		{name: "discord webhook url", rule: "Chat webhook URL", line: `url: "https://discord.com/api/webhooks/12345678901234567/` + strings.Repeat("aB3-dE5_", 8) + q, sev: High, match: true},
		{name: "teams webhook url", rule: "Chat webhook URL", line: `url: "https://acme.webhook.office.com/webhookb2/` + hexUUID + "@" + hexUUID + "/IncomingWebhook/" + strings.Repeat(hex8, 4) + "/" + hexUUID + q, sev: High, match: true},

		{name: "twilio auth token", rule: "Twilio auth token", line: `twilio_auth_token = "` + strings.Repeat(hex8, 4) + q, sev: Critical, match: true},
		{name: "twilio account sid is public", line: `twilio_account_sid = "AC` + strings.Repeat(hex8, 4) + q},
		{name: "twilio api key", rule: "Twilio API key", line: ctx + "SK" + strings.Repeat(hex8, 4) + q, sev: Medium, match: true},
		{name: "twilio api key glued to letter", line: ctx + "ASK" + strings.Repeat(hex8, 4) + q},

		{name: "sendgrid api key", rule: "SendGrid API key", line: ctx + "SG." + strings.Repeat("aB3-dE5_", 8) + q, sev: Critical, match: true},
		{name: "sendgrid short", line: ctx + "SG.abc" + q},
		{name: "mailgun key", rule: "Mailgun API key", line: `mailgun_api_key = "key-` + strings.Repeat(hex8, 4) + q, sev: High, match: true},
		{name: "mailgun domain is public", line: `mailgun_domain = "mg.example.org"`},

		{name: "npm token", rule: "npm token", line: ctx + "npm" + "_" + strings.Repeat(alnum8, 4) + "aB3d" + q, sev: Critical, match: true},
		{name: "npm token short", line: ctx + "npm" + "_abc" + q},
		{name: "npm auth token", rule: "npm auth token", line: `//registry.npmjs.org/:_authToken=` + "aB3dE5fG7hJ9kL1m", sev: Critical, match: true},
		{name: "npm auth token from env ref", line: `//registry.npmjs.org/:_authToken=${NPM_TOKEN}`},

		{name: "mapbox secret token", rule: "Mapbox secret token", line: ctx + "sk." + strings.Repeat("aB3-dE5_.", 9) + q, sev: High, match: true},
		{name: "mapbox public token is public", line: ctx + "pk." + strings.Repeat("aB3-dE5_.", 9) + q},

		{name: "algolia admin key", rule: "Algolia admin key", line: `algolia_admin_api_key = "` + strings.Repeat(hex8, 4) + q, sev: High, match: true},
		{name: "algolia search key is public", line: `algolia_search_key = "` + strings.Repeat(hex8, 4) + q},
		{name: "shopify token", rule: "Shopify access token", line: ctx + "shpat" + "_" + strings.Repeat(hex8, 4) + q, sev: High, match: true},
		{name: "shopify token short", line: ctx + "shpat" + "_" + strings.Repeat(hex8, 2)[:10] + q},
		{name: "digitalocean token", rule: "DigitalOcean token", line: ctx + "dop" + "_v1_" + strings.Repeat(hex8, 8) + q, sev: High, match: true},
		{name: "digitalocean token short", line: ctx + "dop" + "_v1_0a1b" + q},
		{name: "databricks token", rule: "Databricks token", line: ctx + "dap" + "i" + strings.Repeat(hex8, 4) + q, sev: High, match: true},
		{name: "databricks token short", line: ctx + "dap" + "i" + "abc" + q},
		{name: "age secret key", rule: "age secret key", line: ctx + "AGE-SECRET-KEY-1" + strings.Repeat("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 2)[:58] + q, sev: High, match: true},
		{name: "age secret key short", line: ctx + "AGE-SECRET-KEY-1QPZRY9" + q},

		{name: "private key on one line", rule: "Private key", line: `const pem = "` + pemHeader + `\n` + strings.Repeat("MIIEvQIBAD", 5) + q, sev: Critical, match: true},
		{name: "private key header only", line: `const pem = "` + pemHeader + `"`},
		{name: "private key body after header line", rule: "Private key", prev: pemHeader, line: strings.Repeat("MIIEvQIBAD", 5), sev: Critical, match: true},
		{name: "body after non-key header", prev: "-----BEGIN CERTIFICATE-----", line: strings.Repeat("MIIEvQIBAD", 5)},

		{name: "database url", rule: "Database URL", line: `const url = "postgres://app:` + "s3cr3tPassw0rd" + `@db.internal.example.com/app"`, sev: High, match: true},
		{name: "database url localhost is low", rule: "Database URL", line: `const url = "postgres://app:` + "s3cr3tPassw0rd" + `@localhost:5432/app"`, sev: Low, match: true},
		{name: "database url env placeholder", line: `const url = "postgres://app:$DB_PASS@db.example.com/app"`},

		{name: "basic-auth url", rule: "Basic-auth URL", line: `fetch("https://deploy:` + "h7Kq2Vn9Lx" + `@git.example.com/repo.git")`, sev: Medium, match: true},
		{name: "sentry dsn is not a secret", line: `const dsn = "https://user:` + "h7Kq2Vn9Lx" + `@o1.ingest.sentry.io/1"`},

		{name: "json web token with service role", rule: "JSON Web Token", line: ctx + jwtLike(`{"role":"service_role","iss":"x"}`) + q, sev: Critical, match: true},
		{name: "json web token plain", rule: "JSON Web Token", line: ctx + jwtLike(`{"sub":"u1"}`) + q, sev: Medium, match: true},
		{name: "json web token anon is public", line: ctx + jwtLike(`{"role":"anon"}`) + q},
		{name: "json web token with expiry", line: ctx + jwtLike(`{"sub":"u1","exp":1900000000}`) + q},
		{name: "json web token jwt.io sample", line: ctx + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ" + "." + "SflKxw" + "RJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" + q},

		{name: "credential assignment", rule: "Credential assignment", line: `const cfg = { password: "Xk9f2Lm4Qp7Rt1Vw3Yz6" }`, sev: High, match: true},
		{name: "credential assignment client secret", rule: "Credential assignment", line: `const cfg = { clientSecret: "Qm7Lp2Xr9Ks4Vn8Tj3Hb1" }`, sev: High, match: true},
		{name: "credential assignment lowercase word", line: `const cfg = { password: "correcthorsebatterystaple" }`},
		{name: "credential assignment path", line: `const cfg = { api_key: "src/components/forms/index.js" }`},
		{name: "credential assignment env ref", line: `const cfg = { token: "${DB_PASSWORD_SECRET_VAR}" }`},
		{name: "credential assignment x run", line: `const cfg = { token: "xxxxxxxxxxxxxxxxxxxx" }`},
		{name: "credential assignment your key", line: `const cfg = { apiKey: "YOUR_API_KEY_HERE_1234" }`},
	}
}

// hexUUID is a 36-character UUID shape in lowercase hex.
const hexUUID = "0a1b2c3d-0a1b-2c3d-4e5f-0a1b2c3d4e5f"

func secretRuleByName(t *testing.T, name string) secretRule {
	t.Helper()
	for _, r := range secretRules {
		if r.name == name {
			return r
		}
	}
	t.Fatalf("no secret rule named %q", name)
	return secretRule{}
}

func TestSecretRules(t *testing.T) {
	covered := map[string]bool{}
	for _, tc := range secretCases() {
		if tc.match {
			covered[tc.rule] = true
		}
		t.Run(tc.name, func(t *testing.T) {
			got, _ := scanSecrets(tc.line, tc.prev, Location{})
			if !tc.match {
				if len(got) != 0 {
					t.Fatalf("want no finding, got %d: %+v", len(got), got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want exactly one finding, got %d: %+v", len(got), got)
			}
			f := got[0]
			if f.Severity != tc.sev {
				t.Errorf("severity = %s, want %s", f.Severity, tc.sev)
			}
			r := secretRuleByName(t, tc.rule)
			if f.Why != r.why || f.Fix != r.fix {
				t.Errorf("finding does not carry rule %q advice: %+v", tc.rule, f)
			}
			if tc.prev == "" && f.Autofix != r.autofix {
				t.Errorf("autofix = %v, want %v (rule %q)", f.Autofix, r.autofix, tc.rule)
			}
			if !strings.Contains(f.Evidence, "[SECRET_") {
				t.Errorf("evidence %q carries no redaction placeholder", f.Evidence)
			}
		})
	}
	for _, r := range secretRules {
		if !covered[r.name] {
			t.Errorf("rule %q has no must-match case", r.name)
		}
	}
}

func TestSecretPublicShapesNeverClaimed(t *testing.T) {
	// Public-by-design values must not produce a finding from the named rules or
	// the entropy pass, and must not claim the line for the env scanner.
	for _, line := range []string{
		`const k = "pk_live_` + strings.Repeat(alnum8, 4) + `"`,
		`const k = "sb_publishable_` + strings.Repeat(alnum8, 3) + `"`,
		`const k = "pk.` + strings.Repeat("aB3-dE5_.", 9) + `"`,
	} {
		if got, claimed := scanSecrets(line, "", Location{}); len(got) != 0 || claimed {
			t.Errorf("public value reported: %q -> %+v", line, got)
		}
	}
}

func TestSecretNamedOnlyForDocs(t *testing.T) {
	line := `Example: value = "Xk9f2Lm4Qp7Rt1Vw3Yz6Ba8Cd0Ef5Gh2"`
	if got, claimed := scanNamedSecrets(line, "", Location{}); len(got) != 0 || claimed {
		t.Fatalf("docs path reported an unnamed value: %+v", got)
	}
	key := "sk" + "-proj-" + strings.Repeat("a1B2", 6)
	if got, claimed := scanNamedSecrets("Set "+key+" in the console", "", Location{}); len(got) != 1 || !claimed {
		t.Fatalf("docs path missed a named key: %+v claimed=%v", got, claimed)
	}
}

func TestSecretMinifiedLineStaysFast(t *testing.T) {
	openai := "sk" + "-proj-" + strings.Repeat("a1B2", 6)
	github := "ghp" + "_" + strings.Repeat(alnum8, 5)
	line := strings.Repeat("x=1;", 500_000) + `a="` + openai + `";` + strings.Repeat("y=2;", 100) + `b="` + github + `"`
	got, _ := scanSecrets(line, "", Location{})
	if len(got) != 2 {
		t.Fatalf("minified line: got %d findings, want 2", len(got))
	}
}

func TestSecretEvidenceNeverLeaks(t *testing.T) {
	keys := []string{
		"sk" + "-proj-" + strings.Repeat("a1B2", 6),
		"ghp" + "_" + strings.Repeat(alnum8, 5),
		"sk" + "_live_" + strings.Repeat(alnum8, 2),
		"AK" + "IA" + "QYLPMN5HHHFQ7TRE",
	}
	for _, key := range keys {
		line := strings.Repeat("filler ", 40) + `k = "` + key + `"`
		got, _ := scanSecrets(line, "", Location{})
		if len(got) == 0 {
			t.Fatalf("no finding for %q", key)
		}
		for _, f := range got {
			if strings.Contains(f.Evidence, key) || strings.Contains(f.Evidence, key[len(key)-12:]) {
				t.Errorf("evidence leaks the value: %q", f.Evidence)
			}
		}
	}
}

func TestRedactEvidenceMasksBeforeTruncating(t *testing.T) {
	key := "sk" + "-proj-" + strings.Repeat("a1B2", 6)
	// The key starts after the 160-byte cut, so truncation alone would leave
	// it out; masking has to run on the whole string first.
	out := redactEvidence(strings.Repeat("a ", 90) + key)
	if strings.Contains(out, key[len(key)-12:]) {
		t.Errorf("evidence leaks the value tail: %q", out)
	}
}

func TestScanEnvLine(t *testing.T) {
	key := "sk" + "-proj-" + strings.Repeat("a1B2", 6)
	tests := []struct {
		name string
		line string
		want int
	}{
		{name: "secret name with value", line: "OPENAI_KEY=abcdefgh1234567890", want: 1},
		{name: "export with quotes", line: `export OPENAI_KEY="abcdefgh1234567890"`, want: 1},
		{name: "public env name", line: "NEXT_PUBLIC_API_KEY=abcdefgh1234567890"},
		{name: "publishable env name", line: "STRIPE_PUBLISHABLE_KEY=abcdefgh12345"},
		{name: "not a secret name", line: "PORT=3000"},
		{name: "placeholder value", line: "API_TOKEN=YOUR_TOKEN_HERE"},
		{name: "boolean value", line: "DEBUG_AUTH=true"},
		{name: "short value", line: "SECRET_KEY=short"},
		{name: "comment line", line: "# SECRET_TOKEN=abcdefgh1234"},
		{name: "named rule claims the line", line: "OPENAI_KEY=" + key},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scanEnvLine(tc.line, Location{})
			if len(got) != tc.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestIsLockfile(t *testing.T) {
	tests := map[string]bool{
		"package-lock.json": true, "web/yarn.lock": true, "go.sum": true,
		"Cargo.lock": true, "package.json": false, "lock.go": false, "go.mod": false,
	}
	for rel, want := range tests {
		if got := isLockfile(rel); got != want {
			t.Errorf("isLockfile(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestIsTestOrExamplePath(t *testing.T) {
	tests := map[string]bool{
		"src/__tests__/app.ts": true, "tests/x.go": true, "web/src/fixtures/keys.json": true,
		"app.test.ts": true, "app.spec.tsx": true, "Button.stories.tsx": true,
		".env.example": true, "config.sample": true, "x_test.go": true,
		"src/app.ts": false, "src/testing/config.ts": false, "contest.ts": false,
	}
	for rel, want := range tests {
		if got := isTestOrExamplePath(rel); got != want {
			t.Errorf("isTestOrExamplePath(%q) = %v, want %v", rel, got, want)
		}
	}
}

// A reference to where a secret lives (Supabase env(NAME), an os.Getenv lookup)
// is the fix, not the leak: it must never be reported as a credential.
func TestSecretReferencesAreNotCredentials(t *testing.T) {
	for _, line := range []string{
		`openai_api_key = "env(OPENAI_API_KEY)"`,
		`# secret_key = "env(SECRET_VALUE)"`,
		`s3_secret_key = "env(S3_SECRET_KEY)"`,
		`api_secret = "op://vault/item/field"`,
		`client_secret = "vault:kv/data/app#client_secret"`,
	} {
		if got, _ := scanSecrets(line, "", Location{File: "supabase/config.toml"}); len(got) != 0 {
			t.Errorf("%q reported as a secret: %+v", line, got)
		}
	}
}
