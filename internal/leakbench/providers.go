package leakbench

import (
	"math/rand/v2"
	"strings"
)

// Character sets for provider value bodies.
const (
	alnum    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	urlsafe  = alnum + "_-"
	hexLower = "0123456789abcdef"
	letters  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	awsAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// provider is one secret format. Parts are concatenated at runtime so no
// provider-shaped literal exists in source or testdata (the pre-commit hook
// and TestNoProviderLiteralsInTestdata both depend on that).
type provider struct {
	Slug     string
	Env      string
	Parts    []string
	Alphabet string
	Length   int
	// Source says where the format comes from: the provider's documented
	// key shape, never Dragnet's rules.
	Source string
}

// providers is the pre-registered provider set. Adding is allowed; removing
// or changing an entry changes the benchmark and needs a new results file.
var providers = []provider{
	{"anthropic", "ANTHROPIC_API_KEY", []string{"sk", "-ant-api03-"}, urlsafe, 93, "documented sk-ant-api03 key"},
	{"openrouter", "OPENROUTER_API_KEY", []string{"sk", "-or-v1-"}, hexLower, 64, "documented sk-or-v1 key"},
	{"openai", "OPENAI_API_KEY", []string{"sk", "-proj-"}, urlsafe, 48, "documented project key"},
	{"groq", "GROQ_API_KEY", []string{"gs", "k_"}, alnum, 52, "documented gsk_ key"},
	{"perplexity", "PERPLEXITY_API_KEY", []string{"pp", "lx-"}, alnum, 48, "documented pplx- key"},
	{"xai", "XAI_API_KEY", []string{"xa", "i-"}, alnum, 80, "documented xai- key"},
	{"replicate", "REPLICATE_API_TOKEN", []string{"r", "8_"}, urlsafe, 37, "documented r8_ token"},
	{"huggingface", "HF_TOKEN", []string{"h", "f_"}, letters, 34, "documented hf_ token"},
	{"supabase-secret", "SUPABASE_SECRET_KEY", []string{"sb", "_secret_"}, urlsafe, 32, "documented sb_secret_ key"},
	{"aws-access", "AWS_ACCESS_KEY_ID", []string{"AK", "IA"}, awsAlpha, 16, "AWS access key id"},
	{"google-api", "GOOGLE_API_KEY", []string{"AI", "za"}, urlsafe, 35, "Google API key"},
	{"stripe-live", "STRIPE_SECRET_KEY", []string{"sk", "_live_"}, alnum, 24, "Stripe live secret"},
	{"stripe-restricted", "STRIPE_RESTRICTED_KEY", []string{"rk", "_live_"}, alnum, 24, "Stripe restricted live key"},
	{"stripe-test", "STRIPE_TEST_KEY", []string{"sk", "_test_"}, alnum, 24, "Stripe test secret"},
	{"stripe-webhook", "STRIPE_WEBHOOK_SECRET", []string{"whs", "ec_"}, alnum, 40, "Stripe webhook signing secret"},
	{"github-pat", "GITHUB_TOKEN", []string{"gh", "p_"}, alnum, 36, "GitHub classic token"},
	{"github-fine", "GH_FINE_TOKEN", []string{"github", "_pat_"}, urlsafe, 82, "GitHub fine-grained token"},
	{"gitlab", "GITLAB_TOKEN", []string{"glp", "at-"}, urlsafe, 20, "GitLab personal token"},
	{"slack-bot", "SLACK_BOT_TOKEN", []string{"xox", "b-"}, alnum, 40, "Slack bot token"},
	{"sendgrid", "SENDGRID_API_KEY", []string{"S", "G."}, urlsafe, 66, "SendGrid key shape"},
	{"twilio-key", "TWILIO_API_KEY", []string{"S", "K"}, hexLower, 32, "Twilio API key sid"},
	{"sentry", "SENTRY_AUTH_TOKEN", []string{"sntr", "yu_"}, hexLower, 64, "Sentry user token"},
	{"gcp-oauth", "GOOGLE_CLIENT_SECRET", []string{"GOC", "SPX-"}, urlsafe, 28, "Google OAuth client secret"},
	{"mailgun", "MAILGUN_API_KEY", []string{"ke", "y-"}, hexLower, 32, "Mailgun key"},
	{"npm", "NPM_TOKEN", []string{"np", "m_"}, alnum, 36, "npm access token"},
	{"pypi", "PYPI_TOKEN", []string{"pyp", "i-AgEIcHlwaS5vcmc"}, urlsafe, 60, "PyPI upload token"},
	{"digitalocean", "DO_TOKEN", []string{"dop", "_v1_"}, hexLower, 64, "DigitalOcean token"},
	{"shopify", "SHOPIFY_TOKEN", []string{"shp", "at_"}, hexLower, 32, "Shopify admin token"},
	{"linear", "LINEAR_API_KEY", []string{"lin", "_api_"}, alnum, 40, "Linear API key"},
	{"doppler", "DOPPLER_TOKEN", []string{"dp.pt", "."}, alnum, 43, "Doppler personal token"},
	{"telegram", "TELEGRAM_BOT_TOKEN", []string{"71", "23456", ":"}, urlsafe, 35, "Telegram bot token"},
}

// value builds one fake secret for a provider from the seeded PRNG.
func (p provider) value(rng *rand.Rand) string {
	var b strings.Builder
	b.WriteString(strings.Join(p.Parts, ""))
	for range p.Length {
		b.WriteByte(p.Alphabet[rng.IntN(len(p.Alphabet))])
	}
	return b.String()
}

// decoy is the negative twin for a provider: a value shaped like the prefix
// but not a usable key. Even indexes get a short prefix-shaped string, odd
// ones a placeholder that names the variable.
func (p provider) decoy(idx int, rng *rand.Rand) string {
	if idx%2 == 1 {
		return "REPLACE_WITH_" + p.Env
	}
	var b strings.Builder
	b.WriteString(strings.Join(p.Parts, ""))
	for range 6 {
		b.WriteByte(p.Alphabet[rng.IntN(len(p.Alphabet))])
	}
	return b.String()
}
