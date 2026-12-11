package ai

import (
	"regexp"
	"strconv"
)

// Redaction records one replaced value so the UI can preview it and callers can restore it.
type Redaction struct{ Kind, Placeholder, Original string }

// redactRule is one ordered substitution rule; sub is the submatch to replace (0 = whole match).
type redactRule struct {
	kind string
	re   *regexp.Regexp
	sub  int
}

// redactRules are applied in order so longer, more specific patterns win.
var redactRules = []redactRule{
	{"PRIVATE_KEY", regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), 0},
	{"JWT", regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`), 0},
	{"API_KEY", regexp.MustCompile(`(?:sk-[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|(?:pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|(?:ASIA|ABIA|ACCA)[A-Z2-7]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[abpre]-[A-Za-z0-9-]{10,}|xapp-[0-9A-Za-z-]{10,}|gsk_[A-Za-z0-9]{40,}|pplx-[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{60,}|r8_[A-Za-z0-9_-]{30,}|hf_[A-Za-z]{34,}|sb_secret_[A-Za-z0-9_-]{20,}|sbp_[0-9a-f]{40}|npm_[A-Za-z0-9]{36}|whsec_[A-Za-z0-9]{32,}|sntry[su]_[A-Za-z0-9_+/=-]{40,}|SG\.[A-Za-z0-9_=.-]{60,80}|GOCSPX-[A-Za-z0-9_-]{28}|dop_v1_[a-f0-9]{64}|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}|AGE-SECRET-KEY-1[A-Z0-9]{58})`), 0},
	// The \b in the older rule stopped at an identifier prefix, so the shapes
	// that actually occur in source — DB_PASSWORD=, OPENAI_API_KEY=, dbPassword =,
	// clientSecret: — were not redacted at all. Match the whole identifier.
	{"SECRET", regexp.MustCompile(`(?i)[A-Za-z0-9_$]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)["']?\s*[:=]\s*["']?([^\s"',;]{8,})`), 1},
	{"BEARER", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}`), 0},
	{"EMAIL", regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), 0},
}

// placeholderRe recognizes a placeholder this package already inserted.
var placeholderRe = regexp.MustCompile(`^\[[A-Z_]+_[0-9]+\]$`)

// Redact replaces secrets and PII with stable placeholders before any cloud call (docs/archive/WORKFLOW.md contract).
func Redact(s string) (string, []Redaction) {
	if s == "" {
		return "", nil
	}
	var reds []Redaction
	seen := map[string]string{}
	counts := map[string]int{}
	for _, r := range redactRules {
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			val, start, end := m, 0, len(m)
			if r.sub > 0 {
				loc := r.re.FindStringSubmatchIndex(m)
				if loc == nil || loc[2*r.sub] < 0 {
					return m
				}
				start, end = loc[2*r.sub], loc[2*r.sub+1]
				val = m[start:end]
			}
			if placeholderRe.MatchString(val) {
				return m
			}
			ph, ok := seen[val]
			if !ok {
				counts[r.kind]++
				ph = "[" + r.kind + "_" + strconv.Itoa(counts[r.kind]) + "]"
				seen[val] = ph
				reds = append(reds, Redaction{Kind: r.kind, Placeholder: ph, Original: val})
			}
			return m[:start] + ph + m[end:]
		})
	}
	return s, reds
}
