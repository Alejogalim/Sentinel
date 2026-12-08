package dragnet

import (
	"strings"
	"testing"
)

func TestEntitlementClientFires(t *testing.T) {
	cases := map[string]string{
		// A plan table with limits for two plans: the limits are the product.
		"plan limits table": "export const PLANS = {\n" +
			"  free: { maxProjects: 3, requestsPerDay: 100, price: 0 },\n" +
			"  pro: { maxProjects: 50, requestsPerDay: 10000, price: 29 },\n" +
			"}\n",
		// A plan gate guarding feature code in the lines after it.
		"plan gate guards feature": "function exportCsv(user, rows) {\n" +
			"  if (!user.isPro) {\n" +
			"    return showUpgrade(rows)\n" +
			"  }\n" +
			"  return buildCsv(rows)\n" +
			"}\n",
		// A licence key checked by pattern, with a feature unlocked after it.
		"licence check unlocks feature": "if (!licenseKey.test(key)) return null\n" +
			"unlockProFeatures(user)\n",
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			fs := analyzeFile("src/billing.ts", text, KindCode, wireLoc)
			if got := ruleWith(fs, "entitlement."); len(got) != 1 || got[0] != "entitlement.client" {
				t.Fatalf("want one entitlement.client finding, got %v", got)
			}
		})
	}
}

func TestEntitlementClientNegatives(t *testing.T) {
	cases := map[string]struct {
		rel, text string
	}{
		// A pricing page: plan prices are not limits, so no table qualifies.
		"pricing table": {"src/pricing.ts", "export const PLANS = {\n" +
			"  free: { price: 0, currency: 'usd' },\n" +
			"  pro: { price: 29, currency: 'usd' },\n" +
			"}\n"},
		// A single plan with limits is not a table of plans.
		"one plan": {"src/plans.ts", "export const PLANS = {\n  free: { maxProjects: 3, requestsPerDay: 100 },\n}\n"},
		// A plan label derived but never steering code: no conditional, no feature.
		"badge label": {"src/badge.tsx", "const isPro = user.plan === 'pro'\n" +
			"const label = isPro ? 'Pro' : 'Free'\n"},
		// A form key check that only reports an error is validation, not a gate.
		"form validation": {"src/form.ts", "if (!licenseKey.test(value)) setError('licenseKey', 'Invalid key')\n" +
			"submitForm(value)\n"},
		// Test files may show plan tables and gates freely.
		"test file": {"src/billing.test.ts", "export const PLANS = {\n" +
			"  free: { maxProjects: 3, requestsPerDay: 100 },\n" +
			"  pro: { maxProjects: 50, requestsPerDay: 10000 },\n" +
			"}\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fs := analyzeFile(c.rel, c.text, KindCode, wireLoc)
			if got := ruleWith(fs, "entitlement."); len(got) != 0 {
				t.Fatalf("want no entitlement finding, got %v", got)
			}
		})
	}
}

// ruleWith returns the rule ids of the findings whose rule starts with prefix.
func ruleWith(fs []Finding, prefix string) []string {
	var out []string
	for _, f := range fs {
		if strings.HasPrefix(f.Rule, prefix) {
			out = append(out, f.Rule)
		}
	}
	return out
}
