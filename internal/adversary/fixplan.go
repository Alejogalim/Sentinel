package adversary

// The fix plan: the report's machine-readable half.
//
// The prose summary at the top of the report is for the person reading it. This
// file produces the other half: an ordered plan a coding agent (or the operator's
// own MCP) can execute, one step at a time, without re-reading the whole report
// and without guessing which finding a step is for.
//
// Three things make it a plan rather than a list of findings:
//
//   - Order is risk, then blast radius. A critical that hands over data comes
//     before a critical that is only reachable after login, and both come before
//     anything cosmetic.
//   - A step names the findings it closes. A security header step closes six
//     findings at once, and a plan that listed six separate steps would make the
//     operator do the same edit six times.
//   - A step says whether it is mechanical. A missing header, a cookie flag, a
//     source map and a guessed JWT secret are edits a script can make; an IDOR or
//     a mass-assignment needs a decision about ownership, and pretending
//     otherwise is how an auto-fixer breaks an app.
//
// The tier is carried through unchanged from the Verifier: a tentative finding
// never enters the plan as an action, because acting on a guess is worse than
// leaving it in the report for a person to judge.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// PlanStep is one ordered action.
type PlanStep struct {
	// Rank is 1-based and stable within a run.
	Rank int `json:"rank"`
	// Title is what to do, in the imperative.
	Title string `json:"title"`
	// Closes names every finding id this step resolves.
	Closes []string `json:"closes"`
	// Severity is the worst severity among the findings it closes.
	Severity string `json:"severity"`
	// Tier is the weakest confidence among them, so a step is not called
	// confirmed because one of its findings was.
	Tier string `json:"tier"`
	// Action is the concrete change. It is what a coding agent reads.
	Action string `json:"action"`
	// Verify is how the operator (or the next run) confirms the step worked.
	Verify string `json:"verify"`
	// Mechanical is true when the change is an edit a script can make without a
	// decision about the app's behaviour.
	Mechanical bool `json:"mechanical"`
	// Where is the file or URL the change touches.
	Where string `json:"where,omitempty"`
}

// FixPlan is the whole plan.
type FixPlan struct {
	// Steps in execution order.
	Steps []PlanStep `json:"steps"`
	// Totals per tier, so a reader can see how much of the plan rests on proof.
	Confirmed int `json:"confirmed"`
	Likely    int `json:"likely"`
	Tentative int `json:"tentative"`
	// Mechanical is how many steps a script could take unaided.
	Mechanical int `json:"mechanical"`
	// Open is the count of findings the plan does not act on, with the reason:
	// a tentative finding is listed, not fixed.
	NotPlanned int    `json:"notPlanned"`
	Why        string `json:"why,omitempty"`
}

// groupKey folds findings that one edit closes.
//
// The grouping is by category and by the surface the fix touches, not by title:
// "missing CSP", "missing HSTS" and "missing X-Frame-Options" are three findings
// and one middleware, and a plan that splits them makes the operator edit the
// same file three times.
func groupKey(f Finding) string {
	switch f.Category {
	case CatHeaders:
		return "headers"
	case CatCookies:
		return "cookies"
	case CatJWT:
		// A guessed secret and an accepted forged token are one rotation.
		if strings.Contains(strings.ToLower(f.Title), "secret") {
			return "jwt-secret"
		}
		return "jwt-verify"
	case CatSourcemap:
		return "sourcemaps"
	case CatSecret:
		return "client-secret"
	case CatRateLimit, CatLogin:
		return "throttle"
	case CatEndpoints, CatDisclosure, CatDebug, CatPrompt:
		return "disclosure"
	default:
		return string(f.Category) + "\x00" + f.Location.URL + f.Location.File
	}
}

// severityRank orders the plan: a bigger number is more urgent.
func severityRank(s Severity) int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	default:
		return 1
	}
}

// tierRank orders ties by how much proof the step rests on.
func tierRank(t string) int {
	switch t {
	case TierProven:
		return 3
	case TierFirm:
		return 2
	default:
		return 1
	}
}

// buildFixPlan turns the findings into an ordered, grouped plan.
func buildFixPlan(fs []Finding) FixPlan {
	type group struct {
		key      string
		findings []Finding
	}
	groups := map[string]*group{}
	var order []string
	for _, f := range fs {
		// A tentative finding is a claim the Verifier could not reproduce. Putting
		// it in the plan as an action is how an auto-fixer changes an app for a
		// guess.
		if f.Confidence == TierTentative {
			continue
		}
		k := groupKey(f)
		g, ok := groups[k]
		if !ok {
			g = &group{key: k}
			groups[k] = g
			order = append(order, k)
		}
		g.findings = append(g.findings, f)
	}

	plan := FixPlan{}
	for _, f := range fs {
		switch f.Confidence {
		case TierProven:
			plan.Confirmed++
		case TierFirm:
			plan.Likely++
		default:
			plan.Tentative++
		}
	}
	plan.NotPlanned = plan.Tentative
	if plan.Tentative > 0 {
		plan.Why = "tentative findings are listed in the report but not in the plan: the engine could not reproduce them, so acting on one would change the app for a guess"
	}

	steps := make([]PlanStep, 0, len(order))
	for _, k := range order {
		g := groups[k]
		step := stepFor(g.key, g.findings)
		steps = append(steps, step)
	}
	sort.SliceStable(steps, func(i, j int) bool {
		a, b := severityRank(Severity(steps[i].Severity)), severityRank(Severity(steps[j].Severity))
		if a != b {
			return a > b
		}
		ta, tb := tierRank(steps[i].Tier), tierRank(steps[j].Tier)
		if ta != tb {
			return ta > tb
		}
		// A mechanical edit first among equals: it is the cheapest way to reduce
		// the surface before the harder decisions.
		if steps[i].Mechanical != steps[j].Mechanical {
			return steps[i].Mechanical
		}
		return steps[i].Title < steps[j].Title
	})
	for i := range steps {
		steps[i].Rank = i + 1
		if steps[i].Mechanical {
			plan.Mechanical++
		}
	}
	plan.Steps = steps
	return plan
}

// stepFor writes one plan step from the findings it closes.
func stepFor(key string, fs []Finding) PlanStep {
	step := PlanStep{}
	worst := Low
	weakest := TierProven
	for _, f := range fs {
		step.Closes = append(step.Closes, f.ID)
		if severityRank(f.Severity) > severityRank(worst) {
			worst = f.Severity
		}
		if tierRank(f.Confidence) < tierRank(weakest) {
			weakest = f.Confidence
		}
		if f.Location.File != "" {
			step.Where = f.Location.File
		} else if step.Where == "" {
			step.Where = f.Location.URL
		}
	}
	step.Severity = string(worst)
	step.Tier = weakest

	switch key {
	case "headers":
		step.Title = "Send the response hardening headers"
		step.Action = "Add one middleware that sets Content-Security-Policy (start with default-src 'self'), " +
			"Strict-Transport-Security (max-age=31536000; includeSubDomains), X-Content-Type-Options: nosniff, " +
			"Referrer-Policy: strict-origin-when-cross-origin and X-Frame-Options: DENY on every response."
		step.Verify = "A run against the same target reports no headers finding."
		step.Mechanical = true
	case "cookies":
		step.Title = "Scope the session cookie"
		step.Action = "Set HttpOnly, Secure and SameSite=Lax on every session cookie, and give it __Host- prefix semantics: " +
			"Path=/, no Domain."
		step.Verify = "The Set-Cookie header shows all three attributes."
		step.Mechanical = true
	case "jwt-secret":
		step.Title = "Rotate the JWT signing secret"
		step.Action = "Replace the secret with 32 random bytes from the environment, reject every token signed with the old one, " +
			"and pin the algorithm in the verifier."
		step.Verify = "A guessed-secret run reports no finding, and sessions issued before the rotation stop working."
		step.Mechanical = true
	case "jwt-verify":
		step.Title = "Pin the JWT verifier"
		step.Action = "Allow only the algorithm the app issues, select the key by kid from a fixed set, verify exp and nbf, " +
			"and read the user's role from the database on every request instead of from the claims."
		step.Verify = "A re-signed token whose claims were changed is refused."
	case "sourcemaps":
		step.Title = "Stop shipping source maps"
		step.Action = "Build production bundles without source maps, or upload them to the error tracker and delete them from the output."
		step.Verify = "A .js.map request answers 404."
		step.Mechanical = true
	case "client-secret":
		step.Title = "Move the secret out of the client bundle"
		step.Action = "Remove the key from the frontend, rotate it, and proxy the call through the server so the credential never reaches the browser."
		step.Verify = "The bundle no longer contains the string."
		step.Mechanical = true
	case "throttle":
		step.Title = "Meter the credential route"
		step.Action = "Rate-limit per account and per address, back off after each failure, and lock or challenge the account after a handful. " +
			"Answer the same message for an unknown user."
		step.Verify = "Six wrong attempts produce a 429 or a lockout."
	case "disclosure":
		step.Title = "Close the disclosure surface"
		step.Action = "Remove the endpoint map, the debug route and the version banner from production builds."
		step.Verify = "The route answers 404 and the server header carries no version."
		step.Mechanical = true
	default:
		// Everything else is written from the finding's own fix, which is where the
		// check that proved it explained the change.
		step.Title = "Close: " + fs[0].Title
		step.Action = fs[0].Fix
		step.Verify = "The check that produced " + fs[0].ID + " no longer reports it."
		if len(fs) > 1 {
			step.Title = "Close " + fmt.Sprintf("%d findings", len(fs)) + ": " + trimTitle(fs[0].Title)
		}
	}
	if strings.TrimSpace(step.Action) == "" {
		step.Action = fs[0].Fix
	}
	if strings.TrimSpace(step.Verify) == "" {
		step.Verify = "The check that produced " + fs[0].ID + " no longer reports it."
	}
	return step
}

// trimTitle shortens a finding title for a step heading.
func trimTitle(t string) string {
	if i := strings.Index(t, " ("); i > 0 {
		return t[:i]
	}
	return t
}

// fixPlanJSON is what the report and the screen carry.
func fixPlanJSON(p FixPlan) string {
	b, err := json.Marshal(p)
	if err != nil {
		return `{"steps":[]}`
	}
	return string(b)
}
