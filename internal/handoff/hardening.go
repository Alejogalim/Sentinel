package handoff

// The Carbon prompt: what a coding agent needs to implement one app's hardening
// plan. Carbon does not write the patches itself — the scan, the measurement and
// the verification are Sentinel's, and the change is the agent's. Everything an
// agent cannot infer travels here: the detected stack, the crown jewels the scan
// marked, each item's evidence, and the rules that keep a hardening change from
// quietly becoming a security regression.
//
// The last rule is the reason the prompt exists: the agent proves each item with
// verify_fix instead of claiming it, and reverts a commit that breaks the app.

import (
	"fmt"
	"strings"
	"time"

	"github.com/Alejogalim/sentinel/internal/carbon"
)

// HardeningInput is one app's Carbon plan, reduced to the items the caller named.
type HardeningInput struct {
	AppID   int64
	AppName string
	Folder  string // absolute source folder
	Plan    carbon.Plan
	Items   []carbon.Item
	// Embedded writes the body of a combined hand-off: the combined header owns
	// the app, the branch and the commits, so this brief leaves them out.
	Embedded bool
}

// BuildHardeningPrompt is the markdown report a coding agent starts from when the
// user hands it Carbon's hardening plan.
func BuildHardeningPrompt(in HardeningInput) string {
	started := time.Now()
	branch := fmt.Sprintf("sentinel/carbon-%s", started.UTC().Format("20060102-150405"))

	var b strings.Builder
	if !in.Embedded {
		fmt.Fprintf(&b, "# Harden %s so copying it gets less\n\n", in.AppName)
		fmt.Fprintf(&b, "Sentinel scanned the app %q (appId %d) and measured what a copier can read from what it ships. These %d items are the cheapest safe changes that take that away. Implement them in the folder below, one at a time, and prove each one with Sentinel.\n\n", in.AppName, in.AppID, len(in.Items))
		fmt.Fprintf(&b, "- App: %s (appId %d)\n", in.AppName, in.AppID)
		fmt.Fprintf(&b, "- Folder: %s\n", in.Folder)
		fmt.Fprintf(&b, "- Branch (only if the folder is a git repo): `%s`\n", branch)
	}
	if summary := strings.TrimSpace(in.Plan.Summary); summary != "" {
		fmt.Fprintf(&b, "- What the scan found: %s\n", summary)
	}
	switch in.Plan.Origin {
	case carbon.OriginAI:
		if model := strings.TrimSpace(in.Plan.Model); model != "" {
			fmt.Fprintf(&b, "- Plan source: the configured model (%s)\n", model)
		} else {
			b.WriteString("- Plan source: the configured model\n")
		}
	case carbon.OriginTemplate:
		fmt.Fprintf(&b, "- Plan source: Sentinel's templates (no model ran: %s)\n", orDefault(strings.TrimSpace(in.Plan.AIError), "no provider configured"))
	}
	b.WriteString("\n")

	b.WriteString("## The app Sentinel sees\n\n")
	b.WriteString(profileSection(in.Plan.Profile.Profile))
	fmt.Fprintf(&b, "- Stacks: %s\n", orDefault(strings.Join(in.Plan.Profile.Stacks, ", "), "none detected"))
	fmt.Fprintf(&b, "- Languages: %s\n", orDefault(strings.Join(in.Plan.Profile.Languages, ", "), "none detected"))
	b.WriteString(hardeningCommands("Build", in.Plan.Profile.Build))
	b.WriteString(hardeningCommands("Test", in.Plan.Profile.Test))
	b.WriteString("\n")

	if s := hardeningJewels(in.Plan.CrownJewels); s != "" {
		b.WriteString(s)
	}

	b.WriteString("## Items, in the order to do them\n\n")
	for i, item := range in.Items {
		fmt.Fprintf(&b, "### %d. %s (%s)\n\n", i+1, item.Title, item.ID)
		fmt.Fprintf(&b, "- Item: %s\n", item.ID)
		if item.Why != "" {
			fmt.Fprintf(&b, "- Why it is worth doing: %s\n", item.Why)
		}
		if item.Protects != "" {
			fmt.Fprintf(&b, "- Stops: %s\n", item.Protects)
		}
		fmt.Fprintf(&b, "- Strength against a copier: %s\n", orDefault(item.Strength, "not measured"))
		fmt.Fprintf(&b, "- Risk: %s", orDefault(item.Risk, "unknown"))
		if note := strings.TrimSpace(item.RiskNote); note != "" {
			fmt.Fprintf(&b, " — %s", note)
		}
		b.WriteString("\n")
		if len(item.Evidence) > 0 {
			b.WriteString("- Evidence (the file and line that make this item apply):\n")
			for _, ev := range item.Evidence {
				fmt.Fprintf(&b, "  - `%s`", hardeningEvidence(ev))
				if note := strings.TrimSpace(ev.Note); note != "" {
					fmt.Fprintf(&b, " — %s", note)
				}
				b.WriteString("\n")
			}
		}
		if len(item.Files) > 0 {
			fmt.Fprintf(&b, "- Files expected to change: %s\n", strings.Join(item.Files, ", "))
		}
		if len(item.Steps) > 0 {
			b.WriteString("- Steps:\n")
			for j, step := range item.Steps {
				fmt.Fprintf(&b, "  %d. %s\n", j+1, step)
			}
		}
		if len(item.Verify) > 0 {
			fmt.Fprintf(&b, "- Sentinel checks: %s\n", strings.Join(item.Verify, ", "))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Rules\n")
	rule := ruleNumber(&b)
	rule("Work only inside the folder above. Do not change files outside it.\n")
	if !in.Embedded {
		rule("If the folder is a git repo, create and switch to the branch `%s` right before your first edit, not earlier, and keep every item on it. Leave no empty branch behind if you end up changing nothing.\n", branch)
		rule("One commit per item on that branch, with the message `sentinel: <item title>` (the title as written above). Do not bundle two items into one commit: a commit that breaks the app has to be the only thing reverted. If the folder was not clean when you started, make no commits; leave the changes in the working tree and say so.\n")
	}
	rule("Never weaken auth, CSP, security headers or any other control to make a change or a test pass. A hardening change that removes a protection is a regression, whatever the measurement says.\n")
	rule("Never use `debugProtection`, `selfDefending` or `domainLock`. They break real users and real debugging, and they stop nothing that matters.\n")
	rule("Never obfuscate vendor code. The safe JS profile applies to the app's own chunks only: leave `node_modules` and third-party bundles untouched.\n")
	rule("Keep the app's behaviour identical: the same pages, responses, prices, rounds and error messages. A copier should have to work harder, not a user.\n")
	rule("Keep the existing tests green. Never delete, skip, weaken or rewrite a test to get a pass. If a change cannot pass a test that the baseline passed, the change is wrong.\n")
	if in.Embedded {
		rule("After each item, call the Sentinel MCP tool `verify_fix` with appId %d and that item's id. Sentinel builds the app, runs its tests and drives its routes, then answers one verdict. `closed` means the item is done. `still_open` means read its detail, fix it, and call `verify_fix` again; try at most 3 times per item. If the detail starts with `BROKE THE APP:`, the change broke the app: undo it and move on to the next item. `cannot_verify` means Sentinel could not check it: say which gate and why instead of guessing.\n", in.AppID)
	} else {
		rule("After each item, call the Sentinel MCP tool `verify_fix` with appId %d and that item's id. Sentinel builds the app, runs its tests and drives its routes, then answers one verdict. `closed` means the item is done and the commit stays. `still_open` means read its detail, fix it, and call `verify_fix` again; try at most 3 times per item. If the detail starts with `BROKE THE APP:`, the change broke the app: revert that item's commit with `git revert <sha>` and move on to the next item. `cannot_verify` means Sentinel could not check it: say which gate and why instead of guessing.\n", in.AppID)
	}
	rule("For `C-secrets`, remove the value rather than hiding it, never print it, and tell the user to rotate it at the provider: the value stays live after the code change. Never move a secret into a variable a build exposes to the browser (a name starting with `VITE_` or `NEXT_PUBLIC_`).\n")
	rule("If the Sentinel MCP tools are not available in this session, say so and tell the user to open Carbon in Sentinel instead.\n")
	if in.Embedded {
		rule("Finish with one table: item | what changed | verdict (`closed`, `still_open`, `reverted`, or `not attempted` with the reason).\n")
	} else {
		rule("Finish with one table: item | commit | verdict (`closed`, `still_open`, `reverted`, or `not attempted` with the reason).\n")
	}
	return b.String()
}

// hardeningCommands lists the commands the project's own manifests declare, with
// the file each was read from: the agent must not invent one.
func hardeningCommands(label string, cmds []carbon.Command) string {
	if len(cmds) == 0 {
		return fmt.Sprintf("- %s commands: none found in the project's manifests\n", label)
	}
	var b strings.Builder
	var parts []string
	for _, cmd := range cmds {
		dir := cmd.Dir
		if dir == "" || dir == "." {
			dir = "the folder root"
		}
		parts = append(parts, fmt.Sprintf("`%s` in %s (from %s)", cmd.Run, dir, orDefault(cmd.Source, "the manifest")))
	}
	fmt.Fprintf(&b, "- %s commands: %s\n", label, strings.Join(parts, "; "))
	return b.String()
}

// hardeningJewels is the crown-jewel list: the code the scan marked as worth
// protecting, and whether it ships to the client today.
func hardeningJewels(jewels []carbon.CrownJewel) string {
	if len(jewels) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Crown jewels\n\n")
	b.WriteString("The scan marked this code as worth protecting. Server-side code a copier never receives needs no technique; client-side code that ships is what the items below are about.\n\n")
	for _, jewel := range jewels {
		where := jewel.File
		if jewel.Line > 0 {
			where = fmt.Sprintf("%s:%d", jewel.File, jewel.Line)
		}
		placement := "server-side today"
		if jewel.Client {
			placement = "ships to the client"
		}
		name := jewel.Name
		if name == "" {
			name = "unnamed module"
		}
		fmt.Fprintf(&b, "- `%s` — %s (%s)", where, name, placement)
		if note := strings.TrimSpace(jewel.Why); note != "" {
			fmt.Fprintf(&b, ": %s", note)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	return b.String()
}

// hardeningEvidence is one evidence location as file:line (or just the file when
// the scan recorded no line).
func hardeningEvidence(ev carbon.Evidence) string {
	if ev.Line > 0 {
		return fmt.Sprintf("%s:%d", ev.File, ev.Line)
	}
	return ev.File
}

// orDefault keeps a prompt readable when a value is absent: an empty label in a
// report an agent reasons over reads as a missing fact, not as an empty string.
func orDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
