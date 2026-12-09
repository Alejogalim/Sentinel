package handoff

// The Perimeter prompt: what a coding agent needs to put a Perimeter gateway in
// front of one app. Perimeter writes a config file into the app's folder and then
// runs as a separate process on the owner's server; the file is the agent's part,
// and the deploy is the owner's. Everything an agent cannot infer travels here:
// the upstream, the public address, the exact MCP calls, and the steps only a
// person can do.
//
// The last rule is the reason the prompt exists: an agent that writes a config
// has not protected anything, and verify_fix runs Sentinel's own self-test through
// the gateway rather than taking the agent's word for it.

import (
	"fmt"
	"strings"
	"time"
)

// PerimeterPromptInput is one app's Perimeter setup, as a coding agent is told
// about it. PublicURL may be empty: the owner often sets it after deploying.
type PerimeterPromptInput struct {
	AppID     int64
	AppName   string
	Folder    string // absolute source folder
	Upstream  string // http(s) address the gateway fronts
	PublicURL string // address visitors reach, when known
	// Embedded writes the body of a combined hand-off: the combined header owns
	// the app, the branch and the commits, so this brief leaves them out.
	Embedded bool
}

// BuildPerimeterPrompt is the markdown report a coding agent starts from when the
// user hands it Perimeter's setup for one app.
func BuildPerimeterPrompt(in PerimeterPromptInput) string {
	started := time.Now()
	branch := fmt.Sprintf("sentinel/perimeter-%s", started.UTC().Format("20060102-150405"))
	upstream := strings.TrimSpace(in.Upstream)
	publicURL := strings.TrimSpace(in.PublicURL)

	var b strings.Builder
	if !in.Embedded {
		fmt.Fprintf(&b, "# Put Perimeter in front of %s\n\n", in.AppName)
		fmt.Fprintf(&b, "Sentinel fronts the app %q (appId %d) with its Perimeter gateway: a small reverse proxy that serves the app's pages, watches what automated clients read, and stops a copier from taking the whole dataset in one pass. Your part is the gateway config in the app's folder. Starting it on a server is the owner's part, and it is listed separately below.\n\n", in.AppName, in.AppID)
		fmt.Fprintf(&b, "- App: %s (appId %d)\n", in.AppName, in.AppID)
		fmt.Fprintf(&b, "- Folder: %s\n", orDefault(strings.TrimSpace(in.Folder), "not recorded"))
	}
	fmt.Fprintf(&b, "- Upstream (the app address the gateway fronts): %s\n", orDefault(upstream, "not known yet: ask the owner for the http:// or https:// address"))
	fmt.Fprintf(&b, "- Public URL (the address visitors reach): %s\n", orDefault(publicURL, "not set yet: the owner sets it when the gateway is deployed"))
	fmt.Fprintf(&b, "- Config file: `sentinel/perimeter.yaml`\n")
	if !in.Embedded {
		fmt.Fprintf(&b, "- Branch (only if the folder is a git repo): `%s`\n", branch)
	}
	b.WriteString("\n")

	b.WriteString("## What this change is\n\n")
	b.WriteString("`P-perimeter` is a protection, not a finding: nothing here is scored, and nothing here is a leak. The config names the upstream, the address the gateway listens on, the public URL, the request budget, the route policies, and — when Sentinel has published them — the app's approved Maze bundle and Vouch key. When those two are pinned, the gateway serves the signed trap content and refuses a bundle whose signature does not match.\n\n")
	b.WriteString("Writing the file is not the protection. A gateway that is not running, or one the app can be reached around, protects nothing. That is why the last step is Sentinel's self-test: it sends requests the way a copier would, without cookies and with a browser user agent, and checks both that they go through the gateway and that none reach the app directly.\n\n")

	b.WriteString("## How to do it, with Sentinel\n\n")
	fmt.Fprintf(&b, "1. Call the Sentinel MCP tool `get_fix_plan` with appId %d to see the app's findings and the protections beside them. `P-perimeter` is not a finding: it is previewed and applied by its item id below.\n", in.AppID)
	fmt.Fprintf(&b, "2. Call `preview_fix` with appId %d, itemId `P-perimeter` and upstream `%s`. Read the diff, the `selfCheck` (it loads the generated config with the gateway's own loader) and keep the `diffHash`.\n", in.AppID, orElse(upstream, "<upstream>"))
	fmt.Fprintf(&b, "3. If the config already exists with other content, Sentinel refuses to overwrite it (`no_autofix`). Do not hand-edit or replace the owner's file: report it and stop on this item.\n")
	fmt.Fprintf(&b, "4. Call `apply_fix` with appId %d, itemId `P-perimeter`, upstream `%s` and the exact `diffHash` the preview returned. Sentinel writes `sentinel/perimeter.yaml`.\n", in.AppID, orElse(upstream, "<upstream>"))
	fmt.Fprintf(&b, "5. Call `verify_fix` with appId %d and itemId `P-perimeter`. It reads the gateway in front of this app and runs Sentinel's own self-test through it. `closed` means the gateway answered and every scripted request went through it. `still_open` means read the detail: not connected, the self-test could not run, or a request reached the app around the gateway. `cannot_verify` means stop and report it.\n", in.AppID)
	b.WriteString("6. If a verdict is `still_open` because the gateway is not running yet, you are done with what you can do: report the file as written and hand the human steps below to the owner. Do not fake a pass.\n")
	b.WriteString("7. If the Sentinel MCP tools are not available in this session, say so and tell the user to open Live → Perimeter in Sentinel and use the setup card instead.\n\n")

	b.WriteString("## Human steps, which you cannot do\n\n")
	b.WriteString("List these in your final report as steps left for the owner. Do not attempt them, do not run Docker, and do not start a server process.\n\n")
	b.WriteString("1. Copy the Perimeter package to the server that runs the app.\n")
	b.WriteString("2. Start it there with `docker compose up -d`, beside the app, with the app listening on the upstream above.\n")
	b.WriteString("3. Point the app's public address and its certificate at the gateway, so visitors reach Perimeter rather than the app.\n")
	if publicURL == "" {
		b.WriteString("4. Paste that public address into Live → Perimeter and press Connect.\n")
	} else {
		fmt.Fprintf(&b, "4. Paste the public address `%s` into Live → Perimeter and press Connect.\n", publicURL)
	}
	b.WriteString("5. Approve the Maze content and press Publish in Sentinel (signing is a person's action, never an agent's), so the gateway serves the signed bundle.\n")
	b.WriteString("6. Press Run self-test in Live → Perimeter once traffic reaches the gateway; Sentinel stores the answer.\n\n")

	b.WriteString("## Rules\n\n")
	rule := ruleNumber(&b)
	rule("Work only inside the folder above. Do not change files outside it.\n")
	if !in.Embedded {
		rule("If the folder is a git repo, create and switch to the branch `%s` right before your first edit, not earlier. Leave no empty branch behind if you end up changing nothing.\n", branch)
	}
	rule("Never read, print, copy, move, commit or change a signing key, a token, a password, a `.env` file or any other secret value. The gateway's admin token and certificate belong to the server operator, and the Vouch key Sentinel pins is referenced by path, never pasted.\n")
	rule("Never write `.sentinel/`, never generate or sign a Maze bundle, and never edit an existing `sentinel/perimeter.yaml` that Sentinel did not generate. Signing and publishing are the owner's actions.\n")
	rule("Do not start processes, containers or tunnels, and do not change DNS, proxies, firewalls or the app's own server config. Those are the human steps above.\n")
	rule("Keep the app's behaviour the same. The gateway changes where requests enter, not what the app answers.\n")
	rule("Never weaken auth, TLS, CSP, security headers or any other control to make the gateway or a test pass. A change that removes a protection is a regression.\n")
	rule("Finish with a short report: what changed, the `diffHash` that was applied, the verdict from `verify_fix` with its one-line reason, and the human steps still left. Never report `closed` unless `verify_fix` said so.\n")
	return b.String()
}
