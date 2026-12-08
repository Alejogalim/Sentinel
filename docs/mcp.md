# Sentinel MCP

The Sentinel MCP is a stdio server, started with `sentinel-vantage mcp`, that lets an agent
read what Sentinel knows about an app and ask it to fix things. It speaks JSON-RPC 2.0 over
stdin and stdout, one message per line. It reads the same store and runs the same routes as
the desktop screens, so an agent and the screen cannot disagree about a result. A tool can
change a folder only when the server was started with `--write` and the call asks for a real
write. Scans run with AI off, so no source goes to a model.

## Connect a client

Claude Code:

```sh
claude mcp add sentinel -- sentinel-vantage mcp --write /path/to/your/repo
```

Cursor, or any MCP client that reads a JSON server list:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "sentinel-vantage",
      "args": ["mcp", "--write", "/path/to/your/repo"]
    }
  }
}
```

`--write` is repeatable. Without it the server is read-only: `apply_fix` refuses every folder.
The server uses the same store as the app, at `$SENTINEL_DB` or the default data directory.

## Tools

Each tool is listed once, under what it can change.

Reads only. Nothing is written:

- `status`: the apps and their posture; pass `appId` for one app.
- `list_findings`: the open Dragnet and Red Team findings, each with the key `get_fix_plan` uses.
- `get_fix_plan`: the ordered fix plan (`sentinel.fixplan/v1`) from the stored findings.
- `preview_fix`: the diff, the `diffHash` and a self-check for one item; changes nothing.
- `harden_build`: previews the hardened production build for a folder with a Vite config (`H-build`).
- `protect`: previews `sentinel/perimeter.yaml` (`P-perimeter`) that fronts an upstream, and the command that starts the gateway. The file turns on the coverage budget (`budget.coverage_per_hour: 600`), which caps the distinct records heavy readers can take per hour, so rotating addresses cannot copy the catalogue; a bare install keeps it off.
- `measure`: the numbers Sentinel holds for an app, each with its source and `at`, and the ones it does not have. Live reads carry the read time as `at`: the Perimeter gateway's counts, and the canary and fix-ledger counts read from the store. Dragnet and Red Team numbers carry the time they were produced.

Writes Sentinel's own store. Nothing in your repo changes:

- `scan`: runs a Dragnet scan of the folder or URL and stores the report; `live:true` with a URL also runs a Red Team attack.
- `add_app`: registers a folder or URL as an app; an app already on the same folder is returned, not duplicated.
- `verify_fix`: checks again whether an item is closed and records the verdict. A Dragnet item is searched in a fresh scan. With `build:true` its production build also runs, as the project's own build script in a scratch copy, and the built output is searched for the finding's content and for sourcemaps. Without it a clean source verifies as `closed_source_only`, not `closed`.
- `plant_canaries`: stores the app's Tripwire canary set if it has none (an existing set is kept), then previews planting it. The tool is flagged as a write; the planted file change itself needs `apply_fix`.
- `dismiss_finding`: marks one Dragnet false positive (`D-` item) as dismissed by the agent, with a reason of 20 to 300 characters that says what was searched. The finding leaves the report and the score until a person restores it in Sentinel, and Sentinel shows it as dismissed by agent. It changes no file and works without `--write`. A reason that is too short returns `invalid_input`; an item with no open finding returns `not_found`.
- No MCP tool records a rotation. A person records it in Sentinel (the Rotated action or `POST /api/dragnet/rotated`). Until then a secret fixed in source stays `closed_pending_rotation`, because the old value still works.

Writes your files (needs `--write`):

- `apply_fix`: writes a previewed fix into a folder under a `--write` root; a dry run unless `dryRun:false`, on a git branch unless `branch:false`.

Resources: `sentinel://apps` (the apps as JSON) and `sentinel://audit` (the last 50 audit lines).

## Safety model

- Read-only unless started with `--write`. A folder outside every `--write` root is refused with `read_only`.
- Preview, then apply. `preview_fix` returns a `diffHash`. `apply_fix` recomputes the diff from the tree as it is now and refuses with `stale_diff` if it changed.
- Dry run by default. `apply_fix` changes nothing unless the call says `dryRun:false`.
- Branch by default. A real apply commits on `sentinel/fix-<item>` and leaves the folder on its own branch. `branch:false` writes in place.
- The ledger refuses repeats. Each diff is applied to an item once; a second try returns `already_applied`.
- `pending_checkout`. A fix committed on a branch that is not checked out is not in the folder yet, so `verify_fix` answers `pending_checkout` and records no verdict.
- `cannot_verify`. A logic item in a project with no client entry (an `index.html` with a module script) cannot be proven unreachable, so it is never reported as closed.
- Verdicts. `closed`: the source is clean and the built output was checked with `build:true`. `closed_source_only`: the source is clean and no build ran. `closed_pending_rotation`: a secret is gone from source and a person has not recorded its rotation. `still_open`, including an item whose finding left the report because a comment or `.sentinelignore` now hides it (the suppression count grew). `cannot_verify`: the build needs `--write` and was refused, it failed, or it produced no output.
- Secret fingerprints. A secret's item id comes from its value, not its redacted text, so renaming the variable keeps the id and a rename does not look like a fix. Secret dismissals stored before this change no longer match and must be made again once.
- `needs_human`. An item that is still open after two checks, or that had two different diffs applied, is refused by `apply_fix` until a person decides.
- `protect` never overwrites. An existing `sentinel/perimeter.yaml` with other content is refused with `no_autofix`. A path under the home directory is written as `~/...` when the file exists, and the loader expands a leading `~/`, so the repo file carries no home directory. An approved Maze bundle or Vouch key that does not exist is left out, and the gateway uses its default for it. An upstream with credentials in its URL is refused with `bad_request`: Perimeter forwards requests and does not need them.
- Audit. Every call appends one JSON line (`ts`, `tool`, `appId`, `itemId`, `diffHash`, `dryRun`, `ok`, `error`) to `$SENTINEL_MCP_AUDIT`, or to `~/.local/share/sentinel/mcp-audit.jsonl` when that is unset. The directory is 0700 and the file 0600. No diff, file body or secret value is written.
- Budgets. A session has 200 tool calls and 20 real writes (calls with `dryRun:false`). Past either, a call returns `budget_spent`. `dismiss_finding` has its own limit: 10 dismissals per session, and the 11th returns `budget_spent`.
- Errors. A failed call returns `isError: true` with a code: `not_found`, `invalid_input`, `bad_request`, `conflict`, `unreachable`, `internal`, `budget_spent`, `no_folder`, `read_only`, `needs_human`, `stale_diff`, `already_applied`, `no_autofix` or `no_url`.

## Run the demo

`scripts/mcp-demo.sh` builds the server and runs it against copies of the two demo apps in a
temporary directory. It never writes under `demo/`. After the build, `HOME` and the XDG data and
config directories point into that temporary directory, so the run never touches your
`~/.local/share/sentinel`. It registers StudyForge, scans it, applies
and verifies each autofix item, protects it with a gateway config, previews TradeQuote's
`move_to_server` item and measures the result. It needs `go`, `git` and `tar`; `jq` is used when
present. The Perimeter admin address is pinned to a port nothing listens on, so `measure` reports
`perimeter: not running` on every run. The script exits 1 if an autofix item does not verify as closed.
Each scan also starts a background Witness snapshot that asks FreeTSA and Rekor for proofs. The
demo does not wait for it, but a machine without network access may log a failed proof.

## A real run

Output of `bash scripts/mcp-demo.sh` on the development machine. The timestamps and the
Dragnet counts change between runs; the shape does not.

```text
== build
== 1. register StudyForge, scan it, read the plan
app 1: StudyForge
dragnet score 17, findings 7
plan has 5 autofix item(s)
== 2. preview, apply in place, verify every autofix item
== 3. protect StudyForge: the gateway config, applied and verified
run: sentinel-perimeter serve -config sentinel/perimeter.yaml
== 4. TradeQuote web: register, scan, preview the move_to_server item
followups for D-e11ef591eb02 (switch these call sites by hand, then verify_fix):
  src/screens/Materials.tsx:3 imports {money} from '../lib/pricing' - import from '../lib/pricing.remote' (helpers only, stays synchronous)
  src/screens/NewQuote.tsx:4 imports {computeTotals, money, priceLine} from '../lib/pricing' - import from '../lib/pricing.remote' and await computeTotals, priceLine
  src/screens/Quotes.tsx:4 imports {money} from '../lib/pricing' - import from '../lib/pricing.remote' (helpers only, stays synchronous)
== 5. measure StudyForge
  dragnet.score = 52  [dragnet scan (stored), at 2026-12-07T02:10:08Z]
  dragnet.findings = 4  [dragnet scan (stored), at 2026-12-07T02:10:08Z]
  tripwire.canaries = 6  [tripwire canary set (stored), at 2026-12-07T02:10:08Z]
  fixes.applied = 0  [mcp fix ledger (stored), at 2026-12-07T02:10:08Z]
  fixes.verified = 6  [mcp fix ledger (stored), at 2026-12-07T02:10:08Z]
  fixes.needs_human = 0  [mcp fix ledger (stored), at 2026-12-07T02:10:08Z]
  missing: redteam: no run stored
  missing: perimeter: not running

== summary
ITEM             KIND             SELF-CHECK   VERDICT
D-4ef674c48fc1   secret_proxy     closed       closed
D-b67dee214010   sourcemap        closed       closed
D-3dad23a419d2   debug_strip      closed       closed
D-991ca3056d33   debug_strip      closed       closed
D-b35b44b29e06   debug_strip      closed       closed
P-perimeter      wire_gateway     loads        closed
D-e11ef591eb02   move_to_server   partial      preview only

result: every autofix item verified as closed
```
