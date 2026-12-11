# Overnight overhaul — master plan

Planner: Opus, once. Builders: Haiku, one pass per slice. Reviewer: Sonnet, one pass per slice.
Base: `lead/red-team` HEAD at run start (see the last section). Baseline measured at 6516abf: `go build ./...` and `go vet ./...`
green, `go test -count=1 ./...` green in 30 s.

Binding, from AGENTS.md and the design doc §2: nothing destructive; no Maze text hidden in the a11y
tree; no hidden Unicode; canaries live only in SQLite (never commit a planted Tripwire patch to
`demo/`); attacks only on our own `demo/` apps; every number shown comes from a real run; no
auto-sent takedowns; no "uncloneable" claims.

## a. Product thesis

1. An agent can *say* "move pricing to the server". Sentinel *does* it: it emits a patch, applies
   it to a scratch copy, re-scans the copy and only then offers it, with a hash you approve.
2. Every fix ends in a proof the engine runs itself (re-scan, import-graph reachability, live
   re-probe), never in "done, trust me". The fix ledger refuses the same fix twice.
3. Sentinel owns infrastructure an agent cannot produce from a prompt: a gateway with budgets and
   decoys, canaries stored in a private SQLite and planted in the code, watermark ledgers, signed
   timestamps, and a radar that searches for those exact marks.
4. Measured against real copiers (our attacker harness on our demo apps), with n stated.
5. The MCP server turns the user's own coding agent into Sentinel's hands: the agent edits call
   sites, Sentinel decides what is closed. Advice becomes a bounded work order with a done test.

## b. Feature consolidation (display grouping only; every route, wire value and package stays)

| Today | Becomes | Why (one line) | Contract impact |
|---|---|---|---|
| Dragnet | **Dragnet — find & fix** | Best feature; becomes the fix engine | additive: fix kinds `secret_proxy`, `build_harden`, `move_to_server`; optional `followups[]` on a fix; core routes unchanged |
| Carbon | merged into Dragnet as `harden_build` + `measure` | n=1, string-match proxy; a standalone screen over-promises | none (routes stay, shown under Dragnet) |
| Posture | merged into MCP `status` + app header | Two numbers with unexplained weights; a header, not a feature | none |
| Red Team (adversary) | stays: the live half of Dragnet's findings list | Settled on this branch (plans/lead/09) | none |
| Perimeter | **Perimeter — gate** | The only server-side control we ship | additive config keys, new signals |
| Maze | merged into Perimeter ("notices & decoys") | It is content Perimeter serves | lint rule `placeholder-contact`; no placeholder decoys |
| Vouch | merged into Perimeter ("verified tier") | It is a Perimeter policy on one route | new 429 + signal `vouch_quota`; invite-only enrolment in the demo |
| Tripwire | **Tripwire — mark & prove** | Canaries + watermarks are the copy evidence | none |
| Witness | merged into Tripwire ("proof of priority") | It timestamps the marks Tripwire planted | contract text: digest is canonical Go JSON, not RFC 8785 (S08) |
| Lineup | **Lineup — catch & act** | Turns marks into an evidence pack | none |
| Nightscope | merged into Lineup ("radar") | Live canary path never verified; a lookalike is not evidence | none |
| Overclock | not a feature: licence plumbing, now enforced | It was display-only | 402 on gated routes; Nucleus `/license` needs an admin token |
| — | **Sentinel MCP** (interface, not a feature) | Lets any agent read findings and apply fixes | new contract section |

Result: four defend features (Dragnet, Perimeter, Tripwire, Lineup) + Red Team + MCP. Display names
unchanged. Teammate-owned contracts changed tonight (tell them): Vouch (S01), Overclock (S02), Maze
(S03, S08). Each slice that changes a contract edits WORKFLOW.md itself, additively, in the block it
names.

## c. MCP server design

- **Entry**: `sentinel-vantage mcp [--write <dir>]... [--http 127.0.0.1:7712]` (`--http` is stretch,
  not built tonight). stdio, JSON-RPC 2.0, one JSON object per line, protocol `2025-06-18`. Logs go
  to stderr only. No new Go dependency: `internal/mcp` is a hand-written loop (initialize,
  notifications/initialized, ping, tools/list, tools/call, resources/list, resources/read).
- **How tools reach the engine**: in-process. The server builds `coreHandler(st, events.NewBus(),
  emptyFS)` once and calls routes through `httptest.NewRecorder` (no port, no running core), and
  calls `dragnet`/`tripwire` packages directly where the slice says so. Same SQLite store as the
  app (WAL already lets Nucleus and the core share it).
- **Tools** (all return `structuredContent` + the same JSON as one text block; `isError` on refusal):

| Tool | Input | Output | Writes? |
|---|---|---|---|
| `status` | `appId?` | `{apps:[{id,name,kind,root?,url?,posture}]}` | no |
| `scan` | `appId`, `live?=false` | `{dragnet:{score,findings}, redteam?:{runId,score,findings}}` | store only |
| `list_findings` | `appId`, `source?=all`, `minSeverity?=low` | `{findings:[{key,source,severity,category,title,location,autofix}]}` | no |
| `get_fix_plan` | `appId`, `maxItems?=10` | `sentinel.fixplan/v1` (finite, priority-ordered) | no |
| `preview_fix` | `appId`, `itemId` | `{itemId,kind,diff,files,diffHash,selfCheck,followups?}` | no |
| `apply_fix` | `appId`, `itemId`, `diffHash`, `dryRun?=true`, `branch?=true` | `{applied,branch?,files,next:"verify_fix"}` | yes |
| `verify_fix` | `appId`, `itemId` | `{verdict:"closed|still_open|error", detail, verifyCount}` | ledger |
| `plant_canaries` | `appId` | preview item `T-canaries` (apply via `apply_fix`; S06) | no |
| `harden_build` | `appId` | preview item `H-build` (apply via `apply_fix`; S06) | no |
| `protect` | `appId`, `upstream` | preview item `P-perimeter` (S08, stretch) | no |
| `measure` | `appId` | numbers, each `{value,source,at}` (S08, stretch) | no |

- **Resources**: `sentinel://apps`, `sentinel://audit` (last 50 lines). The plan is a tool, not a resource.
- **Decision change, stated**: `plans/lead/10-mcp.md` said no MCP tool edits files. The user now asks
  for `apply_fix`; it is allowed only through the preview → hash → dry-run → branch path below.
  Its tool names are kept where they overlap (`get_fix_plan`, `list_findings`); `retest_finding`
  is `verify_fix`. Red Team items stay agent-applied: the agent edits, Sentinel re-probes.
- **Safety model**: stdio only tonight (loopback HTTP later, bearer token, refuse non-loopback
  bind). Read-only unless launched with `--write <dir>`; a write tool on an app whose root is not
  inside a write dir answers `read_only`. Every write is a two-step: `preview_fix` returns
  `diffHash`; `apply_fix` defaults to `dryRun:true` and refuses a hash that no longer matches the
  rebuilt diff (`stale_diff`). Default is a new git branch `sentinel/fix-<findingId>` (dragnet.ApplyOnBranch). No route returns
  a vault value; every text output passes `ai.Redact` as a last filter. Audit: JSONL at
  `$SENTINEL_MCP_AUDIT` or `~/.local/share/sentinel/mcp-audit.jsonl` (0600): `{ts,tool,appId,itemId,
  dryRun,diffHash,ok,error}`; never diff bodies, never canary values.
- **Loop bounds the server itself enforces**: plan is at most `maxItems` (≤25) items; ledger
  (migration 0015) is unique on `(app,item,diffHash)` → second apply = `already_applied`; two
  `still_open` verdicts on an item, or two different diffs applied for it → `needs_human` and
  every further apply refused; per process: 200 tool calls, 20 writes, then `budget_spent`.
  `scan` with `live:true` polls at most 300 s.

## d. Anti-copy upgrades that go beyond advice

| Upgrade | What the engine does | Self-verification | Slice |
|---|---|---|---|
| Secret → server proxy | Client JS key literal → `""`; provider base URL constant → `/api/sentinel-proxy/<p>`; generates `server/sentinel-proxy.mjs` (Node, zero deps, key from env) | Apply to temp copy, re-scan: secret finding gone; `node --check` the proxy | S06 |
| Build hardening (Carbon's useful half) | Vite: `sourcemap:false` + `esbuild.drop:['console','debugger']`; Next: `productionBrowserSourceMaps:false`; webpack: `devtool:false` | Temp-copy re-scan: sourcemap/debug findings gone | S06 |
| Logic → server | Detects decision tables (thresholds + fractional constants), generates a Node endpoint that imports the original module, a typed client shim, and the exact call-site list the agent must switch | Import-graph reachability from the client entry + numeric-constant fingerprint in `dist/` | S07 |
| Canaries into the code | Existing Tripwire patch, exposed through MCP with diffHash | Tripwire decode of the patched tree finds every mark | S06 |
| Wire the gateway | `sentinel/perimeter.yaml` generated from the endpoint map, budgets, Maze bundle, Vouch key | Config loads with `perimeter.LoadConfig` | S08 (stretch) |
| Rotation-proof budget | Rolling-hour distinct-record budget over all heavy readers, across addresses | httptest: 10 rotating addresses collect less than without it | S09 (stretch) |
| Verified tier that can't be farmed | Bare-payload signature refused, per-token export quota, invite-only enrolment, no takeover of an enrolled name | httptest | S01 |

Speculative, not tonight: Perimeter less dependent on User-Agent (S09 notes why), JCS-correct Witness
digests (would invalidate stored bundles), sort-proof key-order watermark, Lineup weight calibration.

## e. Slices (sequential; each vertical and demoable)

| # | File | Result | Depends | Mark |
|---|---|---|---|---|
| 01 | `01-vouch-repair.md` | A stranger can no longer enrol or farm the export | — | MUST |
| 02 | `02-overclock-enforce.md` | Licence actually gates; Nucleus stops minting for anyone | — | MUST |
| 03 | `03-maze-default.md` | Fresh install serves the user's signed bundle or honest notices, never the stub | — | MUST |
| 04 | `04-mcp-readonly.md` | Claude Code connects, lists findings and the fix plan | — | MUST |
| 05 | `05-mcp-apply-verify.md` | Agent applies a fix on a branch and Sentinel proves it closed | 04 | MUST |
| 06 | `06-dragnet-proxy-harden.md` | StudyForge's key and source maps fixed for real, self-checked; canaries via MCP | 04, 05 | MUST |
| 07 | `07-dragnet-logic-to-server.md` | Pricing logic leaves the bundle; reachability proves it | 04, 05, 06 | MUST |
| — | **CUT LINE** — below runs only if the clock allows (see §f time rule) | | | |
| 08 | `08-protect-measure.md` | `protect` + `measure` tools; tarpit seconds; honest Witness wording | 03, 05, 06 | STRETCH |
| 09 | `09-perimeter-rotation-budget.md` | Heavy-reader coverage budget: rotation stops draining the catalogue | — | STRETCH |

## f. Overnight orchestration protocol

**Roles.** Opus planned (this file); nobody re-plans tonight. Per slice: exactly one Haiku builder
pass → deterministic verify → one Sonnet review → at most one Haiku fix pass (blockers only) →
verify once more → merge or revert. No agent spawns agents; no agent talks to another agent; the
only hand-off is files (slice file, verify log, review file). No slice is re-opened tonight.

**Budgets per slice.** Builder: 35 min wall clock, `--max-turns 80`. Reviewer: 10 min,
`--max-turns 25`, read-only tools. Fix: 15 min, `--max-turns 40`. Verify: 10 min. Worst case ≈ 75
min per slice. If the CLI offers a spend cap, set ≈ $3 builder / $1.5 reviewer / $1.5 fix; otherwise
turns are the cap. **Time rule**: a stretch slice starts only if ≥ 90 min remain before 07:00.

**Git.** Run in a **dedicated worktree** (`git worktree add ../Sentinel-overnight -b overnight/base
lead/red-team`): the Red Team build (plans/lead/09 §11) uses this working tree tonight too, and two
runners switching branches in one tree would corrupt each other. Deviation from "branch off
lead/red-team", because 05–07 build on 04: `overnight/base` is cut from `lead/red-team` once; each slice branches `overnight/NN-slug` from the current
`overnight/base`; green → `git merge --ff-only` into `overnight/base`; red → branch renamed
`overnight/NN-slug-failed`, base untouched (that *is* the last green commit). Never push, never touch
`main` or `lead/red-team`. Pre-existing untracked files (today: two Carbon JSON logs) are recorded at
start and never staged; `.plans/run-logs/` goes into `.git/info/exclude` so logs never enter a
slice diff. Builders never commit; the runner does.

**Verify (identical for every slice, then the slice's own block):**
```bash
export GOPROXY=off GOFLAGS=-mod=mod NO_PROXY=127.0.0.1,localhost HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9
go build ./... && go vet ./... && go test -count=1 ./...         # full suite is 30 s today
git diff --name-only overnight/base   # scope check: every path must match a line of the slice's <!-- allow --> block
git diff overnight/base | grep -nP '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{FEFF}]' && RED
test -z "$(git status --porcelain demo/ | grep -v -F -f allowlist)"   # tests never write into demo/
```
`GOPROXY=off` also means no new module can be added. A slice's acceptance commands run with `-v`;
lines starting `MEASURE:` are copied into the morning report verbatim (that is the only source of
numbers).

**Review.** Sonnet gets the slice file, `git diff overnight/base`, and the verify log. Output, exactly:
```
VERDICT: pass|fail
F1 [blocker|nit] path:line — one sentence
… (max 8)
```
Blocker = acceptance criterion unmet, anti-goal violated, undeclared contract change, a test deleted
or weakened, a security regression, or a file outside the allow block. Anything else is a nit and is
never fixed tonight.

**Decision table.**

| verify#1 | blockers | action |
|---|---|---|
| green | 0 | commit, merge into base |
| green | ≥1 | snapshot commit; fix pass; verify#2 green → amend + merge; red → reset to snapshot, mark `GREEN-BLOCKED`, do not merge |
| red | any | fix pass (blockers + failing output); verify#2 green → merge; red → revert (branch `-failed`) |

**Stop rules.** (1) A slice red or `GREEN-BLOCKED` → every later slice that lists it in `Depends`
is `SKIPPED`. (2) Shared-contract stop: if the verify diff touches `WORKFLOW.md` lines outside the
block the slice names, or touches a contract the slice does not declare, the slice is red and the
night **stops** after writing the report. (3) Baseline red at start → stop immediately.

**Runner outline** (`.plans/run-overnight.sh`; written and dry-run before the night starts, outside
the slice loop; no slice agent edits it):
```bash
#!/usr/bin/env bash
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"; L=.plans/run-logs; mkdir -p "$L"
git ls-files --others --exclude-standard > "$L/preexisting-untracked.txt"
git diff --quiet && git diff --cached --quiet || { echo "dirty tree"; exit 2; }
# (already on overnight/base inside ../Sentinel-overnight)
verify() { ( set -e; export GOPROXY=off …; go build ./...; go vet ./...; go test -count=1 ./...;
            scope_check "$1"; unicode_check; demo_check; bash -c "$(acceptance_block "$1")" ) >"$2" 2>&1; }
for s in 01-vouch-repair 02-overclock-enforce 03-maze-default 04-mcp-readonly 05-mcp-apply-verify \
         06-dragnet-proxy-harden 07-dragnet-logic-to-server 08-protect-measure 09-perimeter-rotation-budget; do
  deps_ok "$s" || { record "$s" SKIPPED; continue; }
  stretch "$s" && ! time_left 90 && { record "$s" NOT-STARTED; continue; }
  git checkout -b "overnight/$s" overnight/base
  timeout 35m claude -p "Implement .plans/$s.md exactly. Do not spawn subagents. Do not commit. Touch only files in its allow block." \
     --model haiku --max-turns 80 --dangerously-skip-permissions >"$L/$s.build.log" 2>&1
  verify "$s" "$L/$s.verify1.log"; v1=$?
  timeout 10m claude -p "Review per .plans/$s.md 'Reviewer checklist'. Inputs: git diff overnight/base, $L/$s.verify1.log. Output only the fixed format." \
     --model sonnet --max-turns 25 --allowedTools "Read,Grep,Glob,Bash(git diff:*),Bash(git log:*)" >"$L/$s.review.md" 2>&1
  b=$(grep -c '\[blocker\]' "$L/$s.review.md")
  decide "$s" "$v1" "$b"     # implements the decision table; at most one fix call:
  #   timeout 15m claude -p "Fix only these blockers/failures in .plans/$s.md: <file list>. No other change." --model haiku --max-turns 40 …
  git checkout overnight/base
done
write_morning_report >.plans/99-morning-report.md
```
`git add -A` is always followed by `git reset -q -- $(cat "$L/preexisting-untracked.txt")`. Commit
message: `overnight(NN): <slice goal>`; body lists verify result and blocker count.

**Morning report** (`.plans/99-morning-report.md`):
```
# Overnight report — <date>
## Result per slice
| # | slice | status (MERGED|GREEN-BLOCKED|REVERTED|SKIPPED|NOT-STARTED) | commit | blockers (open) | minutes |
## Numbers measured tonight   (only MEASURE: lines, with the test that printed them)
## Reverted / blocked — why   (first failing line of verify, reviewer blockers verbatim)
## Contracts changed          (WORKFLOW.md hunks merged into overnight/base; teammate-owned ones flagged)
## A human must decide
- merge overnight/base into lead/red-team? (it is not merged by the runner)
- demo licence: Lineup/Nightscope now need Overclock (S02); activate the demo licence before recording
- defaults for coverage_per_hour (S09, off) and vouch_exports_per_token (S01, 2)
- anything listed under ## Notes in a slice file
```

## Risks the builder cannot resolve (decided here)
- In-process `coreHandler` is the only way MCP reaches route logic; no refactor of `core.go` tonight.
- Tests that apply fixes run in `t.TempDir()` copies with `git init`; never in this repo's tree.
- New fix kinds fall back to today's behaviour when their precondition is missing, never to a guess.
- **Before starting** (the tree moved while this plan was written): `bb24861` (Red Team lead queue,
  migration `0014_red_team.sql`) and `b06f472` landed on `lead/red-team`, and more Red Team work is
  uncommitted in this tree (`internal/adversary/*`). So: (1) commit `.plans/` to `lead/red-team`
  (the worktree only sees committed files); (2) create the worktree from the `lead/red-team` HEAD
  you want as base; (3) run the baseline there (`go build ./... && go vet ./... && go test -count=1
  ./...`; green at 6516abf, not re-measured since). No slice touches `internal/adversary`; S05 uses
  migration 0015.
