# Sentinel — Workflow

Start here. This file says **who does what, in which order, and where our work meets**. Each task has its own file with steps and a pass test:

- Lead → [`plans/lead/`](plans/lead/)
- Teammate → [`plans/teammate/`](plans/teammate/)
- Why we build it this way → [design doc](docs/superpowers/specs/2026-12-05-sentinel-design.md)

## How we work

1. **One feature at a time, end to end.** Backend + screen in Vantage + its demo moment. A task is done only when its **Pass test** passes on the demo apps.
2. **Branch per task**: `lead/perimeter`, `teammate/dragnet`, … Merge to `main` only after the pass test. Lead reviews teammate merges at each checkpoint.
3. **Stuck for more than 30 minutes?** Write what you tried in the task file under `## Notes`, ping the other person, move to the next step meanwhile.
4. **Never change a shared contract** (section below) without telling the other person first.
5. **Every number we show comes from a real run.** Attacks only against our own `demo/` apps. Nothing destructive in Maze content, nothing in the accessibility tree.

## Names

| Name | What it is | Owner |
|---|---|---|
| Vantage | Desktop app (Wails: Go + React) | Shell: teammate · features: each owner builds their own screen |
| Dragnet | Exposure scan | Teammate |
| Witness | Timestamped proof | Teammate |
| Maze | Honest agent files, decoys, fake pages | Teammate |
| Overclock | Pro license | Teammate |
| Vouch | Verified client tier | Teammate |
| Perimeter | Gateway + agent detection + response ladder | Lead |
| Tripwire | Canaries + watermarks | Lead |
| Lineup | Clone comparison + evidence pack | Lead |
| Nightscope | Clone radar | Lead |
| Carbon | Hardening + measurement | Lead |
| Nucleus | Server (licenses, Nightscope, hosted Perimeter) | Lead creates it; teammate adds license endpoint |

The attacking agents are the **Red Team**: the Vantage screen reads "Red Team", its modes read
Recon (standard) / Exploit (deep) / Breach (intrusive), and the agents read Scout, Profiler,
Prober, Cartographer, Exploiter, Judge. That is display only — every wire value stays
`standard|deep|intrusive`, `deep:true`, `intrusive:true`, and `agent:"recon|surface|…"`.

The bundle is **Sentinel Vantage**. Its screens are grouped into two features: **Sentinel** defends
(Dragnet, Perimeter, Tripwire, Maze, Witness, Lineup, Nightscope, Carbon) and **Vantage** attacks
(one screen, Attack simulation). They share the app list, the store and the AI settings, and no
route above changes. The engine is `internal/adversary`, a package with no UI dependency, so the
offense side can become its own binary later without moving code.

## Order of work

```mermaid
flowchart LR
  PF[Preflight - both] --> L0[L0 Core]
  PF --> T0[T0 Apps + shell]
  L0 --> L1[L1 Perimeter] --> L2[L2 Tripwire] --> L3[L3 Lineup] --> L4[L4 Nightscope] --> L5[L5 Carbon]
  T0 --> T1[T1 Dragnet] --> T2[T2 Witness] --> T3[T3 Maze] --> T4[T4 Overclock] --> T5[T5 Vantage modes] --> T6[T6 Vouch]
  T3 -. decoy bundle .-> L1
  L2 -. canary list .-> T2
  L2 -. canaries .-> L3
  T2 -. proof bundle .-> L3
```

Dotted lines = where one person's output feeds the other. Until it arrives, use the stub described in the task file.

## Schedule

### Dec 5 evening — Preflight (both, ~2h)

| # | Check | Pass | If it fails |
|---|---|---|---|
| P1 | CommandCode API | OpenAI-style `/chat/completions` call returns a DeepSeek V4.1 Flash reply | DeepSeek API or OpenRouter (only base URL changes) |
| P2 | Vision model | One image-capable model reachable (CommandCode, Gemini Flash free, or Ollama `qwen2.5-vl`) | Lineup stage 2 runs text-only |
| P3 | Wails v2 | `wails doctor` green; `wails init -t react-ts` builds and opens a window (Hyprland on Linux, the native WKWebView on macOS); a CSS animation runs smoothly | Linux: fix webkit2gtk deps; if rendering glitches try `WEBKIT_DISABLE_DMABUF_RENDERER=1`. macOS: `xcode-select --install`. Demo can always run the UI in Chromium |
| P4 | Timestamping | FreeTSA returns an RFC 3161 token; Rekor reachable | Witness uses RFC 3161 only |
| P5 | Agent attacker | `browser-use` completes one task on `localhost` with P1's model | Playwright crawler script |
| P6 | Tools | Go ≥1.23, Node ≥20, `garble`, `javascript-obfuscator`, Chromium | — |
| P7 | Repo | Layout below committed; both run `make dev` | — |

### Day 1 — Dec 6

| Time | Lead | Teammate |
|---|---|---|
| 08:00–11:00 | [L0 Core](plans/lead/00-core.md) | [T0 Apps + Vantage shell](plans/teammate/00-apps-and-shell.md) |
| 11:00–20:00 | [L1 Perimeter](plans/lead/01-perimeter.md) | 11–16 [T1 Dragnet](plans/teammate/01-dragnet.md) · 16–20 [T2 Witness](plans/teammate/02-witness.md) |
| 20:00–24:00 | [L2 Tripwire](plans/lead/02-tripwire.md) | [T3 Maze](plans/teammate/03-maze.md) |
| 24:00 | **Checkpoint 1** (both): Dragnet on StudyForge → Witness snapshot → agent vs Tradequote behind Perimeter. Record a rough screen capture. Lead reviews and merges. | |

### Day 2 — Dec 7

| Time | Lead | Teammate |
|---|---|---|
| 08:00–13:00 | [L3 Lineup](plans/lead/03-lineup.md) | [T4 Overclock](plans/teammate/04-overclock.md) |
| 13:00–17:00 | [L4 Nightscope](plans/lead/04-nightscope.md) | [T5 Vantage modes + settings](plans/teammate/05-vantage-modes.md) |
| 17:00–21:00 | [L5 Carbon](plans/lead/05-carbon.md) | [T6 Vouch](plans/teammate/06-vouch.md) |
| 21:00–24:00 | **Checkpoint 2** (both): full demo script end to end twice, fix breaks, tag `v1-demo`. | |

### Dec 8–11 — Overflow and polish (both)
- Finish anything unfinished, in priority order: L0, T0, L1, T1, T2, L2, L3, T3, then the rest.
- Measurements into `docs/results.md` (with n): Perimeter AUC, detection latency, requests absorbed by Maze, Carbon before/after.
- UI pass: consistency, copy, keyboard navigation, contrast.
- Devpost description: problem, how it works, tech, challenges, limits.
- Rehearse video (design §7) 3×; record final + backup take on Dec 11.

### Dec 12 — Submit
Freeze 12:00 PST. Upload video, write-up, repo link. Submit by 18:00 PST (2h buffer before 20:00).

## If we fall behind

A task that isn't done when its block ends keeps going **only if it's L0, T0, L1, T1 or T2**. Anything else moves to Dec 8 and the owner starts their next block. Cut last-to-first: Vouch → Carbon → Nightscope → Vantage polish → Lineup stage 2 (keep stage 1 + Tripwire decode). Never cut: Perimeter, Tripwire, Witness, Dragnet, the live agent demo.

## Repo layout

```
go.mod                       module github.com/Alejogalim/sentinel
Makefile                     dev, build, demo
scripts/preflight.sh         P1–P6 checks, macOS and Linux
cmd/
  sentinel-vantage/          Wails app (main.go, app.go bindings, frontend/ React+TS)
  sentinel-perimeter/        reverse proxy + admin API
  sentinel-nucleus/          licenses, Nightscope scheduler, hosted Perimeter registry
internal/
  ai/  store/  events/       shared: LLM client, SQLite, event types
  dragnet/  witness/  maze/  overclock/  vouch/          teammate
  perimeter/  tripwire/  lineup/  nightscope/  carbon/  lead
demo/
  tradequote/                web/ (Vite React TS), api/ (Go), seed/materials.json
  studyforge/                vibecoded app (leaks kept on purpose)
  clone/                     agent-built Tradequote clone (made in L3)
  attacker/                  browser-use tasks, crawler script, clone prompt
```

Ports: Tradequote `:8080` · Perimeter proxy `:8000`, admin `:7701` · Nucleus `:7700` · Vantage core API/UI `:7710` · StudyForge `:5174`.

## Shared contracts

> **Perimeter change (m2): affects the teammate** — `PerimeterSession` gains `signals`, the snapshot gains `blocked`, and the Monitor talks to `POST /api/perimeter/sessions/{id}/reset`; nothing the teammate owns changes shape.

```jsonc
// Vantage core API — 127.0.0.1:7710, loopback origins only, writes are JSON
GET    /api/health                        -> { ok, version }
GET    /api/apps                          -> [ app ]
POST   /api/apps         { name, kind, root?, url? } -> app (201)
PATCH  /api/apps/{id}    { name?, kind?, root?, url? } -> app
DELETE /api/apps/{id}                     -> 204, cascades findings/reports
GET    /api/events                        -> SSE
POST   /api/perimeter/sessions/{id}/reset?scope=ip -> 204 (404: no such session; 200 { ipPinned:true } when
                                         the session's address stays pinned) — clears level, signals, records, window
POST   /api/dragnet/consent { appId }     -> { chunks:[{index,line,endLine,text}], redactions, local,
                                             chunksTotal } (409: no AI provider). Runs the real scan
                                         with no provider, so the listed chunks are what a scan would send.
POST   /api/dragnet/scan    { appId, ai, consent } -> report (persisted)
GET    /api/dragnet/report?appId=         -> report (404 before the first scan)
POST   /api/dragnet/fix/preview { appId, findingId } -> fix
POST   /api/dragnet/fix/apply   { appId, findingId, branch? } -> { applied, path, branch?, from? }
                                         branch: committed on sentinel/fix-<id>; from: the branch left behind
POST   /api/dragnet/fix/apply-all { appId, branch? (default true) } -> { applied:[{findingId,title,path}], skipped:[{findingId,title,path,reason}], remaining, mode:"branch|in_place", modeReason?, branch?, from?, score }
                                         every automatic fix (deterministic patches, no AI), rescanning between fixes (max 20 rounds). Branch mode: ONE branch
                                         sentinel/fix-all-<UTC time>; a fix whose files have uncommitted changes is skipped, not fatal. Not a git work tree / detached HEAD /
                                         no commits (or branch:false) -> in_place with modeReason. The fresh report is stored. applied[].findingId is that round's scan id.
POST   /api/dragnet/fix/plan { appId } -> { fixes:[{findingId,title,kind,path,files}], git:{repo,branch?,detached?,hasCommits?}, mode, modeReason?, blocked:[{findingId,title,path,reason}] }
                                         read-only preview of apply-all (the Fix N automatically dialog). A finding is autofix:true only if Suggest can patch it.
GET    /api/dragnet/history?appId=&limit= -> [ { scannedAt, score, findings, critical, high, medium, low } ]   oldest first, one row per stored report
                                         verify_fix (every item kind) ends with a fresh scan stored the same way, so the screen and the score follow the folder.
GET    /api/agents                       -> { terminal:{found,name}, agents:[{id:"claude|codex|opencode",name,installed,models[]}] }
POST   /api/agent/launch { appId, items?[], analyze?, agent, model?, dryRun? } -> { launched, agent, model, dir, terminal, prompt?, count?, sections[] }
                                         exactly one of items[] (non-empty, deduped) or analyze:true, else 400 "choose items or analyze";
                                         agent and model are validated before anything else. Every id routes by prefix: D-* a stored
                                         Dragnet finding (matched by its D-<fingerprint> item id), C-* a Carbon stored-plan item, T-canaries
                                         a Tripwire protection, M-honest / M-trap Maze protections, H-build the production build, P-perimeter
                                         the Perimeter gateway. An id with no known prefix is a 400 naming it; a known prefix that is not in
                                         its plan is a 404 (no Carbon plan yet is a 409).
                                         One section returns that section's own report: one finding BuildPrompt, several BuildBatchPrompt
                                         (worst first, one report, branch sentinel/agent-<appId>-<UTC time>); protections
                                         BuildProtectionPrompt with the profile, each item's files and state, the full middleware spec for an
                                         agent_only M-trap, and — when T-canaries is included — every stored mark verbatim, its kind,
                                         placement and shipping rule plus the verify_fix {itemId:"T-canaries", build:true} loop in at most 3
                                         rounds ending in a mark | file:line | how it ships | verdict table; Carbon BuildHardeningPrompt with
                                         the profile, crown jewels, evidence, steps, files, risk note and the branch sentinel/carbon-<UTC>,
                                         one-commit-per-item and git-revert rules; Perimeter BuildPerimeterPrompt with upstream, public URL,
                                         the exact MCP calls and the human deploy steps; H-build the build-config brief.
                                         Several sections return one handoff.BuildCombinedPrompt document: one header and one set of session
                                         rules, then "## Part N — <section>" per section with its own brief and its own Sentinel verify step,
                                         and one final report table. `sections` names them in report order: perimeter, dragnet, carbon,
                                         tripwire, maze, build.
                                         analyze:true hands the ANALYSIS itself to the agent: the prompt is the app's Carbon brief
                                         (handoff.BuildAnalysisPrompt) — the goal, what to read in the whole project, the detected
                                         profile and crown-jewel hints, the full catalog with strength/risk, the theater Sentinel
                                         refuses, how to choose (server-side first, at most six items, protection per unit of
                                         breakage), the evidence rules, the strict analysis-only rules (no file changed, no git, no
                                         installs), the exact `submit_hardening_plan` payload with an example built from this app,
                                         and "Your plan is in Sentinel → Fortify → Carbon" as the finish line. Sentinel validates,
                                         stores and measures it exactly as the cloud scan's own plan is validated, stored and measured.
                                         Fix with agent: opens a terminal in the app's folder and starts the chosen coding agent
                                         with the report and the Sentinel MCP server (`sentinel-vantage mcp --write <folder>`; analyze
                                         attaches it read-only, so no tool can change a file). dryRun launches nothing and returns the
                                         report as `prompt`. 400 unknown agent / bad model / unknown item; 404 app or an item not in its
                                         plan; 409 no folder / no Carbon plan / agent not installed / no terminal.
                                         $SENTINEL_TERMINAL overrides the terminal command (the script path is appended).
GET    /api/agent/pending?appId=         -> { items:[{id,section,title,status}] }   section ∈ dragnet|tripwire|carbon|maze|perimeter|build
                                         every change the app still needs, read from each section's stored state (never scanned, built or
                                         written): P-perimeter unless a Perimeter target exists and the last self-test passed with no bypass;
                                         every open Dragnet finding as D-<fingerprint>; Carbon plan items not verified/skipped; Fortify
                                         protections not applied/present/not_applicable (T-canaries under tripwire, M-honest/M-trap under
                                         maze); H-build when the root's Vite config still has something to harden. Order: perimeter, dragnet,
                                         carbon, tripwire, maze, build. Posture's "Protect everything with my agent" hands this list to the
                                         launcher.
POST   /api/dragnet/dismiss { appId, findingId, reason?, source?:"user|agent" } -> { fingerprint, score, exposure, dismissed }
                                        "Not an issue": the finding leaves the stored report, the exposure is recomputed, and every
                                         later scan (core, MCP, verify) drops that fingerprint for this app. 404 unknown finding; 400 reason > 300.
POST   /api/dragnet/restore { appId, fingerprint } -> { restored, dismissed }   (404 no such dismissal; the finding returns on the next scan)
GET    /api/dragnet/dismissed?appId=      -> [ { fingerprint, category, file?, url?, line?, evidence, reason?, source, created } ]
                                         source "agent" = a coding agent dismissed it through the MCP tool dismiss_finding (reason required,
                                         20-300 chars, 10 per session); it stays listed and restorable. Rules and suppression syntax: docs/dragnet-rules.md
GET    /api/ai/status                     -> { configured, local, provider, model }
GET    /api/settings                      -> { ai:{provider,baseURL,model,visionModel,consentPreview,hasKey},
                                             ollama:{detected,models[]} }  // the key is never returned
PUT    /api/settings { ai:{...} }         -> same as GET; an empty apiKey keeps the stored one
POST   /api/witness/snapshot { appId }    -> witness view (hashes, digest, TSA/Rekor state)
GET    /api/witness/bundles?appId=        -> [ witness view ]
GET    /api/witness/bundle?appId=&bundleId= -> <app>.witness.json
POST   /api/witness/verify { appId, bundleId } -> { ok, digest, tsa, rekor,
                                             attestedTime?, matchesCurrent, subjectChecked, subjectError?,
                                             problems?, changed? }
                                         // ok = the stored proof is valid (bundle digest + time + log).
                                         // matchesCurrent is a separate answer; a changed app is not a broken proof.
                                         // The route returns 200 with subjectChecked:false when the app is gone.
POST   /api/maze/draft { appId }          -> { bundle, problems[] } (no Tripwire canaries → no decoys; SENTINEL_MAZE_CONTACT sets the honest-file contact)
POST   /api/maze/approve { appId }        -> { bundle, problems[], approved } (signs it)
GET    /api/maze/bundle?appId=            -> signed bundle (404 before approval)
GET    /api/maze/stats?appId=             -> { decoyHits, agentRequests, humanRequests, agentSessions,
                                             humanSessions, absorbedRequests, tarpitSeconds } (relayed from
                                             Perimeter's /sessions; 502 when Perimeter is down). The first
                                             three are kept for compatibility: agentRequests and humanRequests
                                             count sessions; the four added fields are additive
GET    /api/tripwire/canaries?appId=      -> [ canary ]
POST   /api/tripwire/generate { appId, regenerate?, ai? (default true), consent? }
                                          -> { canaries:[canary], origin:"ai"|"template", aiCount, total, aiError? }
                                             (BREAKING: was a bare array. A plain call keeps an app's
                                             existing active set and answers it; {regenerate:true} retires
                                             that set and stores a new one - retired marks stay decodable.
                                             With ai:true and a provider configured (the same settings row
                                             Dragnet's triage and Maze's draft use) the set is proposed from
                                             a bounded sample of the app; no provider, or a model that
                                             fails, falls back to the template set and aiError says why.
                                             The route never fails because of the model. A hosted provider runs
                                             only with consent:true in this request AND the install's consentPreview
                                             setting, exactly as Dragnet, Lineup and Carbon gate a cloud call; a local
                                             model needs neither, and a refused cloud call is still a 200 carrying the
                                             template set with aiError="cloud AI needs consent in Settings; this set
                                             came from templates". aiCount is how many marks the model wrote and
                                             total the set size, so the screen can say "N of M written by AI" rather
                                             than claim the whole set; origin is "ai" as soon as one mark is.)
POST   /api/tripwire/check { appId, build? (default true) } -> CheckResult
                                             A source search always runs; build:true and a folder runs the
                                             project's own production build on a throwaway copy (Go servers
                                             are compiled and grepped). A URL-only app is fetched live.
                                             CheckResult = { mode:"build"|"live"|"source", ran, reason, command,
                                             marks:[{value,kind,status,where}], shipped, total }; status is
                                             new | in_source | shipped | live | missing. The per-mark statuses
                                             are persisted, so Fortify's plan and the MCP verdict read them
                                             instead of building again. Budget: 2 min generate, 8 min check.
POST   /api/tripwire/patch/preview { appId } -> { diff, files, hash }  (409: app has no folder)
POST   /api/tripwire/patch/apply { appId, branch?, diffHash } -> { applied, path, branch?, from? }
                                             (409: no folder, already planted, or diffHash no longer
                                             matches the rebuilt patch; branch: committed on
                                             sentinel/fix-tripwire, from: the branch left behind)
POST   /api/tripwire/decode { appId?, text } -> { hits:[{canary,kind,mark?,where}],
                                             sessions:[{session,evidence[]}], candidates?:[...],
                                             skipped?:[...] }  (appId omitted: every stored canary;
                                             sessions assert only a unique, non-sorted watermark;
                                             candidates are ambiguous; a file or folder is CLI-only)
GET    /api/fortify/plan?appId=          -> { profile, items[], trap, settings:{canonicalUrl,contact,license,trapPrefix} }
                                         Fortify's app-specific protections. NOT findings: never in the report, never in Exposure,
                                         never counted in "Fix N automatically". items is always T-canaries, M-honest, M-trap in that order,
                                         each with {id,title,why,status,detail,files[],autofix}; status is missing | applied | partial | present |
                                         not_applicable | agent_only. T-canaries' status comes from the statuses the last
                                         Tripwire check stored (a plan never builds): applied when every mark shipped or is
                                         live, partial when some are in source or shipped, missing when none are. The trap prefix
                                         is generated once and stored, so it never moves.
PUT    /api/fortify/settings { appId, canonicalUrl, contact, license } -> same as plan
                                         400 when canonicalUrl is not empty or http(s) <= 200, contact is not empty or printable
                                         ASCII <= 120, or license is not empty or printable ASCII <= 200 (each is written verbatim into
                                         an ASCII file an agent reads). An empty trapPrefix is never sent and never clears the stored one.
POST   /api/fortify/preview { appId, id } -> { id, diff, files, hash, decoys?[] }
                                         409 { code:"applied"|"not_applicable"|"agent_only" } (the dialog reads the code);
                                         decoys are listed for M-trap once the content is published. Writes nothing.
POST   /api/fortify/apply { appId, ids[], branch? (default true), hash? } -> { applied:[{id,title,files}], skipped:[{id,reason}],
                                         branch?, from?, plan }
                                         ONE branch sentinel/fortify-<UTC time>, one commit per item "sentinel: <title>"; a file with
                                         uncommitted changes skips that item with a reason; a single id applied with a hash that no longer
                                         matches the rebuilt patch is a 409. T-canaries goes through Tripwire's own apply, so the Tripwire
                                         screen shows what Fortify planted. After T-canaries lands in a GitHub repo, owner/repo joins the
                                         Nightscope ignore list.
POST   /api/fortify/trap/publish { appId } -> { path, decoys:[{route,kind,body,canary}], rotation, problems[] }
                                         HUMAN ONLY: no MCP tool can publish it. maze.Lint gates it (422 with problems), 409 when the app
                                         has no folder. Writes .sentinel/trap.json + .sentinel/trap.json.sig (Ed25519, the Maze key); the
                                         generated middleware verifies it and fails closed with a 404.
GET    /api/license                      -> { plan, email?, expires?, active, unlocked[], locked[] }
POST   /api/license { token }             -> same; 422 on expired/tampered/malformed
DELETE /api/license                      -> same, Free
// Gated: POST /api/lineup/run (lineup), POST /api/nightscope/run (nightscope) → 402 { error,
// feature, plan } without an unlocking licence; nightscope also accepts a live local trial.
// The CLIs exit 3.
// Nucleus POST /license needs `Authorization: Bearer $NUCLEUS_ADMIN_TOKEN` (503 when unset).
// app = { id, name, kind:"web|desktop", root?, url?, license?, contact?, created }
//   license and contact are what Maze's honest files tell agents: the terms of use
//   and who to ask for permission. Empty falls back to a labelled placeholder.
// canary = { value, kind, where, created, placement, origin:"ai"|"template", status, checked? }
//   kind is one of copy | seed | route | response_field | css | meta | storage | error | config |
//   function | field | endpoint | sku. value is shaped like the app's own text, data or code; where is the bare
//   file the patch edits (or the wire, for a URL app); placement is the sentence a person reads, naming the
//   file and the spot inside it. status is what the last check found: new | in_source | shipped | live |
//   missing. Only the automatic kinds (function, field, endpoint, sku, css, meta) can be written by Sentinel;
//   the rest are values an agent places, which is why the agent handoff prompt prints them. Canaries live only
//   in SQLite, never in a committed file.
// report = { target, kind:"url|folder", exposure (null = not measured; lower is better), score, structural, findings[], scannedAt, files, bytes, duration, notes? }
```

```go
// internal/tripwire — marks, the source patch that plants them, the check and the decoder
type Canary struct{ Value, Kind, Where string; Created time.Time; Placement, Origin, Status string; Checked *time.Time }
type CheckResult struct{ Mode string; Ran bool; Reason, Command string; Marks []MarkCheck; Shipped, Total int }
func Generate(app store.App, n int) []Canary                      // template path, shaped from the app's own naming
func Propose(ctx, client ai.Client, app store.App, n int) ([]Canary, error)  // AI path; nil client or an error falls back to Generate
func Check(ctx, app store.App, cans []Canary, build bool, httpc *http.Client) (CheckResult, error)
func SaveCheck(ctx, st *store.Store, appID int64, res CheckResult) error      // per-mark status + checked
func AutoKinds() []string                                         // the kinds the deterministic patch places
func List(ctx, st *store.Store, appID int64) ([]Canary, error)    // what Witness and Maze take
func Preview(app store.App, cans []Canary) (Patch, error)          // reviewable diff, writes nothing
func Apply(app store.App, cans []Canary) (Patch, error)            // writes it; 409 when already planted
func ApplyOnBranch(app store.App, cans []Canary) (Patch, string, string, error)
func DiffHash(diff string) string                                  // SHA-256 of a previewed diff
func ListForDecode(ctx, st, appID) ([]Canary, error)               // active + retired marks
func Decode(in io.Reader, canaries []string, ledger string) (Decoded, error)   // text, JSON or HAR
func DecodePath(p string, canaries []string, ledger string) (Decoded, error)   // file or folder walk
// Decoded = { hits:[Hit], sessions:[SessionMatch], candidates?:[SessionMatch], skipped?:[string] }
// Hit = { canary, kind, mark?, where }  // where is "input" or "file:line"; mark is 8 chars [A-Z2-7]
// SessionMatch = { session, evidence[], firstSeen? }  // "mark <canary>-<8-char watermark>", "key order of {..} records";
//   firstSeen is the session's earliest ledger line, RFC 3339 (the Lineup report cites it)
// Key-order evidence needs >= 6 keys, exactly one ledger session and a non-sorted order; anything
// else is a candidate. A replaced canary set stays in the store retired, so old marks still decode.
// CLI: sentinel-vantage tripwire decode <file|dir|-> prints Decoded JSON; warns on a skipped file
```

```jsonc
// Lineup — clone comparison and its evidence pack (m3)
// Core routes (JSON in, JSON out; screenshots in the pack and under ~/.local/share/sentinel/lineup/<id>/)
POST /api/lineup/run     { appId, suspect:{url?,root?}, originalUrl?, ai?, consent? } -> Report (synchronous)
                         // originalUrl is the original's live address for a folder app with no url
                         // stage 2 needs ai:true and a usable provider; a cloud one also needs
                         // consent:true and the install's consentPreview, as Dragnet does
GET  /api/lineup/reports?appId= -> [ { id, appId, suspect:{url,root}, created, similarity, hits } ]
GET  /api/lineup/report?id=     -> Report (404 unknown)
GET  /api/lineup/shot?id=&name= -> image/png (name is a file inside that report's folder, never a path)
GET  /api/lineup/export?id=     -> application/zip evidence pack
// Report = { id, appId, app, suspect:{url,root}, created,
//   steps:[{name, originalShot, suspectShot, phashDistance,
//           status:"ok|missing_control|capture_error", error?}],
//         // pHash 0..64; 64 = not comparable. Only status "ok" steps are scored.
//   a11yJaccard: 0..1,     // 0 when neither side exposed a tree
//   tripwire:{ hits:[{canary,kind,mark?,where}], sessions:[{session,evidence[],firstSeen?}], candidates:[],
//              skipped?:[file] },   // files the folder walk did not decode
//   stage2: null | { model, runs:2, dropped,
//     claims:[{feature,evidence_nodes[],evidence_regions[],protectability:"expression|mixed|function",
//              similarity,rationale}] },
//   verdict:{ similarity:0..1, copied, inconclusive, summary },
//   witness: null | { id, created, digest } }   // the original app's latest bundle
// similarity = 0.4 * (1 - mean pHash/32, clamped to 0..1) + 0.3 * a11yJaccard
//            [+ 0.3 * mean claim similarity when stage 2 ran and left a claim that is not
//             "function"]; without a usable stage 2 the two stage-1 signals weigh 0.5 / 0.5.
// copied = any Tripwire hit OR (not inconclusive AND similarity >= 0.75).
// inconclusive = a step failed to capture; the run then could not look, and the summary says so
// instead of "not copied". A screen the suspect lacks is a difference, not a failure to look, so
// with no Tripwire hit at all the verdict is copied:false, inconclusive:false no matter how few
// screens the two sides share.
// CLI: sentinel-vantage lineup run --app <id|name> (--url <u> | --root <dir>) [--original <u>] [--ai]
//        [--export <file.zip>]
```

```jsonc
// Nightscope — the clone radar (m4). The sweep runs in Nucleus (:7700, loopback for these
// routes); the core reads the shared store and proxies only what needs the scheduler.
// Core routes (127.0.0.1:7710)
GET  /api/nightscope/hits?appId=&limit=   -> [ hit ]        // canary hits first, newest first
GET  /api/nightscope/runs?appId=&limit=   -> [ run ]
GET  /api/nightscope/status               -> { sources, apps:[{appId,app,lastRun?,due}], intervalHours }
                                             // relayed from Nucleus; 502 when it is down
POST /api/nightscope/run    { appId }     -> RunResult (synchronous; 502 when Nucleus is down)
GET  /api/nightscope/settings             -> settings view (the webhook URL and source tokens are
                                             never returned; has* + fromEnv flags only)
PUT  /api/nightscope/settings { webhookURL?, clearWebhook?, ignoreRepos?, watchRepos?,
                               sources?, intervalHours?, githubToken?, clearGitHubToken?,
                               braveKey?, clearBraveKey? }
                                             // an empty credential/webhook keeps the stored value;
                                             // clear* removes it; a new webhook must be http(s);
                                             // intervalHours >= 1; watch/ignore repos owner/name
POST /api/nightscope/trial                -> settings view (starts one 14-day local trial per install)
POST /api/nightscope/test-webhook         -> { ok, webhookHost } (409: no webhook configured)
POST /api/nightscope/open-in-lineup { hitId } -> { suspect:{root?,url?} }
                                             // GitHub hit: shallow clone into
                                             // ~/.local/share/sentinel/nightscope/clones/<owner>__<repo>,
                                             // refreshed if present; other sources answer their url
// Nucleus routes — loopback only
POST /nightscope/run    { appId }  -> RunResult
GET  /nightscope/status            -> { sources, apps, intervalHours }
// hit = { id, appId, source:"github|github-repos|itunes|web", kind:"canary|lookalike", canary?, url, title?,
//         repo?, path?, snippet?, score?, firstSeen, lastSeen }
// github-repos: GitHub's REST code search does not index every public repo, so this source finds
//   candidates with repository search (app name in name/description) plus forks of
//   the settings watchRepos list or SENTINEL_NIGHTSCOPE_WATCH_REPOS (owner/repo,...), downloads
//   each default-branch tarball (max 10 repos, 25 MB, 30 s) and scans text files <= 512 KB in
//   memory for every canary. Its URLs share the github form
//   https://github.com/<repo>/blob/HEAD/<path>, so both dedupe.
// run = { id, appId, started, finished, status:"ok|partial|error|skipped", error?, newHits,
//         totalHits, sources:[{name, enabled, reason?, hits, error?}] }
// RunResult = run + { app, hits:[hit], notified, notifyError? }
// settings view = { webhookHost, hasWebhook, ignoreRepos[], watchRepos[], ownListings[],
//                   sources[], intervalHours, hasGitHubToken, hasBraveKey, githubTokenFromEnv,
//                   braveKeyFromEnv, entitled, trialActive, trialAvailable, trialEndsAt?,
//                   trialDays, trialDaysLeft }
// A hit is unique per (app, source, url, canary): a repo that keeps a mark is bumped, not
// re-alerted, and the webhook is posted only for hits a run added. Discord gets {content, embeds},
// Slack {text}, chosen from the URL host. Sweeps run every `intervalHours` (default 6), one app at
// a time; the scheduler checks every 5 minutes.
// Credentials: githubToken and braveKey are stored together in a 0600
//   nightscope-secrets.json beside the SQLite store (SENTINEL_NIGHTSCOPE_SECRETS
//   overrides the path), never in the DB or a response. Env remains the headless
//   fallback: SENTINEL_GITHUB_TOKEN or GITHUB_TOKEN, SENTINEL_BRAVE_KEY.
// Scheduler: the desktop app starts and supervises a sibling sentinel-nucleus on
//   loopback; SENTINEL_NUCLEUS_URL points at a remote one and disables autostart.
//   `sentinel-vantage core` does not autostart.
// Trial: one 14-day local trial per install; both Run now and the scheduler
//   accept it in place of an Overclock licence. POST /api/nightscope/trial.
// Defaults: github, github-repos, itunes. Web is opt-in because Brave needs a
//   paid key; a new install never starts a paid source by itself.
// Env: SENTINEL_NIGHTSCOPE_WATCH_REPOS is the first-run fallback for the stored
//      watch list; SENTINEL_NUCLEUS_URL defaults to http://127.0.0.1:7700.
// CLI: sentinel-vantage nightscope run --app <id|name>  prints RunResult JSON
```

```jsonc
// Carbon — hardening with a measured before/after (m5). Every number the screen shows is
// aggregated from the per-run JSON logs under docs/results/carbon/ (SENTINEL_CARBON_RESULTS
// overrides), so reruns accumulate and the table survives a restart. Only V=2 logs count;
// v1 files are read past (a v2 harness run must rewrite the directory).
GET  /api/carbon/results        -> { dir, rows:[row], runs:[run], logs, errors, warning? }
POST /api/carbon/run { kind:"go"|"js", target?, pkg?, runs?, model?, consent? }
                                -> the same shape plus `added`, the logs this batch wrote
                                // One batch at a time: a second request while one is running
                                // answers 409. runs is clamped to 1..20 (absent = builder default).
                                // kind "go": `go build -trimpath` and `garble -literals -tiny build`
                                //   for pkg, which must match ^\./[A-Za-z0-9_./-]+$ and contain no
                                //   ".." (target is the package path when pkg is absent; both
                                //   variants run every run). kind "js": rebuilds the Tradequote
                                //   pricing bundle plain and obfuscated, asks a model to
                                //   reconstruct computeQuote, and runs the answer against 50
                                //   vectors. A cloud model needs consent:true AND the install's
                                //   consentPreview (same predicate as Lineup: 409 errNoConsent); a
                                //   local one needs neither. Whatever the batch measured is stored
                                //   even when the batch also errored, then the error is reported.
// row = { kind:"go"|"js", target, metric, model?, plainTool?, hardenedTool?, plain, hardened,
//         plainN, hardenedN, n, unit, better:"lower"|"higher", plainMin, plainMax,
//         hardenedMin, hardenedMax, maxTokens?, plainCapped?, hardenedCapped?, baselineExcluded? }
//   one row per (kind,target,model,tool versions,metric): the mean over every stored run of the
//   group; a row exists only when both variants have at least one counted run. Runs measured
//   with a different model or build-tool version are a separate group, never averaged together.
//   better is the direction that favours the defender. Go rows: binary size (MB), source names
//   recovered %, string literals recovered %, build time (s); baselineExcluded is the count of
//   names+strings a dependencies-only build already contains, shown as a methodology line, not
//   a recovered count (nm symbols is gone: the plain build is stripped too).
//   JS rows: reconstruction success %, vectors passed (of 50), tokens in, tokens out, rebuild
//   time (s). maxTokens is the budget; plainCapped/hardenedCapped count runs that hit it, and
//   a capped side's tokens out is a LOWER BOUND, rendered "≥" (and summarised as
//   "k of n runs hit the MaxTokens cap").
// run = { kind, target, variant:"plain"|"hardened", n, started, finished, seconds, tool, error? }
//   newest first, capped at 50 in the route; a run with an error measured nothing, is stored,
//   and is counted in `errors` but never moves a row.
// Log file name: <started UTC 20060102T150405Z>-<kind>-<target>-<variant>-<n>.json
// CLI: sentinel-vantage carbon go [--pkg ./cmd/sentinel-perimeter] [--runs N] [--target name]
//      sentinel-vantage carbon js [--runs 5] [--model name] [--consent]  (same provider and
//      consent predicate as the route; --consent plus consentPreview for a cloud model)
//      sentinel-vantage carbon summary [--json]
//
// Carbon v2 — the selected app: scan → per-project hardening plan → implement with your agent →
// verify → measured before/after. Long work is one job per app, held in memory: a second start
// while one runs is 409 { error, job }, and everything else polls GET /api/carbon/job.
POST /api/carbon/scan    { appId, consent? }   -> 202 job   // steps detect, read, plan, build, measure.
                                             // Writes the plan (save) and the "before" measurement at plan.commit,
                                             // or the working tree when the folder is not a git repo.
                                             // 409 no folder. Provider and consent are the Tripwire predicate: a
                                             // cloud model needs consent:true AND the install's consentPreview; a
                                             // local one needs neither. Without it the scan still runs (202) on
                                             // the templates and plan.aiError says why. A model failure is a
                                             // template plan, never a failed route.
POST /api/carbon/measure { appId }             -> 202 job   // measures the working tree now; 404 no plan, 409 no folder
POST /api/carbon/verify  { appId, ids? }       -> 202 job   // gates A-C for those item ids (the whole plan when ids is
                                             // absent), stores the verdicts, moves each item's status
                                             // (closed→verified, broke_app→broke_app, still_open→still_open,
                                             // cannot_verify leaves it), and stores the after measurement when
                                             // the hardened build produced one. 404 no plan or an id not in it, 409 no folder
GET  /api/carbon/job?appId=                    -> job | 404
GET  /api/carbon/plan?appId=                   -> plan | 404 before the first scan
GET  /api/carbon/measurements?appId=           -> [ measurement ] oldest first, [] when none
GET  /api/carbon/verify?appId=                 -> VerifyResult | 404
// job = { appId, kind:"scan"|"measure"|"verify", state:"running"|"done"|"error",
//         steps:[{step,detail,at}], started, finished?, error? }
// plan = { appId, commit?, profile, crownJewels[], items[], rejected[], read[], sentBytes,
//          origin:"ai"|"template"|"agent", model?, agent?:"claude|codex|opencode",
//          aiError?, aiDetail?, summary, created }
//          AIError is one plain sentence chosen by cause; AIDetail is the raw cause, shown only in a disclosure.
//          origin "agent" = the user's coding agent submitted it through submit_hardening_plan (MCP).
// item = { id:"C-...", title, why, protects, strength, risk, riskNote, evidence:[{file,line,note}], files[], steps[],
//          verify[], status:"planned|verified|broke_app|skipped|still_open", detail? }
// {GET /api/carbon/results, POST /api/carbon/run} above are unchanged: they are the lab benchmark on Sentinel's own code.
```

```jsonc
// Vantage — the attack simulation. The bounds are the feature: loopback and private
// targets only, read-only requests (GET/HEAD/OPTIONS/TRACE, plus one read-only
// GraphQL introspection POST in deep mode), ≤80 standard / ≤220 deep requests, and a
// finding exists only when a probe's own response proves it. The target URL is
// normalized once at the start of a run, and every agent uses that value. A public target needs
// both SENTINEL_VANTAGE_ALLOW_REMOTE=1 in the core's environment and consent:true;
// deep:true needs consent:true too, even for a local target. intrusive:true needs
// deep:true and consent:true and is the only mode that writes (see below).
// Model use follows Dragnet's one predicate: a local model needs nothing, a cloud one
// needs this request's consent and the install's consentPreview; the model writes only
// the plan, and receives ids, titles and locations, never evidence.
POST /api/vantage/run    { appId, ai?, consent?, deep?, intrusive? } -> 202 vantageStatus
                                             (id is a run token; 400: deep without consent, or
                                             intrusive without deep+consent; 409: three runs live)
GET  /api/vantage/run?id=                     -> vantageStatus          (404 unknown; a stored
                                                 numeric id reads back after a restart)
GET  /api/vantage/runs?appId=&limit=          -> [ vantageRun ]         (limit default 20)
POST /api/vantage/fix/preview { appId, runId } -> { fixes:[vantageFix] } (409: app has no folder, or
                                             the run belongs to another app)
POST /api/vantage/fix/apply   { appId, runId, branch? } -> vantageFixResult
                                             (409: no folder, no automatic fix, or a patch no
                                             longer matches; branch: committed on
                                             sentinel/fix-vantage, from: the branch left behind)
// vantageStatus = { id, appId, status:"running|done|error", steps:[step], report?, error?, warning?,
//                  storedId? }  // warning: the run finished but its report could not be stored
// step   = { agent:"recon|surface|probe|static|exploit|judge|done", title, detail, at, findings }
// report = { target, kind:"url|folder|url+folder", mode:"standard|deep|intrusive", started, finished,
//            duration, requests, steps[], findings[], score, summary, model?, notes? }
// finding = { id:"V-001", severity:"critical|high|medium|low",
//   category:"headers|cookies|tls|cors|injection|redirect|traversal|exposure|disclosure|
//             methods|rate_limit|authz|csrf|ssrf|jwt|host_header|graphql|mass_assignment|
//             stored_xss|login|client_secret|logic_in_client|sourcemap|endpoint_map|
//             prompt_leak|debug_artifact",
//   title, evidence, impact, fix, location:{url?,file?,line?,param?},
//   confidence:"confirmed|likely", cwe?, autofix, originId? }
//   originId is Dragnet's id for a static finding bridged into the report, which is how
//   the fix route hands it back to Dragnet.Suggest.
// score = 100 − 30·critical − 18·high − 8·medium − 3·low, floored at 0 (higher is better).
// vantageRun = { id, appId, target, kind, created, score, findings }
// vantageFix = { id:"FX-001", title, kind, summary, findingIds[], path, files[], diff }
// vantageFixResult = { applied, files[], branch?, from?, fixes[] }
// A batch is all-or-nothing: every patch is replayed on a temporary copy first, the
// original→final text becomes one diff, and the same applier Dragnet uses writes it once.
// Deep mode (deep:true) adds: forced browsing of 28 paths an SPA fallback is told apart
// from; object enumeration at id±1 where a record carries sensitive fields; an SSRF
// callback on a loopback listener (proof is the server connecting back); boolean SQL
// injection on stable pages; Host / X-Forwarded-Host reflection; CRLF in a parameter;
// JWT alg:none and a short list of common HMAC secrets; GraphQL introspection; and
// token-less POST forms while a cookie is set. It writes nothing to the target.
// Intrusive mode (intrusive:true) is the one that writes, under its own consent:
// mass assignment (extra role/isAdmin fields against a POST form or a documented
// create), stored XSS (a harmless <svg/onload=vantage-…> marker read back through
// an HTML GET), and a login rate-limit probe (five wrong credentials, never a real
// password, never user enumeration). A write happens only where a DELETE route was
// proven first (OPTIONS allows DELETE, or the OpenAPI document says so); every record
// carries a vantage- marker and is deleted again, and a refused DELETE is reported
// with the URL that remains. A create answer with no id of its own is reported, never
// guessed at: only an exact "id"/"<singular>Id" on the target's own origin is emptied.
// At most two records per run. Budget: 320 requests.
// Finding lifetime (migration 0012). A report is a snapshot; vantage_findings is the
// lifetime. Fingerprint = SHA-256(category | title | normalized surface), where the
// surface drops a loopback port, a line number, query values, a trailing slash and
// host case — so the same weakness keeps one row across runs.
GET  /api/vantage/findings?appId=&status=     -> [ vantageFinding ]   (400 unknown status;
                                                 status open = open + acknowledged)
PATCH /api/vantage/findings/{id} { appId, status } -> vantageFinding  (status one of
                                                 open|acknowledged|fixed|false_positive;
                                                 400 bad status, 404 other app or no row)
// vantageStatus also carries diff? = { new, open, fixed, reopened } once the run ends.
// Each finding in a report carries fingerprint and status once reconciled.
// vantageFinding = { id, appId, fingerprint, severity, category, title, evidence, location,
//   surface:"url|file", depth:0|1|2, confidence, autofix, status, firstSeen, lastSeen,
//   firstRun, lastRun, resolved?, reopened? }
// A run only retires what it could have observed: surface must match, and the finding's
// depth (0 standard, 1 deep, 2 intrusive) must be at or below the run's mode. Depth is
// stamped by the stage that produced the finding, not by its category (the boolean-SQL
// probe is deep and reports CatInjection). A false positive is never overturned by a
// scan; an acknowledged row is retired once a run proves the weakness gone. A reopened
// row keeps its resolved time.
// Session (migration-free; values live in the OS keyring, or a 0600 file when
// this machine has no usable keyring). The vault holds the credential the
// simulation sends, and NO route ever returns a value: GET answers hasAuth and
// the header, never the secret.
GET    /api/vantage/auth                        -> { available, backend:"keyring|file", entries[]? , reason? }
GET    /api/vantage/auth/{appId}                -> { hasAuth, slots:[{appId,slot,header,created,updatedAt}], backend? }
PUT    /api/vantage/auth/{appId} { slot:"cookie|bearer", header?, value } -> vantageAuthMeta
                                                (400: slot/header mismatch, unknown slot, bad id;
                                                 503: no vault on this machine; empty value = delete)
DELETE /api/vantage/auth/{appId}[?slot=]        -> 204 (404: nothing stored)
// Posture — the one answer, built from what the features already recorded. It
// reads the store and never probes, so it is safe on page load.
GET /api/posture                    -> [ postSnapshot ]   (every app)
GET /api/posture/{appId}            -> postSnapshot
GET /api/posture/{appId}/timeline?limit= -> [ postEvent ]  (limit default 30, max 200)
// postSnapshot = { appId, appName, exposure, defense, inputs, pressure?, taken }
//   exposure: the last Red Team run's own score, less the source leaks Dragnet
//     found (critical 18, high 10, medium 4, low 1). nil when nothing measured:
//     "not measured" and "perfect" are different answers.
//   defense: 100 less what a gateway let through unchecked (1 point per 10, capped
//     at 30). nil when no gateway traffic, canary hit or clone exists yet.
//   One number would have to weigh exposure against defense, and the weight would
//   be a guess; two numbers, each citing its inputs, is the answer a person acts on.
//   inputs is the arithmetic: attack, openFindings, leaks, canaries, canariesSeen,
//   clones, gatewayEvents, gatewayBlocked.
// postEvent = { at, kind:"attack|leak|clone|canary|gateway|witness", detail, bad?, good? }
// Browser discovery (opt-in): POST /api/vantage/run gains browser:true, and the
// CLI gains --browser. The target is loaded in headless Chromium, the same-origin
// requests its own code makes are added to the endpoint map the probe and deep
// stages test, and links only the rendered page shows are recorded. Bounded at
// 25 s and 40 requests; no browser, or a page that never loads, is a note on the
// report, never a failed run. SENTINEL_CHROMIUM overrides the binary.
// Ownership (migration 0013). A public address must prove it is the operator's
// before a run touches it: SENTINEL_VANTAGE_ALLOW_REMOTE=1 says this install may
// test remote targets at all, and the token says this operator owns this one.
// Loopback and private addresses need no proof: reaching them already means
// being on that machine or network.
POST /api/vantage/ownership/{appId}          -> ownershipView  (mints the token if none; idempotent)
GET  /api/vantage/ownership/{appId}          -> ownershipView  (verifies; never mints)
// ownershipView = { appId, token?, filePath, fileBody?, dnsName?, dnsValue?, verified, reason?, needsProof }
// The proof is read at GET /.well-known/sentinel-vantage.txt (the token on a line
// of its own) or a TXT record at _sentinel-vantage.<host>. A redirect or a
// substring of a longer word is not a proof. A run against a public app with no
// proof is a 403 that names the token and both places to publish it.
// The report is a file the operator can send: one self-contained HTML document,
// no script, no external asset, so it survives a mail attachment and opens on a
// machine that has never heard of Sentinel. Everything from the target is
// escaped; the evidence is quoted as it came back.
GET /api/vantage/report?appId=&runId=  -> text/html (attachment; filename vantage-<app>-<date>.html)
                                         404: unknown run, or a run still going
// Verify after fix: one route that re-runs the checks and answers whether a fix
// holds. It runs as deep as the deepest finding it is checking, is read-only,
// and needs a live URL (a fixed source folder proves nothing until it is served).
POST /api/vantage/verify { appId, fingerprints?, consent? } -> verifyResult
                                                (409: no open finding / app has no URL;
                                                 400: a fingerprint this app never proved, or a
                                                 public target without consent; 404: unknown app)
// verifyResult = { runId, target, mode, requests, duration, summary,
//                  verdicts:[{ fingerprint, title, verdict:"closed|still_open|error", detail? }] }
// Each verdict is also stored on the finding row (verdict + verifiedAt), so the
// screen can mark a fix proven and the history keeps when it was proven. A
// verification of nothing closed says so; it never answers "closed" for a
// finding the run could not have produced.
// A run reads the app's stored credential automatically; a refused credential
// (401/403 on the target root) sets report.sessionRejected and adds a note, so
// the report never implies it tested an authenticated app it could not enter.
// Deleting an app drops its credentials. SENTINEL_VAULT_DIR overrides where the
// vault and its index live (tests use it; the default is next to the database).
// CLI: sentinel-vantage vantage run --app <id|name> [--ai] [--consent] [--deep] [--intrusive] [--json]
//      sentinel-vantage vantage run --app <id|name> --fix-all [--branch]
//      sentinel-vantage vantage run --app <id|name> --fail-on <none|low|medium|high|critical>
//        [--baseline <file>] [--write-baseline <file>] [--sarif <file|->]
// Exit codes for the CLI: 0 nothing at or above the threshold, 1 something is, 2 usage or
// runtime failure. --fail-on none (default) never judges. A baseline is keyed on the
// fingerprint, so a rerun on another port or after a line moved is still accepted.
// --write-baseline records the run and exits 0. --sarif writes SARIF 2.1.0 with the
// fingerprint as a partialFingerprint and "baseline":"accepted" on accepted results.
```

```jsonc
// Sentinel MCP (stdio) — `sentinel-vantage mcp`. Register once in Claude Code:
//   claude mcp add sentinel -- sentinel-vantage mcp
// JSON-RPC 2.0 over stdin/stdout, one message per line. Stdout carries protocol only;
// diagnostics go to stderr. Reads use the same store and routes as the screens. scan
// stores a report exactly as the Dragnet screen does. apply_fix is the only tool that
// changes a folder: it does so only with "dryRun": false, only under a --write folder.
// Tools (each answers structuredContent and a JSON text copy, both redacted):
//   status        { appId? }                  -> { apps[], posture } or { app, posture }
//   scan          { appId, live? }            -> { dragnet:{exposure,structural,findings}, redteam?:{runId,status,score,findings} }
//                 ai is always false: no source leaves the machine. live:true with a URL runs
//                 a Red Team attack and waits up to 300 s.
//   list_findings { appId, source?:"all|dragnet|redteam", minSeverity? } -> { appId, findings:[row] }
//                 row = { key, source, severity, category, title, location, autofix }
//   get_fix_plan  { appId, maxItems? (default 10, cap 25) } -> sentinel.fixplan/v1 plan
//                 each item's status is open | applied | verified | needs_human
//                 An additive `hardening` array carries Carbon's stored plan items (C-...) for the app: the same
//                 items GET /api/carbon/plan returns, `[]` when it was never scanned. They are not findings: they
//                 take no priority, are never scored or counted in Exposure, and are not cut by maxItems.
//   add_app       { name, root?, url?, kind? } -> { app, created }
//                 root must be an absolute existing folder. kind defaults to desktop for a folder and
//                 web for a url (the store's own default). An app already on the same root is returned
//                 with created:false, not duplicated. Stores the app only; changes no file.
//   protect       { appId, upstream } -> { itemId:"P-perimeter", kind:"wire_gateway", diff, files, diffHash, selfCheck, run }
//                 a preview of sentinel/perimeter.yaml that fronts upstream (http or https with a host).
//                 selfCheck = { loads, upstream, mazePinned, vouchGate } from LoadConfig on the generated
//                 bytes. run = "sentinel-perimeter serve -config sentinel/perimeter.yaml" (the agent runs it).
//                 Changes nothing. An existing sentinel/perimeter.yaml with other content is no_autofix.
//                 protect writes coverage_per_hour: 600 (bare installs stay 0).
//   submit_hardening_plan { appId, agent?, model?, plan:{summary,items[],crownJewels[],rejected[]} }  (write)
//                 the analysis prompt's deliverable. Validates with the same gates as POST /api/carbon/scan:
//                 catalog ids only, stack match, evidence file exists inside the folder (path escape dropped)
//                 with line in range, at most six items, catalog strength/risk overwrite and order,
//                 crown jewels merged with the finder (dedupe by file+name, cap 20). Stores the plan with
//                 origin "agent" and starts the measure job (the same body as POST /api/carbon/measure;
//                 a job already running is skipped and said so in next).
//                 -> { accepted:true, items:[{id,title}], problems:[string], measuring, next }
//                 A plan with no surviving item -> isError invalid_input listing the problems, nothing stored.
//                 At most 10 submissions per session (budget_spent). Changes no file.
//   measure       { appId } -> { numbers:[{name,value,unit?,source,at}], missing:[string] }
//                 only stored or live-read values: dragnet.exposure, dragnet.structural and dragnet.findings (last scan, at =
//                 its time), redteam.score and redteam.findings (last run), tripwire.canaries, fixes.applied,
//                 fixes.verified, fixes.needs_human (the ledger), and perimeter.* from the gateway's
//                 /sessions (one gateway for all apps, live). A source with nothing stored is named in
//                 missing (for example "dragnet: never scanned", "perimeter: not running"), never a number.
//   preview_fix   { appId, itemId, upstream? }  -> { itemId, kind, diff, files, diffHash, selfCheck, followups? }
//                 upstream is required for P-perimeter (bad_request without it).
//                 selfCheck = { closed, findingsBefore, findingsAfter } from a scan of a scratch
//                 copy of the folder, or { error }. D-, H-build and T-canaries items. Changes nothing.
//                 A move_to_server fix (logic in client code) skips the scratch scan: selfCheck is
//                 { partial:true, followups:n } and followups[] lists the call sites to switch by hand.
//   harden_build  { appId }  -> { itemId:"H-build", kind, diff, files, diffHash, selfCheck }
//                 the Vite config at the root: sourcemap off, console and debugger dropped from the
//                 production bundle. selfCheck = { closed } from a scratch copy. Changes nothing.
//   plant_canaries { appId } -> { itemId:"T-canaries", kind, diff, files, diffHash, selfCheck }
//                 stores the app's Tripwire canary set if it has none (an existing set is kept), then
//                 previews planting it. selfCheck = { closed, marksDecoded, marks } from a copy.
//                 apply_fix with the diffHash writes it; the marks never reach the audit file.
//   apply_fix     { appId, itemId, diffHash, upstream? (P-perimeter), dryRun?=true, branch?=true }  (write)
//                 dry run -> { applied:false, dryRun:true, diffHash, files }
//                 applied -> { applied:true, branch?, from?, files, next, note? }  next is "verify_fix",
//                 or "git switch <branch> (or merge it), then verify_fix" when branch:true
//                 branch:true commits on sentinel/fix-<finding id> and leaves the folder on its
//                 branch: check it out or merge it before verify_fix. branch:false writes in place.
//                 Refusals, in this order: not_found, no_folder, read_only (no --write root),
//                 needs_human, no_autofix, stale_diff (hash recomputed here), already_applied,
//                 conflict (git or patch refused the write).
//   verify_fix    { appId, itemId, upstream? (P-perimeter) } -> { itemId, verdict: closed|still_open, detail, verifyCount, status }
//                 P-perimeter: closed when sentinel/perimeter.yaml loads and fronts that upstream; else still_open.
//                 D-: a fresh Dragnet scan. R-: the live verification (app needs a URL: no_url).
//                 A D- item that was never in a scan and never applied is not_found.
//                 verdict pending_checkout { branch, detail, status }: the fix branch is not in HEAD yet; no verdict recorded.
//                 verdict cannot_verify { detail, verifyCount, status }: a logic item whose root has no client entry (index.html with a module script), so reachability cannot be proven; never closed, no verdict recorded.
//                 C-: gates A-C for one Carbon hardening item (no plan is a conflict, an id not in it is not_found).
//                 Verdict mapping: closed -> closed, still_open -> still_open, cannot_verify -> cannot_verify, and
//                 broke_app -> still_open with a detail starting "BROKE THE APP:" so the agent reverts that commit.
// Ledger: migration 0015 table mcp_fix_ledger, UNIQUE (app_id, item_id, diff_hash). One diff is
// applied to one item once. Verdicts are counted on the newest row. needs_human is two
// still_open verdicts in a row, or two different diffs applied to one item.
// Audit: every call appends one JSON line {ts,tool,appId,itemId,diffHash,dryRun,ok,error} to
// $SENTINEL_MCP_AUDIT or ~/.local/share/sentinel/mcp-audit.jsonl (directory 0700, file 0600).
// No diffs, file bodies or values are written.
// Resources: sentinel://apps (JSON list of apps), sentinel://audit (last 50 lines of
// $SENTINEL_MCP_AUDIT or ~/.local/share/sentinel/mcp-audit.jsonl; "" when absent).
// Errors: a tool failure is a result with isError:true and structuredContent
//   { error: not_found|invalid_input|conflict|unreachable|internal|budget_spent|no_folder|
//     read_only|needs_human|stale_diff|already_applied|no_autofix|no_url, message }.
//   bad_request (protect, add_app, P-perimeter without a valid upstream or root) is also returned.
//   Protocol errors: -32700 parse, -32601 unknown method, -32602 bad params or unknown tool.
// Budget per session: 200 tool calls, 20 real writes (a call with "dryRun": false).
// Item ids are stable across scans of the same tree:
//   D-<12 hex>  Dragnet item: SHA-256 of category|file+url|evidence, first 12 hex chars.
//   R-<12 hex>  Red Team item: the first 12 hex chars of the finding's fingerprint.
//   H-build     the hardened Vite build (harden_build); T-canaries the Tripwire plant (plant_canaries);
//   P-perimeter the Perimeter gateway config (protect, which needs upstream on every call that names it).
// fixplan/v1 is extended additively. Patch.shape gains (for Dragnet categories):
//   move_secret_server_side (secret), disable_sourcemaps (sourcemap), strip_debug
//   (debug_artifact), move_logic_server_side (logic_in_client, prompt_leak),
//   wire_gateway (endpoint_map). Red Team shapes: config_change (headers|cookies|cors|
//   tls|methods), add_authz_check (authz), parameterize_query (injection),
//   encode_output (stored_xss), refactor (anything else).
// Risk is always { level:"unknown", breakingChange:false }: the change risk is not
// measured. Verification is always { tool:"verify_fix", expected:"closed" }.
```

```go
// internal/adversary — the engine behind the Vantage section
type Target struct{ Kind, URL, Root string } // Kind is the app's "web"|"desktop"; URL and Root may both be set
type Options struct {
    AllowRemote bool
    AI          ai.Client // writes the plan only
    Model       string
    OnStep      func(Step) // the live transcript
    MaxRequests int        // 0 = DefaultMaxRequests (80), or DeepMaxRequests (220) when Deep
    Deep        bool       // active exploitation checks; see the contract above
    Intrusive   bool       // controlled writes (implies Deep); see the contract above
}
func CheckTarget(ctx context.Context, t Target, allowRemote bool) error // scope guard: loopback/private
func Run(ctx context.Context, t Target, opts Options) (Report, error)
func Suggest(root string, rep Report) ([]Fix, error)      // folder only; empty for a URL-only report
func ApplyAll(root string, fixes []Fix, branch bool) (FixResult, error)
// Agents are stages with fixed probes, not free-running models: recon maps pages,
// scripts, robots and routes; surface reads headers, cookies, TLS, CORS, methods,
// well-known paths and error bodies; probe exercises discovered parameters for
// reflected markup, SQL errors, open redirects and traversal; static bridges
// Dragnet; judge writes the plan. Every request is counted against MaxRequests.
```

```go
// internal/ai
type Provider struct{ Name, BaseURL, Model, APIKey string; Local bool }
type Client interface {
    Chat(ctx context.Context, msgs []Message, opts ChatOpts) (Reply, error) // opts: JSONSchema, Images, MaxTokens
}
func Redact(s string) (string, []Redaction) // secrets, emails, keys → placeholders
```

```jsonc
// Dragnet finding
{ "id": "F-012", "severity": "critical|high|medium|low",
  "category": "secret|logic_in_client|sourcemap|endpoint_map|prompt_leak|debug_artifact",
  "location": { "url": "...", "file": "...", "line": 42 },
  "evidence": "short excerpt (redacted)", "why": "what a copier gets",
  "fix": "concrete step", "autofix": true }
// fix.kind: sourcemap|secret_env|secret_proxy|debug_strip|move_to_server|build_harden. build_harden
// is HardenBuild (harden_build), not Suggest. secret_proxy moves a client-side provider key
// behind server/sentinel-proxy-<provider>.mjs; anything it refuses falls back to secret_env.
// move_to_server moves a client module's exported functions behind server/sentinel-logic-<slug>.mjs
// (127.0.0.1, allowlisted names, 64 KiB body) and writes a typed <base>.remote shim beside it.
// Helpers with no business rules stay in the browser: they are copied verbatim into the shim, synchronous.
// move_to_server is never offered for a module that uses browser-only APIs (localStorage, window, document, ...).
// A fix may carry followups[] ("<file>:<line> imports {...} from '<spec>' ..."): the call sites the
// caller must switch to the shim by hand; Sentinel never rewrites them. verify_fix on a logic finding
// is proven by the code, not a re-scan: closed when no non-type import chain from a client entry
// reaches the module and its numeric constants are gone from dist/.
```

```jsonc
// Perimeter admin API — :7701, loopback only (Vantage reaches it via the core proxy above)
GET  /healthz                    -> 200 "ok"
GET  /events                     -> SSE (see Perimeter event below)
GET  /sessions                   -> { absorbed, blocked, tarpit_seconds, sessions:[ session ] }
POST /sessions/{id}/reset[?scope=ip] -> 204 (404: unknown/expired session; 400: unknown scope);
//   clears level, signals, records and window. scope=ip also clears the session's address
//   state (its record set, cookie-less counters and record pin). Without a scope the session
//   alone is cleared; if its address is still pinned the answer is 200 {"ipPinned":true}.
GET  /api/materials/export       -> 403 unless snt_vouch carries a valid token (the VouchPath);
                                 # every other path passes untouched. Configured by vouch_pub.
GET  /config                     -> config
PUT  /config { thresholds?, ladder? } -> config
GET  /reputation                 -> { remembered, entries:[ reputationEntry ] }
POST /allow { ip? | ipHash?, hours? } -> { ipHash, until }  (400: neither given)
//   Un-flags an address in memory. The core's POST /api/perimeter/allow also clears the
//   durable rows, so a cleared address stays cleared after a restart.
// reputationEntry = { session, ipHash, ua, level, risk, records, signals, lastSeen,
//   decayed }  // level is what was recorded; decayed is what applies today
// session = { id, first_seen, last_seen, requests, records, risk, level, reason, latency_ms, ua,
//             history, features,
//             signals:["budget"|"ip_budget"|"cookieless_flood"|"automation"|"webdriver"|"no_js"|"decoy"|"shield:<rule>"|"vouch_quota"|"coverage"|"reputation"|"bulk"],
//             tls }  // tls is the handshake fingerprint: what the client's TLS stack said, not its UA.
// "bulk" = half the per-session record budget read without a single asset: a
//   deterministic floor under the model, unaffected by a beacon or a browser UA.
// "coverage" is on by default (600 records/hour across heavy readers) so a
//   catalogue copy is bounded across sessions and addresses, not only within one.
// "reputation" = this client was judged before; a new session starts at the decayed level
//   instead of 0. Same session keeps its level; same address AND user agent is at least 2;
//   same address alone is exactly 1; silence forgives one level per decay_hours.
// records = distinct data records received (canonical JSON hashes); "budget" = session record
//           budget crossed, "ip_budget" = the address's daily record budget is spent,
//           "coverage" = a heavy reader's page was withheld by the rolling-hour coverage budget
// absorbed = requests absorbed by Maze/tarpit; blocked = shield refusals since start (cumulative)
// tarpit_seconds = total time tarpitted requests were actually held (to 0.1 s; a cancelled hold counts once)

// Perimeter beacon — served by Perimeter itself, never proxied, never scored
GET  /__snt/b.js                 -> JS: POST /__snt/b { webdriver, headlessUA, outerZero, cdp, n }
POST /__snt/b   { webdriver, headlessUA, outerZero, cdp, n } -> 204
//   The script is no-store and served at a fixed path; Perimeter mints n for the requesting
//   cookie's session at serve time (HMAC(secret, sessionID|unix-minute), valid for 30
//   minutes). A cached HTML page therefore still asks for and receives a fresh nonce. A
//   missing, forged or stale nonce makes the whole answer count for nothing: the session is
//   not proven, so its model exemption is not granted (curl must at least fetch our script
//   and echo the nonce it carries).
//   webdriver  = navigator.webdriver === true
//   headlessUA = /HeadlessChrome/i tests navigator.userAgent
//   outerZero  = window.outerWidth === 0 && window.outerHeight === 0
//   cdp        = the Runtime.enable console-preview side effect (error .stack getter); NOT a
//                reliable headful-CDP tell (Chromium ≥ M137 and patched drivers return false)
// Any true records the session's "automation" signal and sets headless_hints = 1; webdriver
// also keeps its own "webdriver" signal.
```

```yaml
# perimeter.yaml — the shield and budget blocks (both optional; defaults apply)
# maze_bundle: "" → newest verifying bundle in ~/.local/share/sentinel/maze (PERIMETER_APP picks the app), else honest notices only; never the stub.
# a leading ~/ in maze_bundle, vouch_pub, tripwire.ledger expands to the home dir
trusted_proxies: []              # CIDRs of proxies whose X-Forwarded-For is believed; when the
                                 #   peer is trusted, the client is the rightmost untrusted hop
shield:
  enabled: true
  limits: [{ path: "/api/materials", param: "pageSize", max: 24 }]  # per-param numeric cap (UI never asks more)
  max_body_bytes: 65536          # 64 KiB; larger bodies are refused (413)
  writes_per_minute: 20          # POST/PUT/PATCH/DELETE per session (3x that per address)
# The verified-client tier (T6). A token is "vch1.<payload>.<sig>", Ed25519 over "vch1.<payload>"
# only, with an "exp" claim; it is set as the snt_vouch cookie. Only the export
# endpoint below requires it — every other path, the rest of /api included, is untouched.
# An absent public key disables the gate (logged) rather than locking users out.
vouch_pub: ~/.local/share/sentinel/vouch.pub.pem   # PERIMETER_VOUCH_PUB overrides it
vouch_exports_per_token: 2       # exports one verified token session may make per 15 min; then 429

budget:
  cookieless_per_10m: 30         # cookie-less page/API requests one IP may make per 10 min
  cookieless_data_per_10m: 5     # cookie-less DATA responses per IP per 10 min (decided on the
                                 #   response: JSON counts whatever the request claimed); past it: 429
  records_per_session: 300       # distinct data records one session may receive (L2; 2x → L3)
  records_per_ip_day: 800        # distinct records across an IP's sessions per rolling 24 h;
                                 #   the page that would cross it is withheld and the address is
                                 #   pinned L3 for data ("ip_budget") until the window clears
  heavy_reader_records: 50       # distinct records a session needs before it is a heavy reader (0 = 50)
  coverage_per_hour: 0           # 0 = off. Records all heavy readers together may receive per rolling
                                 #   hour; past it a heavy reader's page with a new record is withheld ("coverage")

# HTTPS in front of a real site. Empty tls_listen keeps plain HTTP (loopback, or
# behind an existing TLS terminator). With a certificate the gateway serves HTTPS
# itself and sets the session cookie Secure; the HTTP listener stays up too, so a
# deploy can move over without a hard cutover.
# One instance, several sites: the Host header picks the upstream, a wildcard
# ("*.example.com") covers a family, and an unlisted host reaches upstream.
sites:
  - { host: "example.com", upstream: "http://127.0.0.1:8080" }

tls_listen: ~                    # PERIMETER_TLS_LISTEN, e.g. ":443"
tls_cert: ~                      # PERIMETER_TLS_CERT
tls_key: ~                       # PERIMETER_TLS_KEY

# Recognition and retention. The cookie secret is PERIMETER_SECRET when set, else the contents
# of ~/.local/share/sentinel/perimeter.key (created 0600 on first run; PERIMETER_SECRET_FILE
# overrides the path). Without a stable secret every restart re-keys every visitor.
retention:
  days: 30                       # raw client address lifetime in the session store; 0 = forever
                                 # PERIMETER_RETENTION_DAYS overrides. The keyed hash (ip_hash)
                                 # stays, so recognition survives the address going away.
reputation:
  max_age_hours: 168             # how long a judged client is remembered (PERIMETER_REPUTATION_HOURS)
  decay_hours: 24                # one level forgiven per this much quiet time
# Session rows persist to the shared store (migration 0024), keyed by ip_hash: the ledger keeps
# only the hash, never the address, so retention never rewrites a chained line.

# Tripwire's watermark ledger. Every session's JSON record key order (record objects of >= 6
# keys only), and every decoy row's 8-character [A-Z2-7] mark, is appended to this JSONL file
# once per session; `tripwire decode` reads it to tie pasted text, a HAR or a folder back to the
# session that received it. The core does not read this file, so a YAML-only override must also
# be exported as PERIMETER_TRIPWIRE_LEDGER or the core keeps decoding the default path.
tripwire:
  ledger: ~/.local/share/sentinel/tripwire-ledger.jsonl   # PERIMETER_TRIPWIRE_LEDGER overrides it

# A record is one element of a proxied data response's record array: the largest array among the
# value's fields, descended through nested objects up to three levels (Tradequote's
# {"items":[…]} and envelopes that nest it), or a lone top-level object (a detail endpoint).
# NDJSON is counted line by line; a text/plain body starting with "[" or "{" counts too; a UTF-8
# BOM is ignored. Counting is by canonical hash, so pages, queries, methods, cookie rotation and
# Range requests buy nothing (Range/If-Range are stripped from non-asset requests).
# Paths are normalized (case, "//", ".", "..", ";params", trailing "/") for Shield matching,
# asset detection and RouteTemplate only; the upstream receives the original path.
# At level 3, and from a pinned address, every non-HTML, non-asset 200 is withheld (oversized
# bodies included): documents, assets, the beacon, robots/llms/AGENTS and /api/healthz-style
# health paths still work.
```

```jsonc
// Perimeter event — SSE GET :7701/events (and relayed by the core at /api/perimeter/events)
// attack = the shield refused a request; Reason is "<rule>: <detail>" and Path is the request path.
{ "ts": "...", "session": "s_ab12", "kind": "request|score|ladder|decoy_hit|canary_served|tarpit|attack",
  "path": "/api/materials", "risk": 0.87, "level": 2, "reason": "34 routes/min, no assets loaded" }
```

```jsonc
// Witness bundle — <app>.witness.json
{ "v": 1, "subject": { "kind": "folder|url", "name": "tradequote",
    "files": [{ "path": "...", "sha256": "..." }], "screenshots": [{ "name": "...", "sha256": "..." }] },
  "digestAlg": "sha256-v2", // omitted on pre-v2 bundles
  "canaries": ["<function canary>", "<sku canary>"],
  "canaryChecks": [{ "value": "...", "file": "src/x.ts", "line": 12, "found": true }],
  "notes": ["..."], // what the walk left out: caps, unreadable paths
  "created": "...", "digest": "sha256-v2 over v, digestAlg, created, subject, canaries, canaryChecks and notes",
  // The v2 digest covers the date and the claims; the original rule (empty digestAlg) covered only subject+canaries.
  "tsa": { "url": "https://freetsa.org/tsr", "token": "base64", "genTime": "...", "anchor": "freetsa-embedded|system-roots" },
  // tsa.url is FreeTSA, DigiCert (http://timestamp.digicert.com) or Sectigo (http://timestamp.sectigo.com):
  // the first authority that grants a token is recorded; SENTINEL_TSA_URLS overrides the list.
  // A FreeTSA token verifies against the embedded root; any other against the OS trust store. Both offline.
  // genTime is a stored copy; verification compares it with the token's own time.
  "rekor": { "uuid": "...", "logIndex": 0, "logID": "...", "integratedTime": 0,
             "body": "base64", "publicKey": "PEM", "inclusionProof": {} } }
// A witness view adds contentDigest (files only, for grouping), canaryChecks,
// legacy, digestAlg, tsaGenTime (token time), rekorUuid/rekorIndex and warnings.
```

```jsonc
// Maze decoy bundle — maze.bundle.json (signed)
{ "v": 1, "app": "tradequote", "rotation": "2026-12-06",
  "files": { "AGENTS.md": "...", "llms.txt": "...", "robots.txt": "..." },
  "decoys": [{ "route": "/api/_v7/ledger-alias", "kind": "endpoint|page|row", "body": "...", "canary": "resolveTenantLedgerAliasV7" }],
  "signature": "ed25519 base64" }
```

```jsonc
// Evidence pack — "who copied us" (m6). Additive: no older route changes shape.
// Built from Tripwire's marks, Perimeter's ledger and a Witness bundle, then
// signed, so the zip verifies on a machine that has never run Sentinel.
POST /api/witness/evidence { appId, suspect:{ root? | url? | text? }, bundleId? }
                             -> { id, manifest, verify, warnings? } (201; exactly one suspect field)
GET  /api/witness/evidence/list?appId= -> [ { id, file, app, appId, created, sessions, hits, chainOk, signed } ]
GET  /api/witness/evidence?id=         -> application/zip (404 unknown or a path in the id)
POST /api/witness/evidence/verify { id } -> { ok, items, chain, sig, witness, version, app, created, sessions, problems? }
// ok requires witness: a pack that cites no verified Witness bundle can be
// internally consistent, but it cannot show that the marks predate the copy.
// manifest = { v, created, app:{id,name,kind,url,root}, suspect, canaries[],
//   decoded:{hits[],sessions[],candidates[],skipped?},
//   sessions:[{ session, evidence[], firstSeen?, ip?, ua?, requests?, level?, risk?,
//               signals?, ledger?, fromStore }],
//   chain:{ lines, chained, legacy, ok, firstHash, lastHash, problems? },
//   witness?:{ digest, created, tsa, rekor },
//   items:[{ name, kind, sha256 }], signer:{ algorithm:"ed25519", publicKey, signature },
//   digest, warnings?, limitations[], summary }
// A session is named only when a mark or a key order in the suspect's own bytes
// ties it to that session; candidates are included but marked as candidates.
// `fromStore` says whether the address came from the durable session row or from
// the ledger line alone. An address is a network, not a person: the pack's
// limitations say so, and no field claims more. Packs live in
// ~/.local/share/sentinel/evidence (SENTINEL_EVIDENCE overrides), mode 0600.
//
// Ledger lines gained fields — ip_hash (the address itself is never written, so
// retention never has to rewrite a chained line), ua, path, status, body_sha, records, prev,
// and a "served" line type recording one data response's final bytes. `prev` is
// the SHA-256 of the previous line, so an edited or removed line breaks the
// chain; older lines without it are reported as "legacy", never as intact.
// Perimeter now persists sessions and decoy/canary events to the shared store
// (migration 0023); the live map is still the only thing used to score.
//
// CLI: sentinel-vantage witness verify <file> [--self] [--root DIR | --url URL] [--offline]
//        --self checks bundle integrity, the timestamp and the log proof with no folder.
//      sentinel-vantage witness evidence --app <id|name> (--root DIR | --url URL | --text FILE)
//        [--out pack.zip] [--json]
//      sentinel-vantage witness pack <file.zip>     verify a pack with no store and no network
```

