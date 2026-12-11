# 12 — Apply with my agent, in every section (+ Maze rebuild)

Branch: worked in place on `main` (lead). Research: `local://maze-research-{runtime,ui,agent,market}.md` (session artifacts; summarised below).

## Goal
Every section that changes the user's code gets the same flow and the same button:
**Check → Plan → Apply (with my agent, or Sentinel) → Verify → Result.**
Sections: Dragnet (`D-*`), Tripwire (`T-canaries`), Carbon (`C-*`, `analyze`), Maze (`M-honest`, `M-trap`), Perimeter (`P-perimeter`), plus `H-build`.
Nightscope, Lineup and Witness get no agent (they write no code).
A global **"Protect everything with my agent"** on Posture launches one session with every pending item.

Sentinel always keeps: signing keys and signing, decoy text generation + lint, publishing, measuring and verifying. The agent proposes and writes in the repo only.

## Decisions (settled with the user)
- One launcher contract; the old `/api/dragnet/agent/launch` is removed (clean cutover, no alias). **Shared-contract change: tell the teammate.**
- Decoy copy: "only sessions Perimeter flagged — by what they did, or by an address that misbehaved before". The level ≥1 behaviour stays; the copy becomes true.
- Plain language in the UI (feature names unchanged): "Honest files" → "What agents read"; "Decoys" → "Traps for flagged sessions"; "Sign/Approve" → "Publish"; "rotation" → "published on <date>"; no "gate", "bundle", "pubkey", "stale" in user copy (technical details behind a disclosure).

## Contract A — launcher (owner: LaunchCore)
`POST /api/agent/launch`
```json
{ "appId": 3, "items": ["D-ab12", "M-honest", "C-sourcemaps", "P-perimeter"], "analyze": false,
  "agent": "claude", "model": "", "dryRun": false }
```
- Exactly one of `items` (non-empty, deduped) or `analyze:true`. Else 400 `choose items or analyze`.
- Routing by id: `D-*` stored Dragnet finding; `T-canaries`, `M-honest`, `M-trap`, `H-build` Fortify protections plan; `C-*` Carbon stored plan; `P-perimeter` → `handoff.BuildPerimeterPrompt`. Unknown id → 400 `unknown item <id>`; known prefix but not in its plan → 404 with a plain sentence.
- One section → that section's existing prompt (single finding keeps `BuildPrompt`, many findings `BuildBatchPrompt`, protections `BuildProtectionPrompt`, hardening `BuildHardeningPrompt`). Several sections → `handoff.BuildCombinedPrompt` (shared header + rules once, then "## Part N — <Section>" per section, Sentinel verify step per part, one final report).
- `analyze:true` → `writeAnalysisHandoff` unchanged (read-only MCP session).
- Response (unchanged shape + `sections`): `{launched, agent, model?, dir?, terminal?, prompt? (dryRun), count, sections: ["dragnet","maze",…]}`.

`GET /api/agent/pending?appId=` → `{ "items": [ {"id","section","title","status"} ] }`, `section` ∈ `dragnet|tripwire|carbon|maze|perimeter|build`. Pending = open Dragnet findings, Fortify protections not `closed`, Carbon plan items not applied/passed, `P-perimeter` unless the app is connected and the last self-test passed. Order: perimeter, dragnet, carbon, tripwire, maze, build.

`handoff.BuildPerimeterPrompt(in handoff.PerimeterPromptInput) string` with `PerimeterPromptInput{AppID int64; AppName, Folder, Upstream, PublicURL string}` lives in `internal/handoff/perimeter.go` (owner: PerimeterAgent). The prompt tells the agent to call MCP `get_fix_plan` / `preview_fix P-perimeter` / `apply_fix` / `verify_fix P-perimeter`, never to touch keys or tokens, and to list the human steps (deploy) it cannot do.

## Contract B — shared UI launcher (owner: LaunchUi)
- `api.agentLaunch(appId, { items?: string[]; analyze?: boolean; agent; model?; dryRun? })` → `AgentLaunchResult` (+ `sections?: string[]`). `api.agentPending(appId)` → `{items: PendingItem[]}`. Remove `agentLaunchMany`, `agentLaunchProtections`, `carbonAgentLaunch`; migrate every caller.
- `components/agent/AgentLaunch.tsx`: the Carbon split button (agent + model picker, remembered choice, dry-run "Show the prompt", launched/failed note) generalised to `{appId, items | analyze, label, onLaunched}`. `components/carbon/AgentLaunch.tsx` and `components/AgentLaunchButton.tsx` are deleted; every screen uses the shared one.
- `components/agent/SectionFlow.tsx`: the stepper `Check · Plan · Apply · Verify · Result` with `{current, done[]}` — used by Maze (new) and Perimeter's agent card; Carbon/Dragnet may adopt it only if trivial.

## Contract C — Maze (owners: MazeBackend, MazeUi)
`GET /api/maze/status?appId=` (and read-only MCP tool `maze_status` with the same JSON):
```json
{ "perimeter": {"connected": true, "publicUrl": "…", "servingSignedAt": "…", "match": true},
  "published": {"signedAt": "2026-12-09T14:03:00Z", "ageDays": 0, "honest": 3, "traps": 3} | null,
  "repo": {"checked": true, "leaks": [{"file":"…","line":12,"what":"trap route /api/…"}], "sentinelIgnored": true},
  "served": [{"path":"/agents.md","status":200,"ok":true}, …],
  "results": {"honestReads": 4, "trapsServed": 2, "flaggedSessions": 1, "since": "…"} }
```
Backend fixes (MazeBackend):
1. `internal/maze/decoy.go` drafting: same policy as Carbon scan (12000 tokens, retry once at 24000 on `*ai.TruncatedError`, once after 2s on transient errors); template fallback reports a plain sentence + raw detail, never the `ai-unavailable` rule name to the user.
2. Perimeter reloads a re-published bundle without restart: poll the discovered bundle file (mtime/size, ~5s), verify signature before swapping, keep the old one on failure, log it; `/status` reports the new signature. Files: `internal/perimeter/maze.go`, `cmd/sentinel-perimeter/main.go` (never `cmd/sentinel-perimeter/attribution.go`).
3. Honest files from one generator (`HonestFilesForApp`, the Fortify one) everywhere; canonical home = the app's public/protected URL, never the private upstream.
4. Licence/contact: normalise `©`→`(c)`, smart quotes/dashes → ASCII at save; anything still non-ASCII → 422 with a plain sentence; gate problems reach the UI as plain sentences.
5. `signedAt` is the real signing time; "published N days ago" replaces "stale".
6. `/api/maze/stats` reads the app's Perimeter target (or is removed if `/api/maze/status.results` supersedes it — then delete it and its callers).

UI (MazeUi): `screens/Maze.tsx` rebuilt on the Carbon skeleton with `SectionFlow`:
1. **Check** — status from `/api/maze/status`; if Perimeter is not connected, the first thing shown is one card "Put Perimeter in front" with `AgentLaunch items=["P-perimeter"]` + "Open Perimeter".
2. **Plan** — "Your terms" (licence + contact, prefilled with real defaults, saved inline) and one list: "What agents read" (agents.md, llms.txt, robots.txt) and "Traps for flagged sessions" (full route, kind in words), file viewer on click.
3. **Apply** — primary `AgentLaunch items=["M-honest","M-trap"]` ("Add to my app with my agent"); secondary "Publish to Perimeter" (draft → lint → sign in one action). Sticky footer like Carbon.
4. **Verify** — served checks + repo-leak check from status (verdigris passed, ember only for leaks/attacks).
5. **Result** — honest reads, traps served, flagged sessions (real numbers from Perimeter), link to Live → Perimeter outcomes.
App name visible in the hero. Technical details (signature, key, lint rules) in a disclosure.

## Contract D — Perimeter agent (owner: PerimeterAgent)
- `internal/handoff/perimeter.go` (Contract A signature) + tests.
- `verify_fix P-perimeter` and Fortify verify for `P-perimeter`: connected target + Sentinel self-test through it (reuse `perimeter_selftest.go`), verdict `closed` only when the self-test passes and finds no bypass.
- UI: `components/perimeter/PerimeterSetup.tsx` (Live → Perimeter) and the "Put Perimeter in front" card in `components/fortify/ProtectionsPanel.tsx` get `AgentLaunch items=["P-perimeter"]` next to the existing manual steps.

## Global (owner: LaunchUi)
Posture screen: one panel "Protect everything with my agent": `api.agentPending` grouped by section, checkboxes (all checked), `AgentLaunch items=[checked]`. Empty → "Nothing pending".

## Rules for every builder
- Never touch `demo/*`, `docs/results/*`, `scripts/tripwire-bench/*`, `internal/tripwire/*`, `cmd/sentinel-perimeter/attribution.go`, `internal/adversary`, `vantage*.go`, `Vantage.tsx`. No git state changes.
- `TMPDIR=/dev/shm/sentinel-tmp`; unset `SENTINEL_AI_*` when running tests.
- Maze content rules: nothing destructive, nothing hidden from the accessibility tree, no hidden Unicode, canaries only in SQLite.
- UI: border-only panels (sticky footer keeps `bg-void`), gold primary, ember only for attacks/leaks, verdigris for passed; reuse existing ui components.
- Known unrelated failures: `TestMCPMoveLogicPreviewApplyVerify`, `TestMCPMoveLogicCannotVerifyWithoutEntry` (Tripwire agent deleted a demo file). `TestJSScoreContained` is skipped.

## Notes
- Global "Protect everything" moved from Posture to the Apps screen (per-app "Protect with my agent" dialog): Posture is shown only in Vantage mode (`App.tsx` `vantageGroups`), so it was invisible in Sentinel.
- Maze AI drafting was cut at `"{"` because the schema asked for JSON inside a JSON string; the model now returns `fields`/`text` and Sentinel builds the body. Live: 7 AI decoys on Tradequote routes.
- Review (one pass, reviewer agent; Sonnet not selectable) → one fix wave: pending checks the gateway live, combined prompt owns the branch, self-test probes leave no evidence, decoy-only and per-session counters persisted, partial repo scans reported as partial, no symlink follow, no private canonical URL, raw draft error in the disclosure, no agent button without a folder.
- Paused for a reboot, then resumed. The fix wave finished and the pass test is green: `go build`, `go vet`, Go tests for maze/perimeter/protect/handoff/carbon/sentinel-perimeter, and `cmd/sentinel-vantage` apart from the two known `TestMCPMoveLogic*` failures. `tsc` and `npm run build` pass. Checked on screen: the Apps "Protect with my agent" dialog with 8 items across 5 sections, and the Maze screen.
- Lineup is getting an agent too, owned by the Lineup session: `L-<caseId>` through `POST /api/agent/launch` and `handoff.BuildLineupPrompt`.
