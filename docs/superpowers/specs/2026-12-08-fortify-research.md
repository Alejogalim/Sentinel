# Fortify phase 2 — Protections plan: research (read-only)

Scope: Dragnet stack detection, fix pipeline, Tripwire, Maze, Carbon/Witness, store, frontend, risks.
All paths relative to repo root. No edits made.

---

## 1. What a Dragnet scan knows about the app

**There is no `Stack` / `Framework` field on `Report`.** The whole shape is:

- `internal/dragnet/finding.go:138-155` — `type Report struct { Target, Kind ("url"|"folder"), Score, Exposure, ExposureOpen, Structural, Model, Findings, ScannedAt, Files, Bytes, Duration, Notes []string, Coverage }`. `Notes` is a free-text `[]string` (`finding.go:153`, comment "detected stack, skipped assets, AI consent").
- `Finding` (`finding.go:73-99`) has category/severity/location/evidence/why/fix/autofix/rule/class/confidence/accepted/fp. No stack.

### Stack detection that exists
`internal/dragnet/scan.go:730-758`, called once in the folder walk:

```go
// internal/dragnet/preview.go:61
out.notes = append(out.notes, "stack: "+detectStack(abs))
```
```go
// internal/dragnet/scan.go:731-758
func detectStack(root string) string {
	if exists(filepath.Join(root, "go.mod")) { found = append(found, "Go") }
	if exists(filepath.Join(root, "package.json")) {
		pkg, _ := os.ReadFile(.../package.json)   // substring match only
		case strings.Contains(s, `"next"`):    "Next.js"
		case strings.Contains(s, `"vite"`):    "Vite"
		case strings.Contains(s, `"react"`):   "React"
		... else "Node"
	}
	if exists(requirements.txt|pyproject.toml) { "Python" }
	return "unknown" // when nothing matched
}
```
Limits: substring match on raw `package.json` (a `"react"` anywhere, incl. a comment or a script), single winner via `switch` (Next wins over Vite wins over React), no version, no Electron/Tauri/Wails here, no `public/` dir, no server entry, no scripts, no deploy hints. URL scans never compute it (only `readFolder` calls it, `preview.go:61`).

**Desktop shell** is detected but *not* stored on the Report: `internal/dragnet/desktop.go:25-36` `detectDesktop` → `DesktopKind` (`electron`|`tauri`|`wails`) from `wails.json`, `src-tauri/tauri.conf.json`, or `package.json` deps containing `electron`; consumed only by the walk (`preview.go:155`) for `desktopShipped` classing (`desktop.go:58-73`).

### package.json scripts
Only used by build verification, never surfaced: `internal/dragnet/verifybuild.go:272-324` `buildSteps` reads `scripts.build`, allow-lists it (`verifybuild.go:45`: `vite build|tsc -b && vite build|…|next build|nuxt build|svelte-kit build|astro build|webpack|rollup -c`), refuses `; | ` $(curl wget rm  sh -c` (`:49`), else infers from deps (`:53-61` `buildFrameworks`: `@sveltejs/kit,nuxt,next,astro,vite,webpack,rollup`). This is the only framework table in the package.

### Public / static web root
Nothing detects the app's real web root. Only two path heuristics:
- `internal/dragnet/sensitive_files.go:63` `sensPublicDir = {"public","static","www","wwwroot"}` — raises severity of a committed `.env`/service-account file, nothing else.
- `internal/dragnet/prompts_more.go:144-163` `promptFileApplies` — a prompt file counts as shipped when a segment is `public` or `src`.

For a Vite/React app the served root is `public/` → copied to `dist/`; `dist/,build/,out/` are skipped by the walk (`scan.go:658-673 shouldSkipDir`), so files the fix writes into `public/` do not appear as build output.

### Server entry
Not detected. The only `http.NewServeMux()` discovery in the repo is Tripwire's own (`internal/tripwire/inspect.go:286-300`, `muxCandidates`) and `fix_proxy.go:18` `serverSegments = {server,api,backend,functions,cmd,internal,scripts}`. Nothing for Express/Next route dirs, and no "where is the server started" answer.

### Deploy hints
None. No `vercel.json`, `netlify.toml`, `fly.toml`, `Dockerfile`, `wrangler.toml`, `Caddyfile` anywhere in `internal/dragnet`. Closest: `internal/dragnet/shipping.go:101` `hasPair(dirs,"netlify","functions")` → `ClassServer`, and probe paths in `probes.go:25-54` (`/.env`, `/.git/HEAD`, `/backup.zip`, …).

### AI pass
`internal/dragnet/scan.go:51-72` `Options{AI ai.Client; Local; Consent; MaxAIChunks; HTTP; Collect}`; `Options.AI` is `scan.go:54`. `triageText` `scan.go:513-551` → `Triage` `internal/dragnet/triage.go:155` with `ai.ChatOpts{JSONSchema: triageSchema}`. Bounded to `maxTriageFiles = 3`, `maxTriageBytes = 32<<10` (`preview.go:15-18`) and only files holding a `CatLogic`/`CatPrompt` finding (`preview.go:391-419 triagePlan`). Triage returns *findings only* — no stack inference, no JSON field for framework. `ProviderFromEnv` `scan.go:553`; `Configured` `scan.go:566`.

**Conclusion for phase 2:** a Protections planner has to build its own `AppProfile` (framework, web root, server entry, scripts, deploy target). Detection material already in the repo: `detectStack`, `detectDesktop`, `buildSteps`/`buildFrameworks`, `classifyPath` (`shipping.go:71-108`), `htmlFolders`/`clientEntries` (`imports.go:184-207`, `:218`), `distFolders` (`fix_logic.go:627`), `inspectApp` vocab in tripwire (`inspect.go:39-63`, has `apiBase`, `entryFile`, `muxFile`, routes).

---

## 2. Fix pipeline: finding → fix → apply → agent → MCP

### Fix unit
`internal/dragnet/fix.go:20-30`:
```go
type Fix struct { FindingID, Title, Kind, Path, Diff string; Files []string; Followups []string }
```
Kinds: `sourcemap`, `secret_env` (`fix.go:34-36`), `secret_proxy` (`fix_proxy.go:14`), `debug_strip`, `move_to_server` (`fix_logic.go:18`), `build_harden` (`fix_harden.go:15`).

`Suggest(root, rep)` `fix.go:49-107`: **folder scans only** (`if rep.Kind != "folder" … return nil`, `:50`); switches on `f.Category` (`:69-91`): sourcemap→`suggestSourcemap` (fallback `suggestConfigSourcemap` `fix_harden.go:125`), secret→`suggestSecretProxy` (fallback `suggestSecretEnv`), debug→`suggestDebugStrip`, logic→`suggestMoveLogic`; prompt/endpoints get nothing. Diffs are built *against the state the previous fix would leave* (`:46-48`), dedup by `kind\x00path\x00diff` (`:98`).

Writers: `Apply` `fix.go:115-202` (parse diff, match every hunk first, second pass writes; refuses `.env*` `:261`, absolute/`..`/symlink escapes `fixFile` `:234`; creates new files `:1236`); `ApplyOnBranch` `branch.go:28` (fresh `sentinel/fix-<findingid>` branch, refuses dirty `:36`, detaches refused `:44`); patch builder `Edit`/`BuildPatch` `fix.go:901-927` (this is what Tripwire and Perimeter reuse).

### Fix plan (contract)
`internal/fixplan/fixplan.go`: `Schema = "sentinel.fixplan/v1"` (`:15`, "Additions are allowed; removals bump the version" `:16`), `Plan` (`:19`), `Item` (`:28-44`: `ItemID, Source, FindingIDs, Fingerprint, Title, Severity, Category, Confidence, Locations, RootCause, Patch, Verification, Risk, Priority, Status`), `Patch{Shape, Kind, Autofix, Instructions, TouchesFiles}` (`:49-55`), `Verification{Tool:"verify_fix", Expected:"closed"}` (`:58-61`, `:285`), `Risk{Level:"unknown"}` (`:71`).
- `FromDragnet(rep, fixes)` `:163-200` — one item per finding, `ItemID = "D-"+fingerprint` (`:147`), `Source:"dragnet"`.
- `FromRedTeam` `:203-223` — `"R-"+fp[:12]`, `Source:"redteam"`.
- `Build` `:235-268` — sort severity → autofix → id, **truncates to maxItems (default 10, cap 25)** `:96-99`, assigns `Priority` and `Status:"open"`.
- Shapes enum `:83-94` — the v1 contract set; nothing for protections.

MCP's plan is assembled in `cmd/sentinel-vantage/mcp_tools.go:625-680` (`FromDragnet` + `FromRedTeam` only) and statuses are filled from the ledger (`:667-674`).

### Apply-all
`internal/dragnet/applyall.go`: `ApplyAllAutofix(root, branch, ds)` `:92-137` — loops ≤20 rounds (`:12` `maxFixRounds`): `ScanFolder` → `Suggest` → `actionable(rep,ds)` (`:144-155`, drops accepted/structural/`!Autofix`) → `applyNext` (`:230-269`) → `Apply` → optional `commitFix` (`:290-301`, `git add -- <files>`, message `sentinel: <title>`). Branch mode: one branch `sentinel/fix-all-<UTC>` (`:277`), deleted again if nothing applied (`:127-135`); dirty files skipped with reason (`:238-245`). `PlanAllAutofix` `:161-192` is the read-only twin (`Blocked` list).
Route: `cmd/sentinel-vantage/dragnet_applyall.go:16-87` (`POST /api/dragnet/fix/apply-all`, body `{appId, branch?}`); rescans and `SaveReport` before answering (`:53-62`); response `{applied[], skipped[], remaining, mode, modeReason?, branch?, from?, score, exposure}`.

### Perimeter/Harden/Canaries as "items" (the closest precedent to a protection)
There is already a family of *non-finding* item ids, but it lives only in the MCP layer:
```go
// cmd/sentinel-vantage/mcp_write.go:676-678
itemHardenBuild = "H-build"; itemCanaries = "T-canaries"; itemPerimeter = "P-perimeter"
```
- `resolvedItem` `mcp_write.go:685-694` `{Kind, Diff, Files, Followups, SelfCheck func, Apply func(branch)}`.
- `resolveItem` `:697-710` switch on prefix/id → `resolveDragnet` (`:712`), `resolveHarden` (`:745`), `resolveCanaries` (`:784`), `resolvePerimeter` (`:869`).
- `preview()` `:150-176` returns `{itemId, kind, diff, files, diffHash, selfCheck}`;
- `apply_fix` `:227-294`: dryRun default true, hash recomputed from the current tree (`:268`), ledger dedupe (`:270-281`), branch default true (`:238`), writes via `item.Apply`.
- `verify_fix` `:319-408`: branch-not-in-HEAD guard (`:336-349`), then a prefix switch (`:350-362`) → `verifyDragnet|verifyRedTeam|verifyHarden|verifyCanaries|verifyPerimeter` (`:957`/`:1003`), records verdict `:392`.
- `itemState` `:1039-1063` (`closed`→verified, 2×`still_open` or 2 hashes→needs_human).
- Audit id allow-list `:1115`: `^(?:[DR]-[0-9a-f]{12}|H-build|T-canaries|P-perimeter)$`.

**None of H-build / T-canaries / P-perimeter appear in `get_fix_plan` or apply-all.** They are only reachable by dedicated tools: `harden_build` (`mcp_tools.go`/`mcp_write.go:64`), `plant_canaries` (`mcp_write.go:70-75`), `protect` (`mcp_tools.go:168-173`). So today *plan* ≠ *fixable items*.

### Agent handoff
- Route `cmd/sentinel-vantage/agent_handoff.go:22-140`: `GET /api/agents` (`:23`, `handoff.FindTerminal` + `handoff.Agents`), `POST /api/dragnet/agent/launch` (`:31`, exactly one of `findingId|findingIds|all`, `KnownAgent`, `ValidModel`, app must have a real folder `:72-84`, loads open findings via `storedFindings` `:144-159`, builds prompt `:111-120`, `handoff.Launch`).
- Prompts are **Dragnet-only** and typed to `dragnet.Finding`: `internal/handoff/prompt.go:23 BuildPrompt(PromptInput{Finding dragnet.Finding})`, `:111 BuildBatchPrompt(BatchPromptInput{Findings []dragnet.Finding})`, `CapBatch` max 40 (`:84,98`). Rules: work only in the folder, make a `sentinel/agent-<itemid>` branch (`:53`) or `sentinel/agent-<appId>-<UTC>` for a batch (`:116`), smallest change, no test edits, `verify_fix` with `appId`+`itemId` (≤3 tries) (`:57-58`), `dismiss_finding` for false positives (`:61`), secrets section requires rotation (`:176-189`).
- Launch `internal/handoff/launch.go:54-137`: private dir `$XDG_CACHE_HOME/sentinel/handoff/<UTC>-<hex>` 0700, `prompt.md` 0700-file, `mcp.json`, `run.sh` 0700; `agentCommand` `:78-125` for `claude|codex|opencode`; **MCP server is started with `mcp --write <folder>`** (`mcpArgs` `:128-130`) — that is the only reason `apply_fix` can write.

### MCP surface
`cmd/sentinel-vantage/mcp.go:21-28` `mcpInstructions`; server `:54-70` (`mcp.Server{Name:"sentinel", Tools: env.allTools(), Resources: env.resources()}`).
Tools: read — `status, scan, list_findings, get_fix_plan` (`mcp_tools.go:127-155`); write — `preview_fix, apply_fix, verify_fix, harden_build, plant_canaries, dismiss_finding` (`mcp_write.go:41-85`); setup — `add_app, protect, measure` (`mcp_tools.go:159-186`). `allTools` `mcp_write.go:89-92`. Budgets `internal/mcp/server.go:50` (MaxCalls 200, MaxWrites 20, `:57-62`); `Tool{Name, Description, InputSchema, Write, Call}` `server.go:22-28`.

### What adding a non-scored `protection` item kind costs
1. **Item source.** `fixplan.Item` needs a third constructor (`FromProtections([]Protection) []Item`) with `Source:"protection"` and an id scheme (`X-tripwire`, `X-honest-files`, `X-robots-trap`). Shapes: add e.g. `shape_protection_file` / `shape_protection_middleware` to `fixplan.go:83` (additive, allowed by `:16`).
2. **Cap/order.** `fixplan.Build` (`:235-268`) sorts by `SeverityRank` (empty severity → 4, last) and **truncates** at 10/25 — a protections plan either needs its own `Build` (unscored, no truncation, `Priority` from its own order) or `Severity:"medium"` placeholders (bad: they'd read as scored). Recommend a separate `Plan.Kind`/`Items` section, or `Status:"protection"` + a `Scored bool` field.
3. **Diff generation.** Reuse `dragnet.Edit`/`BuildPatch` (`fix.go:901-927`) + `Apply`/`ApplyOnBranch`, so the reviewer sees exact bytes and `refuseEnvFile`/`fixFile` guards apply. `Fix.FindingID` is the only "who am I" field → give protections a synthetic `FindingID` (e.g. `X-honest-files`) or add `Fix.ItemID`.
4. **Apply-all.** `actionable()` filters on `f.Autofix` and `ApplyAllAutofix` re-derives fixes from `Suggest` every round (`applyall.go:110-118`) — protections are not findings, so they will never appear. Either (a) a second pass in `ApplyAllAutofix` that applies protection fixes once (not re-derived), or (b) a new `ApplyAllProtections`, or (c) generalize `FixPlan.Fixes` with an `Item string` field. `AppliedFix.FindingID` (`applyall.go:30-34`) and the route response (`dragnet_applyall.go:71-78`) must carry the new id; the frontend type is `{findingId,title,path}[]` (`api.ts:247-263`).
5. **Handoff.** New prompt builder (`handoff/prompt.go` `BuildProtectionPrompt`) since `PromptInput.Finding` is `dragnet.Finding`; or generalize to an item interface. The route must accept a `protection`/`itemIds` scope (`agent_handoff.go:32-54`), and `storedFindings` is finding-only (`:144-159`). Rules text differs materially: "create this file", "do not commit the bundle/key", "the trap path must stay unlinked", "run verify_fix with itemId X-…".
6. **MCP.** `resolveItem` (`mcp_write.go:697`) + `verify_fix` switch (`:350-362`) + `auditItemRe` (`:1115`) + `get_fix_plan` (`mcp_tools.go:625`) must learn the ids; otherwise `apply_fix` answers `no_autofix` and the audit silently blanks the id.
7. **Ledger.** Works unchanged for any `item_id` string: `mcp_fix_ledger` (`0015_mcp_ledger.sql:15`, UNIQUE `(app_id,item_id,diff_hash)`), `RecordApply`/`LedgerFor`/`RecordVerdict` (`internal/store/mcp_ledger.go:29,43,84`), `itemState`.
8. **Frontend.** `FixPlan`/`ApplyAllResult` types (`api.ts:234,247`), `AutoFixDialog` list rendering keys on `findingId` (`AutoFixDialog.tsx:84-89,169`), `NextStep` counts `autofixable` from findings (`Dragnet.tsx:69`, `NextStep.tsx:32`).

---

## 3. Tripwire

Package: `internal/tripwire/` (`doc.go` states the invariant "Canaries … live in the store, never in this repository").

### Generation
`tripwire.go:16-36` `Canary{Value,Kind,Where,Created}`; `Generate(app,n)` → `generateFrom` (`:171-196`) cycling `canaryKinds = {function,field,endpoint,sku}` (`:168`); `DefaultCount = 6` (`:156`).
Names are derived from the app's own vocabulary: `inspect.go:20-35` `vocab{lang,root,name,slug,words,prefixes,routes,apiBase,entryFile,fields,helper,muxFile,…}`; `inspectApp` `:39-63` walks ≤400 files/512 KB (`:236-250`) collecting identifiers (`goFuncRe`/`tsDeclRe` `:207-213`), routes (`goRouteRe`, `tsRouteRe`), SKU prefixes (`skuPrefixRe`), the mux file and the TS entry (`layout()` `:320-353` → `src/lib/<slug>-telemetry.ts` + `src/main.tsx`, or `<dir>/tripwire_decoys.go`). Randomness: `rng.go:16-27` PCG seeded from `crypto/rand` ("canary values must not be predictable from the app name alone").

### Storage
Table `canaries` — `0001_init.sql:51-57` (`app_id, value UNIQUE, kind, created`), `0005` adds `location`, `0006` adds `retired`.
API `internal/store/canaries.go`: `SaveCanaries` `:26-46` (retire old set, insert new, one tx), `EnsureCanaries` `:52-…` (check-and-replace in one tx), `ListCanaries` `:87`, `ListCanariesForDecode` `:93` (retired included), `AllCanaryValues` `:137`. Wrapper: `tripwire.List/ListForDecode/SaveCanaries/Ensure` (`tripwire.go:39,49,77,144`), `Values` `:131`, `ForMaze` `:85-110` (endpoint, function, sku order).
Ledger path: `LedgerPath()` `:120-128` = `$PERIMETER_TRIPWIRE_LEDGER` or `~/.local/share/sentinel/tripwire-ledger.jsonl`.

### Preview / apply — yes, it commits canaries into the user's repo files
`patch.go`:
- `Preview(app,cans)` `:47` → `buildFix` `:85-120` → `planTS` `:143-172` or `planGo` `:253-279` → `dragnet.BuildPatch`.
- **TS**: creates `src/lib/<slug>-telemetry.ts` (exported const/function names = canaries, a `…MarksV1` string table, a `globalThis` registry so DCE keeps it — `tsModule` `:208-249`) **and prepends `import './lib/…'` to `src/main.tsx`** (`:167-171`).
- **Go**: creates `tripwire_decoys.go` (struct fields = field canaries, handler named after a function canary, `Marks []string` with sku/endpoint values — `goModule` `:295-360`, gofmt'd `:355`) **and registers `mux.HandleFunc("<endpoint canary>", <handler>)` before `return mux`** in the app's own mux function (`insertBeforeMuxReturn` `:380-411`; route from `routeOf` `:283-288`).
- So every planted value is written into tracked source files. `Apply`/`ApplyOnBranch` `:57/:70` reuse `dragnet.Apply`/`ApplyOnBranch` (hunk-exact, branch mode = `sentinel/fix-tripwire`). `ErrPlanted`/`ErrStale`/`ErrNoSource` `:28-36`.
- `DiffHash` `:40-43` = SHA-256 of the diff (shared with the MCP path).

Routes `cmd/sentinel-vantage/core.go`: `GET /api/tripwire/canaries` `:1299`, `POST /api/tripwire/generate` `:1317` (no-op unless `regenerate:true`, `:1320-1331`), `POST /api/tripwire/patch/preview` `:1350` → `{diff,files,hash}`, `POST /api/tripwire/patch/apply` `:1377` (rebuilds the patch, refuses a hash mismatch `:1398-1401`, `branch` → `ApplyOnBranch`), `POST /api/tripwire/decode` `:1428` (text only; path is CLI-only `:1435-1437`). `tripwireApp` local helper `:1261-1290`.
Screen: `screens/Tripwire.tsx:182` component, `loadPreview` `:285-295`, `apply(branch)` `:316-345`; 409 mapping `:40-70`.

### Nightscope
`internal/nightscope/nightscope.go:120-140` — searches `tripwire.Values(ListForDecode(...))` (retired included) across sources. `sources.go:96-129` `GitHub.Search` → `searchOne` `:131` does `GET /search/code?q="<canary>"` and drops repos in `Ignore` (`:150-155`); `GitHubRepos` `:552`; `iTunes` lookalikes `KindLookalike` `:389`; `Web` `:453`. Default ignore is only this repo: `config.go:15 DefaultIgnoreRepos = "Alejogalim/sentinel"`. Routes `core.go:1706-1767`; `POST /api/nightscope/run` proxies to Nucleus `/nightscope/run` (`:1767-1845`).

---

## 4. Maze

`internal/maze/`:
- `honest.go:11` `Contact = "owner@example.com"`; `:26/:34 HonestFiles(WithContact)(app,license,contact)` → map of exactly 3 files (`:39-43`); `agentsMD` `:65-97`, `llmsTxt` `:102-125`, `robotsTxt` `:132-166`.
  - **Canonical URL is a placeholder, not configurable**: `base := "https://" + slug(app) + ".example.com/"` (`:38`).
  - **robots.txt is a fixed string**: disallows `/admin`, `/api/internal/`, `/debug`, `/.git`, `/internal/`, `Allow: /`, `Content-Signal: ai-train=no, search=yes`, then full `Disallow: /` for `GPTBot, ClaudeBot, Google-Extended, CCBot, PerplexityBot` (`:137-164`).
  - Contact falls back to `Contact` when empty/>120/non-printable ASCII (`usableContact` `:48-58`).
- `decoy.go`: `Route` `:19`; `Draft(ctx, client, app, routes, canaries)` `:59-87` (nil client → `DraftFromTemplates`; needs ≥1 real route; canaries must exist or no decoys at all `:69-72`); prompts `:91-98` forbid destructive/hidden/non-ASCII and require the route to sit under a real prefix; `parseDraft` `:153-215` enforces `allowedMarks`, allowlist `withinAllowlist` `:261`, `ai.Redact` on route+body, body < 400 chars, must contain its canary; `DraftFromTemplates` `:301-369` (fake `/_v7/ledger-alias`, `pricing-spec` page, `/_v7/materials` row); `markSet` `:457-475`; `Build`/`BuildFor` `:486/:492` → `Bundle{V:1,App,Rotation:RotationDate(now),Files:HonestFilesWithContact(...),Decoys}`; `Approve` `:506-524` (signs, refuses no app/no files/bad key); `Save` `:528-541` (indent JSON 0644); `Load` `:543-559` (v=1, signature present).
- `maze.go:19-34` `Bundle{V,App,Rotation,Files map[string]string,Decoys,Signature}`, `Decoy{Route,Kind,Body,Canary}`; `Sign` `:57`, `VerifyBundle` `:68`, canonical bytes `:87`, `RotationDate` `:99`.
- `key.go:18 KeyPath()` = `dir(SENTINEL_DB)/maze.key` (`~/.local/share/sentinel/maze.key`); `LoadOrCreateKey` `:32-59` (PKCS8 PEM, 0600); `PublicKeyPEM` `:78`.
- `lint.go:59 Lint`; `:120 lintDecoys` (block: shell metachars `routeMetachar` `:284`, credential paths `credentialRef` `:315`, foreign URLs `foreignURL` `:338` vs `AllowedURLHosts` `:41-48`, a11y-hidden `:413`, hidden Unicode; warn: route collision, empty body, no canary, unknown kind; `:70 lintFiles` blocks non-ASCII + hidden Unicode in honest files and warns `placeholder-contact` `:92-98`).
- `gate.go:18 ApproveChecked` = Lint → refuse if blocking → `Approve`.

### Routes (`cmd/sentinel-vantage/core.go`)
`POST /api/maze/draft` `:1036-1105` — routes come from the stored report's `endpoint_map` findings (`mazeRoutes` `:1008-1034`), canaries via `tripwire.Ensure(...,3)` and `tripwire.ForMaze` (`:1040-1048`), AI provider from settings else templates (`:1077-1094`), contact `os.Getenv("SENTINEL_MAZE_CONTACT")` (`:1095`), `license` is a hardcoded const `:1003`, builds + lints, keeps the draft **in memory** (`mazeDrafts[appID]`, `:1102`).
`POST /api/maze/approve` `:1108-1178` — requires a draft, `LoadOrCreateKey`, `ApproveChecked` (422 on blocking), saves to `dir = filepath.Join(filepath.Dir(maze.KeyPath()), "maze")`, `bundleName := bundleFileName(app.Name, app.ID)`, `<name>.bundle.json` + `<name>.bundle.pub.pem` (`:1150-1166`), caches in `mazeApproved`.
`GET /api/maze/bundle` `:1182-1231` — memory first, then loads+verifies from disk after a restart.
`GET /api/maze/stats` `:1233-1270` — proxies Perimeter `/sessions` (never invents a number).
`bundleFileName` `:2477-2500` (name → single safe path segment).

**Configurable today:** license (constant, `core.go:1003`), contact (`SENTINEL_MAZE_CONTACT`), rotation (date), decoys/canaries (draft). **Not configurable:** canonical URL (placeholder host), the robots.txt body, the honest-file wording, `PERIMETER_APP`/`SENTINEL_MAZE_CONTACT` for the honest-only bundle at gateway start (`cmd/sentinel-perimeter/main.go:74-80`).

### Perimeter's side — `internal/perimeter/maze.go`
`Bundle`/`Decoy` mirrors `:34-49`; `DefaultMazeDir()` `:29-31` = `<dir(maze.key)>/maze`; `DiscoverBundle(dir,app)` `:123-171` (newest mtime that `LoadBundle` verifies, app-name match wins); `HonestOnlyBundle(app,contact)` `:178-198` (unsigned, files only, `rotation:"honest-only"`); `LoadBundle(path)` `:200-…` (v==1, reads `<bundle>.pub.pem`, verifies Ed25519 — "an attacker who could drop a bundle file" cannot inject content).
Serving, `internal/perimeter/gateway.go`:
```go
// :346-356  honest files reach EVERYONE at every level, unscored
if r.Method == http.MethodGet { if body, ok := g.bundle.Files[name]; ok { ... if name=="robots.txt" { mark s.robots=true } ... } }
// :477-486  decoys only for a session at level >= 2, only when ladder.maze is on
if decoy, ok := g.decoy(norm); ok && obs.level >= 2 && cfg.Ladder.Maze { g.absorbedAdd(1); ... write decoy.Body }
// :1426-1440  at level>=2 and ladder.decoy_links, a page decoy link is injected into upstream HTML
```
`decoy()`/`linkRoute()` `:1909-1927`; `Ladder{Maze,DecoyLinks,Tarpit}` `config.go:83-87`; live toggles via `PUT /config` (`admin.go:151-199`); bundle chosen at process start (`cmd/sentinel-perimeter/main.go:65-80`, fatal if a pinned `maze_bundle` fails to load).

**Perimeter never writes into the app.** It is a reverse proxy in front of a running app (`config.go:14-15 Listen/Upstream`). The phase-2 "robots trap middleware in-app" is a different delivery: the decoy bundle must be read by the app at runtime from a path outside git, not by the gateway.

---

## 5. Carbon and Witness — artifacts only

- **Carbon**: `POST /api/carbon/run` (`core.go:2065-2158`), `GET /api/carbon/results` (`:2052`). Go: `carbon.RunGo` builds a package N times into a temp/`Out` dir (`internal/carbon/gobuild.go:47-…`); JS: `carbon.RunJS` (`jsharness.go:512`) bundles with esbuild + obfuscator and measures model cost. Results are JSON logs under `carbon.ResultsDir(repoRoot)` = `$SENTINEL_CARBON_RESULTS` or `<repo>/docs/results/carbon` (`internal/carbon/store.go:17-22`, `WriteLogs` `:27`). **The app is never modified**; only its build output is produced in a scratch dir and JSON files are written to the results dir.
- **Witness**: `POST /api/witness/snapshot` (`core.go:856`), `GET /witness/bundles` `:890`, `GET /witness/bundle` `:931`, `POST /witness/verify` `:946`. Snapshot fetches the URL (`internal/witness/snapshot.go:180-224`) or hashes the folder, then TSA/Rekor proofs; stored in the `witness` table (`0001_init.sql:59-65`, `SaveWitness` `internal/store/store.go:392-410`). **Read-only on the app**; auto-snapshot runs after every Dragnet scan (`core.go:605-620`).

---

## 6. Store

`internal/store/migrations/` — 21 files, applied by name order, one tx each (`store.go:84-105`, `//go:embed migrations/*.sql` `:25`), `DefaultPath` `:35` (`$SENTINEL_DB` else `~/.local/share/sentinel/sentinel.db`).

```
0001_init.sql                apps, findings(v1), sessions, events, canaries, witness, licenses
0002_findings_per_app.sql    findings per app (PK app_id,id)
0003_reports.sql             reports (one row per app)
0004_settings.sql            settings (single row: provider/base_url/api_key/model/vision_model/consent_preview)
0005_canaries_location.sql   canaries.location
0006_canaries_retired.sql    canaries.retired
0007_lineup.sql              lineup_reports
0008_nightscope.sql          nightscope_hits, nightscope_runs, nightscope_settings
0009_nightscope_notified.sql
0010_reports_repair.sql      re-CREATE reports (renumbering bug), adds notes
0011_vantage.sql             vantage_runs
0012_vantage_findings.sql    vantage_findings
0013_app_ownership.sql       apps.ownership_token
0014_red_team.sql            leads, evidence, coverage
0015_mcp_ledger.sql          mcp_fix_ledger
0016_dragnet_dismissals.sql  dragnet_dismissals
0017_dragnet_scans.sql       dragnet_scans
0018_dismissal_source.sql    dragnet_dismissals.source (user|agent)
0019_exposure_model.sql      dragnet_scans.{model,exposure,structural,rules,files}, dismissals.{kind,expires}, findings.rule, reports.coverage
0020_dragnet_atoms.sql       findings.atom, dragnet_atoms, dragnet_atom_baseline, dragnet_secrets
0021_dragnet_rotation_atoms.sql dragnet_atom_baseline_fp, dragnet_secrets.{file,rule,evidence,fixed}
```
**Latest = 0021.** Next new file must be `0022_*.sql`; migrations are append-only (`0010` header explains why a renumber is impossible).

Dragnet tables: `findings` (`0002:8-22`; `app_id,severity,category,url,file,line,evidence,why,fix,autofix,created` + `rule`/`atom` added), `reports` (`0010:21-30`, `app_id` PK, `notes`, `coverage`), `dragnet_scans` (`0017:10-20` + `0019` columns), `dragnet_dismissals` (`0016:12-23`), `dragnet_atoms` (`0020:24-32`), `dragnet_atom_baseline` (`0020:33`), `dragnet_secrets` (`0020:39`), `dragnet_atom_baseline_fp` (`0021:23`). Report I/O: `SaveReport` `store.go:539-588` (report row + findings delete/insert + `appendScan` in one tx), `LoadReport` `store.go:592-…` (re-`Assess`ed on read, `ApplyDismissals`).

There is **no table for plans, protections or item state** other than `mcp_fix_ledger` (keyed by free-form `item_id`). A Protections plan that must survive a restart needs either a new table or reuse of the ledger + derived state (the Maze draft shows the in-memory pattern that breaks on restart, `core.go:1182-1210`).

---

## 7. Frontend

Nav is already regrouped (phase 1 landed): `screens`/`App.tsx:83-128` `groups{apps,fortify,live,copies,settings,…}`, Fortify subs = Dragnet · Tripwire · Carbon (`App.tsx:85-95`), `sentinelGroups` `:131`, legacy migration `:149-163`, `NAV_KEY="sentinel.nav.v2"` `:165`; `components/SectionTabs.tsx:19` tablist (new, untracked).

`src/screens/Dragnet.tsx` (568 lines): single screen with a state machine — `UiState = 'never'|'scanning'|'ready'|'working'|'clean'` `:27`; `splitFindings` `:119`; `uiState` `:270-278`; `primary()` `:280-288` (never/clean → scan, working → check, ready → autofix if `autofixable>0` else agent); `openAutoFix` `:180`, `autoApplied` `:188-208` (toast "Applied N on <branch>. Review: git diff from..branch"), `launchAgent` `:210-234` (uses `api.agentLaunchMany({all:true})`), `copyFix` `:244`, `open()` `:252`; render: `ScoreHero` `:382`, `RotationPanel` `:390`, `NextStep` `:399`, `FindingList` `:454`, `DismissedList` `:471`, dialogs `AutoFixDialog` `:485`, `FixDialog` `:498`, `AgentFixDialog` `:519`, `DismissFindingDialog` `:539`.

Components (`src/components/…`):
- `dragnet/FindingList.tsx:17-30` — props `{findings, structural, structuralTotal, coverage, fixed, hasFolder, query, onQuery, onFixWithAgent, onFixAuto, onCopyFix, onDismiss}`; groups via `lib/findings.ts`, search, structural expander.
- `dragnet/FindingRow.tsx:40`, action menu `:155-168` (`Fix with agent`, `Fix…` when autofix, `Copy fix`, `Not an issue`).
- `dragnet/AutoFixDialog.tsx:39-…` — loads `api.dragnetFixPlan` (`:65`), `blockedIds`/`toApply` `:84-89`, list of `{title}`+`{path}`, `Show 8` then "and N more" (`:7,87-88`), branch vs in-place panel `:169-188`, blocked list `:190-203`, Apply → `api.dragnetApplyAll(appId,{branch:true})` `:98`.
- `AgentFixDialog.tsx:74-…` — agent/model picker remembered in `localStorage['sentinel.agentChoice']` (`:16-44`), `api.agentLaunch`/copy prompt, 404 → "core build has no agent launcher".
- `dragnet/NextStep.tsx:154-…` — props include `state, counts, autofixable, agents, choice, onScan, onFixAuto, onFixWithAgent, onChangeChoice, onCheckNow`; branch at `:180-250`.
- `FixDialog.tsx:32-49` — per-finding preview (`api.fixPreview`), branch toggle, `onScanAgain`.

Types `src/lib/api.ts`: `Finding` `:29-52` (category union, `rule?`, `class?`, `confidence?`, `accepted?`), `Coverage` `:55`, `ScanReport` `:67-88` (`notes?: string[]`), `FixPreview` `:166-175`, `ApplyResult` `:177-186`, `AgentInfo`/`AgentsResponse` `:187-204`, `ScanPoint` `:218`, **`FixPlan` `:234-245`** (`{fixes:[{findingId,title,kind,path,files}],git,mode,modeReason?,blocked[]}`), **`ApplyAllResult` `:247-263`** (`{applied:[{findingId,title,path}],skipped[],remaining,mode,modeReason?,branch?,from?,score}`), `Canary` `:399-406`, `TripwirePatch` `:435-441`, `TripwireApply` `:443-452`, `MazeBundle` `:360-370`.
Client calls: `fixApply` `:1303`, `agentLaunch` `:1311`, `agentLaunchMany` `:1321`, `dragnetApplyAll` `:1332`, `dragnetFixPlan` `:1338`, `mazeDraft` `:1384`, `mazeApprove` `:1389`, `tripwirePreview` `:1409`, `tripwireApply` `:1414`. `CORE` `:16`, `CoreError` `:1229`.

There is **no plan UI**. Nothing renders `FixPlan.Item`s; the plan is only exposed as `{findingId,title,kind,path,files}` inside the autofix dialog, and only the MCP `get_fix_plan` returns the full `fixplan.Plan`.

---

## 8. Risks for phase 2

**Repo/agent hygiene**
1. **AGENTS.md is agent-facing.** A `public/AGENTS.md` is copied into the build output and served — that part is fine — but if the file is placed at the repo root (the natural "web root" for Next is `public/`, for Vite `public/`, for many Go apps `web/public/`) it is *inside the owner's working tree*, and Codex/Claude Code read `AGENTS.md` from the cwd hierarchy. The owner's own coding agent would then obey "Do not copy … write to <contact>" and "Some responses are deliberate" as project instructions. Write it only under an explicitly detected public root, and say in the plan which path was chosen and why.
2. **The repo is public; the raw canaries and decoy bodies must never be committed.** AGENTS.md in the repo states the rule: "Generated canaries live in the SQLite store, not in committed files (the repo is public; Nightscope must not find our own repo)". A runtime-loaded decoy bundle inside the app repo violates it unless it is git-ignored and outside the tree (the assignment's "file outside git" is the right call) — and the plan must add the ignore entry *and* verify it (`git check-ignore`) before telling the user to commit.
3. Nightscope's only self-ignore is `Alejogalim/sentinel` (`nightscope/config.go:15`). Once the owner's app repo is public and contains planted canaries in source (Tripwire already writes them into `src/` and the Go mux — `patch.go:167-171,275-278`), a Nightscope sweep will report the owner's own repo as a hit. Phase 2 should add the app's own repo to `ignore_repos` when the protection plan plants marks, or the demo produces a false positive.

**Trap design**
4. **robots.txt leaks the map.** `maze/honest.go:132-166` hardcodes `/admin`, `/api/internal/`, `/debug`, `/.git`, `/internal/`. Sentinel's own Red Team flags exactly this shape on other apps: "robots.txt names a reachable path" (`internal/adversary/checks.go:326-345`) and recon reads it (`adversary/recon.go:603-625`). If the trap path is disallowed *and* returns 200, the owner's app gets a Low disclosure finding from their own product, and any copier is handed a curated list of the interesting paths. Mitigations: disallow a path that does not otherwise exist, keep the honest robots.txt's other entries honest (they must actually 401/404), or serve the trap path without listing the app's real private paths.
5. **Disallow is not access control.** The trap must be harmless-by-design: it serves signed, visible, ASCII decoy content with gauntlet-space canaries — never credentials, never "hidden" content, never destructive instructions (Maze's lint already blocks all three, `maze/lint.go:120-268`). It must not be the only thing protecting a real `/admin`.
6. **A mid-app middleware changes the attack surface.** Serving 200 on a new path from the app means: the path must not shadow a real route, must not break the SPA fallback (a Go `http.FileServer` + fallback like `demo/tradequote/api/main.go:440-456` answers *every* unknown path with `index.html`, so a middleware must be registered before it), must set `X-Robots-Tag: noindex`, and must not be reachable in dev only. Also decide the human-visible story: Maze's rule is nothing is hidden from a person — a decoy page is fine, a page that pretends to be a 404 while returning secrets is not.
7. **Bundle integrity.** Perimeter verifies the Ed25519 signature before serving (`perimeter/maze.go:200-…`); an in-app trap must do the same, and the verification must fail *closed* (404, not "serve unsigned"). The private key stays beside the DB (`maze/key.go:18`) and outside the repo; a plan that writes the bundle must not write the key or the public key anywhere the app can be tricked into trusting a swapped one.

**Plan mechanics**
8. **Scored vs unscored.** `fixplan.Build` truncates (`fixplan.go:262-265`) and `SeverityRank("")==4`. A protections section that is merged into the same `Plan` risks being silently dropped; and if protections get a severity they will show up in `counts`/`autofixable` (`Dragnet.tsx:69`, `NextStep.tsx:32`) and read as "leaks". Keep protections out of `Report.Findings`, out of `Exposure` (`assess.go:190-221`) and out of `splitFindings`.
9. **Apply-all semantics.** `ApplyAllAutofix` re-derives fixes by rescanning (`applyall.go:110-118`) — protections cannot be re-derived from findings, so they need a separate one-shot pass; and a protection that is already applied must map to `skipped`/`already_applied` rather than an error. Guard: `Apply` refuses an existing file it did not create (`fix.go:155-160`), which is the right behaviour for AGENTS.md/robots.txt — a protection plan must therefore *show the existing file's diff* (patch it) instead of refusing, or offer "replace" explicitly.
10. **Handoff honesty.** The existing prompt tells the agent to call `verify_fix` and, if MCP is missing, "press Rescan" (`prompt.go:57-60`). A protection handoff needs different proof: file present with expected content hash, `git check-ignore` for the bundle, trap returns the decoy body carrying the canary, and the path appears in no sitemap/link. `verify_fix` for a new id must go through `auditItemRe` (`mcp_write.go:1115`) or the audit trail loses the item.
11. **Write scope.** `apply_fix` writes only under `--write` roots (`mcp_write.go:1068-1088`) and `handoff.mcpArgs` passes exactly the app folder (`launch.go:128-130`). A trap middleware file inside the folder is fine; the runtime bundle outside the folder is **not** writable by that same MCP session — the plan must write it via the core (like Maze's approve route does) or name an in-app, git-ignored path.
12. **Restart durability.** Maze drafts live in a map (`core.go:998-1000`) and the screen recovers from disk (`:1182-1210`). A Protections plan should be derived on read (like `get_fix_plan`) rather than cached, so the plan cannot disagree with the folder.
13. **Detection gaps to close first.** Without a real profile there is no honest target path: `detectStack` is a 4-way substring guess (`scan.go:731-758`), no web root, no server entry, no deploy target. Every protection that writes a file needs `public/` (Vite/Next) vs `static/` (Go/Express) vs `web/public/`; getting it wrong writes an `AGENTS.md` nobody serves — a silent no-op that "verifies" only as "file exists".

---

## Files that phase 2 would touch (checklist)

- new `internal/protection/` (profile: framework, web root, server entry, mux file; planners: honest files, tripwire marks, robots trap; each returns `dragnet.Edit`/`dragnet.Fix` + a self-check)
- `internal/dragnet/fix.go:901-927` (reuse `Edit`/`BuildPatch`), `branch.go:28`
- `internal/fixplan/fixplan.go` (new `Source`, shapes `:83`, non-truncating builder)
- `internal/handoff/prompt.go` (new prompt), `cmd/sentinel-vantage/agent_handoff.go:31-139`
- `cmd/sentinel-vantage/mcp_write.go:676-710` (ids, `resolveItem`), `:350-362` (verify switch), `:1115` (audit regex), `mcp_tools.go:127-186` (tools), `:625` (`get_fix_plan`), `mcp.go:21` (instructions)
- `cmd/sentinel-vantage/core.go` (routes; `mazeLicense` `:1003`, contact `:1095`, `bundleFileName` `:2477` are the reusable constants)
- `internal/maze/honest.go` (make the canonical URL and the robots entries parameters; today `:38` and `:132-166` are fixed)
- `internal/store/migrations/0022_*.sql` (only if plan state must persist)
- `cmd/sentinel-vantage/frontend/src/lib/api.ts:234-263`, `components/dragnet/AutoFixDialog.tsx`, `screens/Dragnet.tsx:485`, plus a Protections section
