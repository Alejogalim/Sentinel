# Lineup — code audit, live-state reconstruction, and what “48%” actually means

Read-only audit of `internal/lineup`, the core’s Lineup routes, `sentinel-vantage lineup run`, the
store/migration, the Lineup screen, and every feature Lineup touches (Tripwire, Perimeter ledgers,
Witness, Nightscope, `internal/evidence`, MCP). No product code was edited; the user’s data
directory was not written to. The live core was read with `GET` only (`127.0.0.1:7710`). One
isolated reproduction ran under `/tmp/lineup-LineupCode` with a throwaway DB, data dir and ledger;
the real clone folder (`demo/clone`) was decoded, and the stored reports were exported through the
core’s own `GET /api/lineup/export`.

**Verdict in one line:** Lineup is a real capture + Tripwire + vision-judge pipeline, but the number
on screen is a stale, arbitrary blend; the verdict counts only raw canary hits and throws away the
strongest session evidence the report itself carries; and the screen tells the user “that is what an
independent app looks like” for a report whose `tripwire.sessions` names the clone’s build session.
The three identical 48% reports are three runs of a pre-fix build against the *wrong app row* (one
with no canaries), not three findings. Re-scored by the code now on disk, the same run is 55%.

---

## 0. What the user is looking at (live state, before any probe)

Source: read-only GETs. Timestamps are UTC.

`GET /api/apps` (abridged):

| id | name | kind | url / root | perimeter |
|---:|---|---|---|---|
| 1 | Tradequote | web | `http://localhost:8080/` | connected (`protectedUrl http://localhost:8000`) |
| 3 | Tradequote source | desktop | `/home/alejogalim/Documents/Projects/Sentinel/demo/tradequote` | none |
| 9 | Vantage Lab | web | `http://127.0.0.1:8091` | none |

`GET /api/lineup/reports?appId=1` returns exactly three rows:

| id | created | suspect | similarity | hits |
|---:|---|---|---:|---:|
| 3 | 2026-12-06T13:07:22Z | `http://127.0.0.1:8090` | 0.4824882075471698 | 0 |
| 2 | 2026-12-06T13:06:45Z | `http://127.0.0.1:8090` | 0.478125 | 0 |
| 1 | 2026-12-06T13:05:40Z | `http://127.0.0.1:8090` | 0.478125 | 0 |

All three round to **48%** in the UI (`Math.round(0.4825*100) = 48`, `Math.round(0.478125*100) = 48`;
`frontend/src/screens/Lineup.tsx:106-111`).

Report 3 (`GET /api/lineup/report?id=3`), abridged:

```json
{"id":3,"appId":1,"app":"Tradequote","suspect":{"url":"http://127.0.0.1:8090"},
 "created":"2026-12-06T13:07:22Z",
 "steps":[
   {"name":"Home","originalShot":"step-01-original.png","suspectShot":"step-01-suspect.png","phashDistance":2,"status":""},
   {"name":"New quote","phashDistance":2,"status":""},
   {"name":"Materials","phashDistance":4,"status":""},
   {"name":"Quotes","phashDistance":6,"status":""},
   {"name":"Settings","originalShot":"step-05-original.png","suspectShot":"","phashDistance":64,"status":""}],
 "a11yJaccard":0.20872641509433962,
 "tripwire":{"hits":[],
   "sessions":[{"session":"s_eb73fae708c32817",
     "evidence":["key order of {category, stock, unit, sku, brand, leadDays, basePrice, name} records"],
     "firstSeen":"2026-12-06T12:51:11.960653783Z"}],
   "candidates":[]},
 "stage2":null,
 "verdict":{"similarity":0.4824882075471698,"copied":false,"inconclusive":false,
   "summary":"No Tripwire mark was found and the two apps differ (48% similar)."},
 "witness":{"id":4,"created":"2026-12-06T11:24:47Z","digest":"4a0fcc50…"}}
```

Reports 1 and 2 are **byte-identical apart from `id` and `created`**. Report 3 differs from them in
exactly three fields:

```
a11yJaccard:                 0            -> 0.20872641509433962
Settings.phashDistance:      0            -> 64
verdict.similarity:          0.478125     -> 0.4824882075471698
```

That is a code change between the 13:06 and 13:07 runs (accessibility capture started being
recorded, and a missing shot started being stored as the sentinel 64 instead of 0), not a second
finding. The clone server at `127.0.0.1:8090` is dead now (`curl` → `000`), so the three stored
reports are the only record of that comparison.

Report 17 (`appId 3`, `Tradequote source`) is the working demo case:

| field | value |
|---|---|
| suspect | `http://127.0.0.1:8090` + root `demo/clone` |
| steps | `2, 2, 4, 6` and Settings `missing_control` |
| a11y | 0.22072468874794454 |
| tripwire | **14 hits**, session `s_eb73fae708c32817`, evidence `mark BM-9124-Q-PUUFZKE5` + key order |
| verdict | similarity **0.5556748443739723**, `copied: true` (because `len(hits) > 0`) |

Report 16 is the same run with the AI judge (`deepseek/deepseek-v4.1-flash`, 2 runs, 16 claims kept,
9 dropped): similarity **0.6799219520789288**, `copied: true` — again because of the 14 hits, not
because of the score (see §4).

---

## 1. What Lineup does, end to end

### 1.1 The run

```
POST /api/lineup/run {appId, suspect:{url?,root?}, originalUrl?, ai?, consent?}
        │
        ├─ entitlementCheck(FeatureLineup)                      core.go:1748-1756
        ├─ canaries = tripwire.ListForDecode(selected app)      core.go:1773-1783
        ├─ opts = {App, Suspect, OriginalURL, Store, Canaries,
        │          Ledger: tripwire.LedgerPath(),
        │          Ledgers: tripwire.LedgerPaths()}             core.go:1786-1794
        │   optional AI provider + consent gate                 core.go:1795-1813
        │
        ▼
lineup.Run(ctx, opts)                                         lineup.go:186
        ├─ require original URL and suspect URL                lineup.go:189-204
        ├─ refuse same origin (app vs itself)                  lineup.go:208-217
        ├─ decode suspect folder BEFORE a browser             lineup.go:228-232
        ├─ runSlots <- 1  (one comparison at a time)           lineup.go:182, 238-243
        ├─ captureFlow(original) -> Home + top-nav labels      capture.go:322
        ├─ runFlow(original)                                   capture.go:380
        │    └─ refuse if zero original steps captured         lineup.go:251-253
        ├─ runFlow(suspect) with the same flow                 lineup.go:254
        ├─ per step: screenshot + pHash, a11y nodes, text,
        │            JSON/HTML response bodies                 capture.go:519-604
        ├─ a11yJaccard(all original nodes, all suspect nodes)  lineup.go:316
        ├─ decodeSuspect("", suspectShots, canaries, ledgers)  lineup.go:324
        ├─ merge folder + flow Tripwire evidence               lineup.go:325
        ├─ ledgerExcerpt(paths, sessions, candidates)          lineup.go:326
        ├─ optional judge (2 swapped runs)                     lineup.go:330-340
        ├─ verdictOf(rep)                                      lineup.go:341
        ├─ WitnessFor(store, appID) (newest bundle)            lineup.go:342
        └─ SaveLineupReport + writeShots                       lineup.go:347-376
```

There is no background/queued run: `POST` is synchronous, bound to 6 minutes (`core.go:2847`), and a
process-wide semaphore of one serializes comparisons (`lineup.go:182`). The CLI
(`sentinel-vantage lineup run`) is the same code path with no window (`lineup_cli.go:19-165`).

### 1.2 Code map

| Area | File | What it does |
|---|---|---|
| orchestration, verdict, store | `internal/lineup/lineup.go` | `Run`, `verdictOf`, `summaryOf`, `WitnessFor`, shots |
| browser capture | `internal/lineup/capture.go` | flow from nav, Chromium, origin guard, screenshot/AX/text/bodies |
| comparison | `internal/lineup/compare.go` | pHash, a11y Jaccard, Tripwire decode of folder + bodies + text |
| AI judge | `internal/lineup/judge.go` | schema, prompt, 2 swapped runs, citation filter, batching |
| evidence pack | `internal/lineup/pack.go` | zip, HTML report, hits JSON, ledger excerpt, witness, DMCA / App Store drafts |
| persistence | `internal/store/lineup.go`, `migrations/0007_lineup.sql` | one row, JSON body, screenshots in `lineup/<id>/` |
| HTTP | `cmd/sentinel-vantage/core.go:1727-1937` | run / list / report / shot / export |
| CLI | `cmd/sentinel-vantage/lineup_cli.go` | same run, JSON to stdout, optional zip |
| screen | `frontend/src/screens/Lineup.tsx` | form, report cards, Tripwire card, Stage 2 card, consent, past reports |

### 1.3 Inputs a run needs

| Input | Required? | Where it comes from | What happens without it |
|---|---|---|---|
| Original **URL** | **always** | `app.url`, else `originalUrl` | `ErrNoURL` (`lineup.go:189-196`) |
| Suspect **URL** | **always**, even for a folder | `suspect.url` | `ErrSuspectNoURL` (`lineup.go:169-171, 200-203`) |
| Suspect **folder** | optional | `suspect.root` | folder marks not decoded; URL bodies/text still are |
| Canaries | from the **selected app only**, active + retired | `tripwire.ListForDecode` (`tripwire.go:48`) | **silently 0 hits**, no warning |
| Watermark ledgers | local + synced remote | `tripwire.LedgerPaths()` (`paths.go:34-62`) | no session attribution; hits still found |
| Chromium | yes | `SENTINEL_CHROMIUM`, PATH, macOS bundles (`capture.go:100-161`) | run errors `no chromium found` |
| AI provider + consent | optional | settings + request (`core.go:1795-1813`) | 409 if `ai:true`; stage 1 still runs if `ai:false` |
| Overclock licence | yes | `entitlementCheck` | 402 |
| Network to both apps | yes | — | original dead → error; suspect dead → inconclusive report |

**There is no folder-only, bundle-only, HAR-only, or text-only Lineup.** A folder still needs a
running URL (`lineup.go:202`). This is the exact shape Nightscope hands over for a GitHub hit
(§7.1), and it is why the handoff dead-ends.

---

## 2. Signal by signal

### 2.1 Screenshots (pHash)

- One Chromium per side (`newTab`, `capture.go:197-215`), headless, `1280x900`, sandbox dropped only
  as root/in a container (`sandboxOptions`, `capture.go:170-195`).
- Flow: `captureFlow` navigates to `base+"/"`, waits a fixed 700 ms, reads up to **6** nav labels
  from `<nav>`, else `<header>`, else `<body>` (`navScript`, `capture.go:289-309`); `Home` + up to 7
  labels (`maxSteps = 8`, `capture.go:49, 357-372`).
- Each step: navigate `base+"/"`, sleep 700 ms, click the label by accessible name / first text line
  (`clickScript`, `capture.go:311-330`), sleep 600 ms, `Page.captureScreenshot` **viewport only**
  (`FromSurface`, no `captureBeyondViewport`, `capture.go:540-556`), `Accessibility.getFullAXTree`,
  `document.body.innerText` (capped at 24 KiB), then the JSON/HTML response bodies seen during the
  step.
- pHash: 64-bit `goimagehash.PerceptionHash`; Hamming distance (`compare.go:15-34`). A missing side is
  stored as **64**; a decode failure is `capture_error` (`lineup.go:289-309`).
- The verdict treats a distance of **32** as “nothing in common”: `pHashScale = 32`
  (`lineup.go:406`), `pixel = 1 - sum/(compared*32)`, clamped at 0 (`lineup.go:433-448`).

What this means: a distance of **2–6** is a visually near-identical screen. The demo clone’s 2, 2, 4,
6 is as close as pHash gets.

What it silently skips / cannot see: below-the-fold content; anything that loads after 700 ms; a
control rendered only in a closed menu; a nav label that changed; a link with `target=_blank` (a new
tab opens, the old page is photographed); login-gated pages (no session/cookies are taken from the
user); iframes; device/viewport variants; a spinner that happens to look the same on both sides at
700 ms.

### 2.2 Page structure (accessibility Jaccard)

- `flattenAX` emits `(role, name≤120, depth)` for non-ignored nodes, skipping unnamed `generic`/`none`
  containers; **stops at 400 nodes per step** (`maxNodes`, `capture.go:32, 609-640`).
- `nodesOf` concatenates every step’s nodes in flow order (`compare.go:117-123`).
- `shingles` is the set of 3-node windows keyed by `role \x1f lower(name) \x1f depth`
  (`compare.go:92-115`).
- `a11yJaccard` returns the **mean of two Jaccards**: named shingles, and the same shingles with names
  blanked (`compare.go:57-60`). The second is the layout-only reading.
- Both-empty returns 0, not 1 (`compare.go:73-86`), which is correct.

What it means: one number called “Page structure” is half content overlap and half layout overlap.
Only the mean is stored. For a data-heavy catalog, the named half is dominated by table rows, so a
clone can score low structure while its layout is identical. The 400-node cap truncates every large
page at an arbitrary point (document order), so both sides compare only the first ~400 nodes; a
sorted/reordered catalog can lose most of its overlap for that reason alone. Neither the split, the
truncation, nor the cap is reported.

### 2.3 Tripwire decode

`decodeSuspect` (`compare.go:129-175`) unions three sources:

| Source | How | Bounds / skips |
|---|---|---|
| suspect folder | `DecodePathLedgers` walks every regular text/JSON file | skips `node_modules`, `.git`, `vendor`; skips binary; names files >8 MiB in `Skipped`; symlinks/non-regular in `Skipped`; folder error aborts the run |
| every JSON/HTML/text/xml response body the browser received | `DecodeLedgers` per body | 40 bodies/step, 1 MiB/body, 8 MiB/flow, bodies are **truncated** to fit (`capture.go:445-460, 487-488`); JS/CSS/images are never decoded |
| each page’s rendered `innerText` | `DecodeLedgers` | capped at 24 KiB/step |

Decoder signals (`internal/tripwire/decode.go`):

1. **Canary value**: substring with identifier-boundary checks, plus a `-<MARK8>` suffix when present
   (`findHits`, `decode.go:560-600`). A mark names a session only if the ledger has that mark for
   exactly one session (`decode.go:215-246`); ambiguous marks become candidates.
2. **Served id** (v3): a ledger `served` value found as a whole identifier in the body; one id is a
   *candidate*, two distinct ids for one session promote it to a *fact* (`observeServed`,
   `decode.go:404-450`; `promoteServed`, `decode.go:695-721`).
3. **Key order** (v3): every JSON object with ≥6 keys whose shape is in the ledger and whose key
   order matches exactly one session, and is not the sorted order, is an **asserted session**
   (`keyorder.go:26-66`). Sorted-key/ambiguous orders stay candidates. Key order is a permutation,
   not a secret value: a clone that copied the same field order (or shares the schema) can match
   without carrying a mark. The uniqueness + non-sorted rule lowers coincidence but does not
   eliminate it; the pack should say “key-order match”, not “session”, without qualification.

The demo clone’s `data/materials.json` and `data/raw/*` carry the v2 mark
`BM-9124-Q-PUUFZKE5` and the 8-key order
`category, stock, unit, sku, brand, leadDays, basePrice, name`. With a ledger containing the order
line, a current decode of `demo/clone` returns **0 hits and 1 asserted session** — exactly the shape
of report 3. With `--canary BM-9124-Q` the same decode returns **14 hits**. With a synthetic
`served` ledger and no canary, one id returns a `record` hit + candidate; two ids promote the
session. All of these were run (see §10).

What it silently skips: marks in a JS/CSS bundle on a URL-only run; request bodies (POST/PUT) are
never captured; cross-origin API responses are *failed* by `guardFlow` before capture
(`capture.go:245-268, 273-286`), so a SPA whose data lives on another port looks empty and no mark
in it is seen; bodies evicted by Chrome (`bodyOf` 2 s timeout) disappear silently; ledger read
errors on the live path are ignored (`compare.go:155, 161`), so a corrupt ledger turns a URL-only
run into a clean 0.

### 2.4 AI judge (stage 2)

- Two calls per batch with the sides swapped; claims survive only if **both** runs made the same
  `(step, area)` (`judge.go:109-170`). Similarities are averaged; the weaker protectability wins;
  evidence is unioned.
- Inputs: both screenshots per step, plus an accessibility excerpt of ≤3000 chars per step per side;
  page text is **not** sent (`judgePrompt`, `judge.go:330-373`). Batches hold ≤8 images
  (`judgeMaxImages`), 8192 max tokens, 3 min total.
- Schema fixes `step` to the flow’s names, `area` to nine words, `protectability` to
  expression/mixed/function (`judge.go:36-106`).
- `filterCited` drops a claim whose step is unknown or whose cited nodes appear nowhere in that
  step’s names — **on either side**. The check is a union, not a suspect-side check
  (`judge.go:202-215, 247-260`). A model can cite a label that exists only on the original and the
  claim survives; the match is a lowercased substring, so a short/generic citation ("home", "table")
  passes too.
- `weighableClaims` drops claims the model itself called `function` (`lineup.go:482-495`).
- The raw model replies and the a11y excerpts are **not stored**; the report keeps only the merged
  claims, rationales and a `dropped` count (`Stage2`, `lineup.go:77-96`). A disputed claim cannot be
  traced to a reply.

### 2.5 Verdict

`verdictOf` (`lineup.go:420-479`):

```
pixel        = 1 - mean(pHashDistance over comparable steps)/32     (if any comparable)
similarity   = 0.5*pixel + 0.5*a11y                                 (no usable stage 2)
             = 0.4*pixel + 0.3*a11y + 0.3*mean(protectable claims) (usable stage 2)
copied       = len(tripwire.hits) > 0 || (!inconclusive && havePixel && similarity >= 0.75)
inconclusive = any step captured on neither side due to a capture failure
```

A step is “comparable” iff its stored status is `ok`/empty **and** distance < 64
(`lineup.go:424-433`). A missing screen is a difference, not an inconclusive run; a capture failure
is inconclusive. A Tripwire hit is proof on its own. **`tripwire.sessions` is never consulted.**

`summaryOf` (`lineup.go:499-546`) priority: first hit (and the **first** session, not necessarily the
hit’s own) → inconclusive → best judge claim → ≥75% → missing screens → “the two apps differ”.

### 2.6 Witness

`WitnessFor` picks `ListWitness(appID)[0]`, i.e. the **newest** bundle at run time
(`lineup.go:589-596`; `store.go:436-439` orders `created DESC, id DESC`). The report stores only
ID/created/digest. On load, if a report has no witness, the core attaches the **newest bundle now**
(`core.go:1742-1744`) — which can have been created after the report, and after the alleged copy.
The pack picks the pinned bundle if present, else the newest (`pack.go:109-133`). No chronology
check compares `witness.Created` with the report or with the suspect session’s `firstSeen`.

### 2.7 Perimeter attribution

`Options.Ledger` + `Ledgers` are deduped (`ledgerPaths`, `lineup.go:150-166`); `LedgerPaths()` is the
local gateway ledger plus every synced remote target, `<data>/perimeter/<id>/ledger.jsonl`
(`paths.go:34-62`; sync loop `perimeter_bridge.go:510-600`). The ledger gives session, first seen,
mark, served id, key order, and (on current lines) `ip_hash`, `ua`, `path`, `status`, `body_sha`
(`internal/perimeter/ledger.go:186-232`). Lineup surfaces session + firstSeen in the report; the raw
ledger lines for matched sessions are carried in `TripwireEvidence.Ledger` (`lineup.go:55-57`), so
IP hash/UA/body hash are visible only by opening the JSON/pack, never in the UI. Session attribution
is therefore present but not *user-facing*.

### 2.8 Failure modes

| Condition | What happens | Where |
|---|---|---|
| Original URL dead / returns no usable page | run fails with `original: no step could be captured`; **no report** | `lineup.go:245-253` |
| Suspect URL dead / DNS fails | every step is `capture_error`; report is stored with `inconclusive:true`, similarity = a11y (usually 0), 0 hits; it is exportable | `capture.go:519-530`, `lineup.go:289-309` |
| Suspect URL is the original’s origin | `ErrSameOrigin` (400); no browser starts | `lineup.go:208-217` |
| Suspect folder missing/unreadable | folder decode fails before the browser; 502; no report | `lineup.go:228-232` |
| Suspect folder with no URL | `ErrSuspectNoURL` (400) | `lineup.go:202-203` |
| No Chromium | 502 `no chromium found` | `capture.go:100-161` |
| No Overclock licence | 402 `lineup needs an Overclock licence` | `core.go:1749-1756` |
| `ai:true` with no provider | 409 before the run | `core.go:1795-1807` |
| Cloud AI without request consent + setting | 409 before the run | `core.go:1808-1813` |
| Canary set empty for the selected app | run succeeds, 0 hits, no warning; the screen says “independent app” | `core.go:1773-1783`, `Lineup.tsx:1010` |
| Ledger corrupt/unreadable, URL-only suspect | per-body decode silently skipped (`if err == nil`); 0 hits | `compare.go:155,161` |
| Ledger corrupt/unreadable, folder suspect | run aborts with the ledger error | `compare.go:143-148` |
| Body > 1 MiB / step > 40 bodies / flow > 8 MiB | body truncated or omitted; not reported | `capture.go:432-460,487-488` |
| Cross-origin API/asset | request failed by the guard; page may render empty; not reported | `capture.go:245-268,273-286` |
| Screenshot PNG will not decode | step `capture_error`; verdict inconclusive | `lineup.go:302-309` |
| Judge timeout / bad JSON / schema miss | `stage2.error` stored; stage 1 kept; score uses 50/50 | `judge.go:109-170`, `lineup.go:330-340` |
| Report or shot write fails | row and directory removed; run errors | `lineup.go:362-372` |
| Export with missing shot dir | HTML says “No screenshot”; pack still builds | `pack.go:283-296` |
| Witness list error | report/pack has no witness; no error | `lineup.go:589-596`, `pack.go:109-133` |
| Two concurrent runs | serialized; the second waits inside its 6-minute HTTP deadline | `lineup.go:182,238-243`, `core.go:2847` |
| Both sides show the same spinner/login/error page at 700 ms | high pHash similarity, possible `Copied`; no empty-page/HTTP-status check | `capture.go:522-557` |

---

## 3. What the % means (and what 48% is made of)

### 3.1 It is not a probability, and it is not comparable across versions

`Similarity` is a weighted average of three different similarity indices: pHash (image), a11y
Jaccard (tree), and the average of the judge’s protectable-claim similarities. The weights are
hard-coded; the threshold is 0.75; the design doc says Lineup “gives evidence + confidence, **never
verdicts**” (`2026-12-05-sentinel-design.md:38`), but the UI shows a binary `Copied / No copying
found` badge (`Lineup.tsx:941-943`). There is no calibration set, no confidence interval, and no
formula version in the report.

### 3.2 The 48% is a pre-fix formula, exactly reconstructed

The stored numbers match an older formula: per-step similarity `1 - d/64`, averaged over **all**
steps, with a missing screen scored as either 0 similarity (report 3) or as distance 0 = perfect
match (reports 1–2), then blended 50/50 with a11y. This is [INFERENCE] from the exact arithmetic,
and it is consistent with the current test’s own comment that the old `/64` scale gave a 32-distance
pair 0.5 (`TestVerdictScalesPHashToThirtyTwo`, `lineup_test.go:1270-1284`).

| report | distances | old per-step sims | old pixel | a11y | old final | stored |
|---|---|---|---:|---:|---:|---:|
| 1, 2 | 2,2,4,6, **0** (missing shot stored as 0) | .969,.969,.938,.906,**1.0** | .95625 | 0 | **.478125** | .478125 ✓ |
| 3 | 2,2,4,6,64 | .969,.969,.938,.906,0 | .75625 | .208726 | **.4824882** | .4824882 ✓ |

The old formula therefore counted a screen with **no suspect screenshot** as *identical* in reports
1–2. That is why they are 48% and not lower. In report 3 the same screen is 64 and contributes 0.

**Re-scored by the code on disk today:**

| report | comparable steps | pixel | a11y | current formula | note |
|---|---:|---:|---:|---:|---|
| 3 | 4 (Settings 64 skipped) | 0.890625 | .208726 | **54.97%** | stored 48.25% is stale |
| 1, 2 | 4 honest (Settings has no shot) | 0.890625 | 0 | **44.53%** | current `verdictOf` would wrongly count the phantom distance 0 → 45.63% |
| 17 | 4 | 0.890625 | .220725 | **55.57%** | matches the stored value exactly |
| 16 | 4 | 0.890625 | .220725 | **67.99%** | matches the stored value exactly (11 protectable claims, mean .85818) |

So the displayed 48% is not reproducible by today’s code; the same report is 55%. The pack still
prints “Similarity weighs screenshots 50% and page structure 50%” because `weightsSentence`
recomputes from the stored steps with the *current* rule (`pack.go:486-505`), while the number was
made by the old one. The number and its stated formula disagree inside the same pack.

### 3.3 The threshold cannot be reached without a Tripwire hit for a data-heavy app

Report 16 is the clearest case: the judge kept 16 claims, 11 protectable, with similarities
`1, .96, .96, .955, .95, .94, .925, .9, .9, .525, .425` (mean **.85818**). The score is
`.4*.890625 + .3*.220725 + .3*.85818 = .679922` — exact. Even if **every** protectable claim were
1.0, the maximum with this pixel/a11y pair is

```
.4*.890625 + .3*.220725 + .3*1 = .722467  <  .75
```

So for a clone whose accessibility/data overlap is ~22%, the AI judge **cannot** change the verdict.
The only path to `copied: true` is a canary hit. The demo’s own pass test (report 16: “Copied” at
68%) is therefore a Tripwire verdict, not a similarity verdict.

To cross .75 with pixel .89 and claims 1.0, a11y must be ≥ ~.313; with no AI at all, `.5*.89 + .5*a`
needs **a11y ≥ .61**. The 0.75 threshold and the a11y weight are effectively a gate on *content*
overlap, not on visual copying.

### 3.4 What the score leaves out

Page text, DOM/source similarity, API payload structure, assets (fonts, images, copy), CSS, and code
are not scored. The only content-sensitive term is the named a11y shingles. A clone that copies the
layout and assets but changes all data can look “different” in the score while being a visual copy;
a clone that keeps the data but changes the layout can look “similar” in the named half.

---

## 4. Why the three reports are identical, and why 0 Tripwire hits

### 4.1 Identical

- Same original (app 1, `http://localhost:8080`), same suspect (`http://127.0.0.1:8090`), same
  deterministic flow derived from the original’s nav: **Home, New quote, Materials, Quotes,
  Settings**. Each run captures the same pages at the same 1280×900 viewport.
- The clone is static enough that every run produced exactly `2, 2, 4, 6` and the same missing
  Settings control.
- Reports 1 and 2 are byte-identical except id/created; report 3 differs in the three fields listed
  in §0 because the code changed between runs.
- The UI has no dedupe, no grouping by suspect, and no delete route; three retries are three rows.

### 4.2 Zero hits: the wrong app row, not a clean clone

The run selected **app 1 `Tradequote` (web)**. The demo’s canary set lives on **app 3 `Tradequote
source` (desktop, root `demo/tradequote`)**. The task file says this explicitly: “Run against the
`Tradequote` (url) app instead and there is nothing to decode with — app 1 has no canaries”
(`plans/lead/03-lineup.md:52-53`). The six canaries app 1 has today were created
`2026-12-08T11:17:16Z` — **after** the 12-06 reports — and are Perimeter decoy values
(`resolveQuotaWindowV3`, `BindingCursorV8`, `/api/_v7/cursor-quota-TSY7`, `SN-4995-L`, …), none of
which is the clone’s `BM-9124-Q`.

The zero is therefore **“0 of 0 canaries were looked for”**, not “the clone is clean”:

- The clone’s mark `BM-9124-Q-PUUFZKE5` is in `data/materials.json:3027` and
  `data/raw/materials-page-*.json`. The browser did fetch the clone’s `/api/materials` JSON; the
  decoder did decode it (that is where the key-order session came from). With `BM-9124-Q` in the
  canary list, a current decode of the **folder** returns **14 hits**; a URL-only run would see the
  mark only if the page-size/pagination happened to load `materials.json:3027`, so the folder root is
  what makes all 14 visible.
- The missing root is therefore a limitation, not the cause: even a perfect folder decode returns
  **0 hits** when the selected app’s canary list does not contain `BM-9124-Q`. The missing canary is
  the necessary reason.
- The decoder still found a **session** by key order (the 8-key order
  `category, stock, unit, sku, brand, leadDays, basePrice, name` matches the ledger). `verdictOf`
  ignores sessions, so the report says “No Tripwire mark was found” and `copied:false`.
- v3’s strongest signal, a served record id, cannot fire in this install: the active sets shown by
  `/api/tripwire/canaries` have no `record` kind for app 1 or app 3 (retired rows are not on that
  route), and the 12-06 ledger lines shown in pack 17 have no `served` field. The demo is still a v2
  `<canary>-<MARK8>` case.

### 4.3 The UI then says the opposite of the report

- The list row shows `hits` from the `lineup_reports.hits` column, which is `len(Hits)` only
  (`lineup.go:358`, `core.go:1892`). A key-order session is not counted: “0 Tripwire hits”.
- `TripwireCard` early-returns when `hits.length === 0` with “No stored canary or watermark appears in
  the suspect. **That is what an independent app looks like.**” (`Lineup.tsx:1010-1013`). The
  `sessions` and `candidates` lists below it are unreachable in that branch — the matched session is
  hidden.
- The **pack** does print the matched session (report 3’s HTML contains “Matched sessions” and
  `s_eb73fae708c32817`), so the screen and the exported evidence disagree.
- `summaryOf` never mentions a session unless there is a hit, so the report’s own sentence is “No
  Tripwire mark was found and the two apps differ.”
- The pack says “No canary mark was found in the suspect’s files, pages or responses”
  (`pack.go:183`) even though no folder was given, so **no files were read at all**. The empty-state
  copy should name the sources actually searched (URL responses + page text here), not “files”.

For the user: the clone is a near-pixel-identical copy (pHash 2–6) built from the original’s scraped
data, the ledger knows the build session, and the screen calls it an independent app.

---

## 5. What the user actually gets: the evidence pack

### 5.1 Contents

`GET /api/lineup/export?id=` → `EvidencePack` (`pack.go:34-105`). Exported live and inspected:

| entry | report 3 (0 hits) | report 17 (14 hits) |
|---|---|---|
| `report.json` | 1,729 B | 4,554 B |
| `report.html` (screenshots inline base64, CSP, black/gold) | 5,154 B | 950,293 B |
| `tripwire-hits.json` | 441 B | 3,058 B |
| `tripwire-ledger.jsonl` | **absent** (old report had no ledger excerpt) | 317 B, 2 lines |
| `witness-<id>.json` | 9,105 B (bundle 4) | 12,810 B (bundle 17) |
| `notice-dmca.md` | 1,897 B | 4,135 B |
| `notice-appstore-5.2.md` | 1,502 B | 3,725 B |
| zip | 10,968 B | 746,959 B |

The HTML is self-contained, has no script and a strict CSP, embeds the screenshots, shows the verdict
badge, the pHash distances, a11y %, hits/sessions, Stage 2 claims, and the Witness digest. The two
notices start with `DRAFT — review and send it yourself; this is not legal advice` (`pack.go:25`).

### 5.2 It is usable as a draft in the hit case — with gaps

Report 17’s DMCA is a credible starting point: 14 bulleted hits with `where` (file:line), the mark,
session `s_eb73fae708c32817`, first seen, the ledger lines, the Witness digest/bundle, and the
standard §512(c)(3) skeleton with bracketed identity fields. That is the product’s best output.

What is missing for a real takedown:

- **No source excerpts.** `tripwire-hits.json` carries only canary/kind/mark/where (plus the
  session/evidence list). A host cannot see the copied bytes; the pack says
  “data/materials.json:3027” and leaves it at that. Attach a bounded excerpt and a hash of the exact
  served body (`body_sha` is in the ledger but not in the report).
- **No public locator for repo copies.** For a Nightscope GitHub hit, `suspect.root` is a local clone
  path (`~/.local/share/sentinel/nightscope/clones/...`), and the DMCA identifies the infringing
  material as that path. The repo URL (`hit.URL`/`hit.Repo`) is discarded by the handoff
  (`core.go:2264-2272`). A host cannot act on a local path.
- **No integrity.** The zip has no manifest, no hashes of its own entries, no signature. The signed
  `internal/evidence` pack (Ed25519 manifest, item hashes, ledger chain, Witness, limitations) exists
  and is not used by Lineup (`pack.go:34`; `internal/evidence/pack.go:130-152, 319-343`).
- **No chain report.** `tripwire-ledger.jsonl` is only the matched session’s lines (2 here); the
  ledger’s hash chain is not included or verified, so “these lines were not edited” is not shown.
- **No capture metadata.** No browser version, per-step timestamps, HTTP status, response hash, or
  HAR. `Report` stores `Created` and step file names only (`lineup.go:108-120`); the recipient cannot
  tell when each screenshot was taken or what the suspect served at that moment.
- **No limitations section.** `internal/evidence` says what an address is not (a person); Lineup’s
  pack has only a one-line footer. The DMCA’s “under penalty of perjury” language is much stronger
  than the technical evidence, especially when the verdict says “no copying found.”
- **The witness is narrower than the notice implies.** Report 3’s `witness-4.json` is a **URL
  snapshot**: one entry under `subject.files` (`path: "/"`, the homepage HTML hash), no screenshots,
  plus the TSA token. It proves that page existed at `2026-12-06T11:24:46Z`; it does not prove the
  app’s source, design, or every screen. The DMCA’s “record of the work as it stood” is broader than
  the artifact (a folder app’s bundle hashes files, which is closer).
- **The witness claim is not self-verifying.** The bundle contains an RFC 3161 token and (when
  configured) a Rekor entry; the pack says it “can be verified independently”, but the only verifier
  in the repo is `sentinel-vantage witness verify`, and for URL bundles it **re-fetches the URL**
  (`witness_cli.go:52-80`; `internal/witness/verify.go:18-40`). The TSA token is independently
  checkable; the digest recipe/documentation is not in the pack.

### 5.3 The non-copied pack is self-defeating

Report 3 and report 1 exports (live GETs) contain, verbatim:

```
- No Tripwire mark was found; the claim rests on the comparison below.

- Accessibility structure overlap: 21%.            (report 1: 0%)
- Screenshot pHash distances over 5 comparable screen(s) (0 identical, 32 unrelated): 2, 2, 4, 6, 64.
- Overall similarity 48%; Sentinel's verdict: no copying found.
```

and in the DMCA body: “The infringing material is at `http://127.0.0.1:8090`, which reproduces the
protected expression of that work.” A notice that says “no copying found” and lists a 64 (or a 0 for
a screen with no screenshot) as a “comparable” distance is not something a user should sign. Report
1’s DMCA line is `2, 2, 4, 6, 0` and claims “5 comparable screens” even though the report’s own step
card says **no capture** for Settings. The HTML and the Markdown in the same pack disagree.

The cause is `evidenceLines` counting any step whose status is `ok`/empty
(`pack.go:440-451`) while the HTML uses `noCapture` (`pack.go:294-296`); the UI’s “Steps compared”
uses status alone too (`Lineup.tsx:913`), so report 1 says “5 of 5” while its own step card says
“no capture”. The units sentence “0
identical, 32 unrelated” is also wrong for the stored old formula, which used 64 as unrelated.

**Bottom line on usability:** the hit pack is a good draft if a mark was actually found and if the
suspect is a live URL; the non-hit pack is not sendable, and the hit pack still needs source
excerpts, a public locator, and a signed manifest to be strong evidence.

---

## 6. Wiring into the rest of Sentinel

### 6.1 Nightscope → Lineup

`POST /api/nightscope/open-in-lineup {hitId}` (`core.go:2249-2272`):

- GitHub / GitHub-repos hit with a repo: shallow-clones it to
  `<data>/nightscope/clones/<owner>__<repo>` and returns `{"suspect":{"root":...}}`.
- Any other hit: returns `{"suspect":{"url":hit.URL}}`.

The screen stashes `{appId, ...suspect}`, switches to Lineup, which preselects the app and the
folder (`Nightscope.tsx:483-490`; `Lineup.tsx:44-46, 272-280`). Then Lineup **blocks the run** until
the user supplies a “Suspect running URL” (`Lineup.tsx:484-486`), and `lineup.Run` refuses a folder
without one (`lineup.go:202`). For a GitHub repo that is not deployed, the handoff is a dead end. The
route also drops the repo URL, so even a manual run cannot put the public locator in the pack.
Nightscope’s hits are candidate copies; there is no scheduled/automatic Lineup run, no “new hit →
compare” job, and no notification when a comparison finds something. Lineup is manual only.

### 6.2 Witness

The report pins the newest bundle at run time and the pack carries it. Two problems: (a) the load-time
fallback attaches the newest bundle to an old report (`core.go:1742-1744`), potentially after the
copy; (b) `WitnessFor` never checks that the bundle predates the report or the suspect’s first seen.
The demo happens to be correct (witness 4 at 11:24, clone session at 12:51, report at 13:07), but the
code does not enforce it. The DMCA says the work was “first published on [date]” and the witness is
“a timestamped record of the work as it stood”; if the bundle is newer than the copy, that sentence
is misleading.

### 6.3 Tripwire / Perimeter

Lineup uses the selected app’s canaries (active + retired) and every ledger path, including synced
remote gateways. That part is well designed. It does not surface the ledger’s client attribution
(ip_hash, UA, path, body_sha) in the report screen; only the raw excerpt in the pack. The Ledger is
read once per body in `decodeSuspect` (`compare.go:155, 161` → `DecodeLedgers` → `readLedgers`), so a
flow with 200 bodies re-parses every ledger 200 times; a large ledger is a CPU cost on every run.

### 6.4 MCP

There is **no Lineup tool**. The MCP server offers `status`, `scan`, `list_findings`, `get_fix_plan`,
`add_app`, `protect`, `measure` (`mcp_tools.go:132-183`); `measure` lists Dragnet, Red Team, canaries,
fix ledger and Perimeter counts, but not lineup reports (`mcp_tools.go:275-360`). An agent cannot run
a comparison, read a report, or export a pack. Given the product story (“protects apps from AI
agents”), the agent-facing surface omits the feature that answers “someone copied me”.

### 6.5 Store / CLI

`lineup_reports` is one row per report: `app_id`, `suspect_url`, `suspect_root`, `created`,
`similarity`, `hits`, `report` JSON (`migrations/0007_lineup.sql:14-24`). Screenshots live under
`<data>/lineup/<id>/` (`lineup.go:665-670`). The row is written after the body and screenshots; a
failed shot write deletes the row and folder (`lineup.go:362-372`). There is no report schema
version, no `canaries`/`ledger`/`originalUrl`/`browser`/`formula` column, and no user-facing delete
route (only rollback uses `DeleteLineupReport`, `store/lineup.go:108`). Deleting an app cascades the
rows but leaves the screenshot directories.

The CLI (`lineup_cli.go`) mirrors the route, prints the report JSON to stdout, and can write the zip.
It is gated by the same licence, has no per-request consent for `--ai` (it relies on the setting
`consentPreview`), and a 6-minute deadline (`lineup_cli.go:188-189`).

---

## 7. Defect ledger

Severity: **P0** = wrong/misleading evidence or a dead-end for the main use case; **P1** = material
coverage/trust gap; **P2** = polish/performance.

| # | Sev | Where | Defect | Why it matters |
|---:|---|---|---|---|
| D1 | P0 | `lineup.go:473` | `Copied` only checks `len(Hits) > 0` or the blended score; `Tripwire.Sessions` is ignored | A key-order or one-served-id session (asserted/candidate) is thrown away; report 3 names the clone’s session and still says “not copied” |
| D2 | P0 | `Lineup.tsx:1010-1013` | `TripwireCard` early-returns on `hits.length === 0` with “that is what an independent app looks like”, hiding `sessions`/`candidates` | The screen contradicts the report JSON and the exported pack; the user sees “independent app” while the ledger ties the copy |
| D3 | P0 | `Report` (`lineup.go:108-120`), `core.go:1786-1794` | The report never records how many canaries were searched, or which ledger files were read | “0 hits” is indistinguishable from “0 marks looked for”; report 1/2/3 are exactly this |
| D4 | P0 | `core.go:1729-1744`, `lineup.go:108` | No formula/schema version; stored verdicts are never recomputed or labelled old | 48% is a pre-fix number; today’s code says 55%; the UI and pack present it as current |
| D5 | P0 | `pack.go:440-451`, `Lineup.tsx:913` vs `pack.go:294-296` | The notice counts a step comparable by status alone; includes 64 and phantom 0; says “0 identical, 32 unrelated” while printing 64 | A draft DMCA lists a screen with no screenshot as “identical” (report 1) and a 64 as a comparable distance (report 3); self-contradictory evidence |
| D6 | P0 | `pack.go:349-414` | `renderDMCA`/`renderAppStore` always assert infringement; no `if !rep.Verdict.Copied` gate | Exporting report 3 produces a notice that says “no copying found” and claims the suspect reproduces protected expression |
| D7 | P0 | `compare.go:57-60`, `capture.go:32,616` | “Page structure” is the mean of named and layout Jaccards, only the mean is stored, and the tree is truncated at 400 nodes in document order | A data-heavy clone loses named overlap (and rows beyond node 400) for reasons unrelated to structure; the user cannot tell which half moved or that truncation happened |
| D8 | P0 | `judge.go:202-215,247-260` | `filterCited` accepts a cited node if it appears on **either** side, and the match is a lowercased substring | A claim can cite the original’s label only (or a generic word) and survive; the “cite or discard” standard is not enforced on the suspect |
| D9 | P0 | `lineup.go:457-474` | 0.75 threshold with .3 a11y weight; pixel is capped by the 32 scale | For a11y .22 the maximum possible score is .7225 even with perfect AI claims; only a Tripwire hit can mark a data-heavy clone copied |
| D10 | P0 | `lineup.go:202-203`, `Lineup.tsx:484` | A folder suspect is refused without a running URL; no decode-only mode | Nightscope’s GitHub handoff dead-ends; a repo-only copy cannot be compared or packed |
| D11 | P1 | `core.go:2264-2272`, `store/nightscope.go:21-23` | The GitHub handoff returns only `root`; `hit.URL`/`hit.Repo` are dropped | The DMCA identifies the infringing material as a local clone path, not a public repo URL |
| D12 | P1 | `pack.go:304-307`, `Lineup.tsx:187-188` | `sessionForHit` requires `hit.Mark != ""` | v3 served-id hits (no Mark) and key-order hits never tie to a session in the UI/DMCA; the strongest signal is anonymous |
| D13 | P1 | `core.go:1742-1744`, `lineup.go:589-596` | Newest Witness bundle is attached on load; no chronology check | An old report can be “proved” by a bundle created after the copy; the pack’s “existed first” claim is unenforced |
| D14 | P1 | `pack.go:34-105`; `internal/evidence/pack.go:130-152,319-343` | Lineup’s zip is unsigned and has no manifest/chain/limitations, while a signed evidence pack exists | A recipient cannot verify the pack; the stronger artifact is unused |
| D15 | P1 | `capture.go:245-268,273-286` | `guardFlow` fails every cross-origin request | A SPA whose API is on another port renders empty; the data marks there are never seen; nothing says so |
| D16 | P1 | `capture.go:32,49,298,432-460,487-488` | 400 nodes, 8 steps, 6 nav labels, 1 MiB/body, 40 bodies/step, 8 MiB/flow, 24 KiB text; truncation/omission is silent | The report can look “clean” while large parts of the suspect were never read |
| D17 | P1 | `compare.go:155,161` | Live-path `DecodeLedgers` errors are ignored (`if err == nil`) | A corrupt/unreadable ledger turns every URL-only body into a silent skip; 0 hits again |
| D18 | P2 | `compare.go:155,161` → `decode.go:827` | The ledger is parsed once per body, not once per run | O(bodies × ledger) CPU on every comparison |
| D19 | P1 | `Report`/`Step` (`lineup.go:28-45,108-120`) | No original URL, browser, per-step timestamp, flow, canary set, ledger paths, or component scores | The report cannot be reproduced or audited; the pack’s numbers have no provenance |
| D20 | P1 | `lineup.go:499-524` | The hit summary uses `Hits[0]` and `Sessions[0]`, not the hit’s own session; “the two apps differ” framing | Multi-session reports can misattribute; a pixel-identical clone is described as “different” |
| D21 | P1 | `lineup.go:358`, `core.go:1892`, `store/lineup.go:66` | `Hits` column counts only `len(Hits)`; the list has no session/evidence column | The list row “0 Tripwire hits” hides a matched session forever |
| D22 | P2 | `store/lineup.go:108`, migration 0007 | No user-facing delete/retention; app deletion orphans screenshot dirs; no dedupe of identical runs | Three identical rows cannot be removed; storage grows; the history is confusing |
| D23 | P2 | `mcp_tools.go:132-183,275-360` | No Lineup tool; `measure` omits Lineup | Agents cannot trigger or read the takedown feature |
| D24 | P2 | `Lineup.tsx:1412` | Consent title says “Send screenshots and page text”, but only screenshots + a11y excerpts are sent | The consent copy is inaccurate about what leaves the machine |
| D25 | P1 | `Lineup.tsx:484`, `lineup.go:171` | A desktop app needs a URL and a browser; no native/binary path | The product claims desktop protection; Lineup is effectively web-only |
| D26 | P1 | `/api/apps` rows; `plans/lead/03-lineup.md:52-53` | The same logical app exists as two rows (web + source) with separate canary sets; Lineup never warns | The user can pick the row with no marks and get a false “clean” result (the three 48% reports) |
| D27 | P2 | `core.go:1859-1868` | Every run publishes a `KindScore` event with `Risk=similarity` and the suspect path | Lineup noise can appear in the activity/Perimeter feed as if it were an attack score |
| D28 | P2 | `capture.go:29,522-557` | Fixed 700 ms settle, viewport-only screenshot, no network-idle wait | Spinners/late content can be compared; a clone’s diff below the fold is invisible |
| D29 | P2 | `lineup.go:406,457,473` | `pHashScale = 32`, 0.75, 40/30/30 are magic numbers with no calibration | No way to justify a score to a reviewer or compare across apps |
| D30 | P2 | `judge.go:109-170` | Raw model replies are not stored; `dropped` is opaque | A claim cannot be traced; a disputed report cannot be re-read |

---

## 8. What “fully functional” requires

### Phase 1 — Make the number and the verdict honest (P0)

1. **Store the run’s inputs and a formula version.** Add to `Report`: `v`, original URL used,
   selected app id/name, canary count + values/hashes, ledger paths + line counts + head/tail chain
   hash, browser path/version, per-step timestamp + HTTP status, `pixel`, `compared`, `a11yNamed`,
   `a11yStructural`, `claimAvg`, `claimCount`. Leave the old bodies readable; label them “scored by an
   older version”.
2. **One comparable predicate.** `ok && both shots && distance < 64` must be used by `verdictOf`,
   `weightsSentence`, `evidenceLines`, and the UI’s “Steps compared”. Never print a distance for a
   screen with no shot; never call 64 “comparable”.
3. **Verdict consumes sessions.** `copied` = any hit **or** any asserted session (mark, key-order,
   two served ids) **or** a confident measurement (see 4). A candidate alone is “evidence, not
   proof” and should be surfaced but not asserted. If zero canaries were searched, the report must
   say “not looked for” and must not claim innocence.
4. **Recalibrate or stop calling it a verdict.** Either make the score a documented evidence index
   with components, or keep the badge but define it per signal (hit/session = proof; judge claims =
   opinion; pixels/structure = support). The design doc says “never verdicts”; the UI should not
   show one binary number as if it were calibrated.
5. **Fix the a11y measure.** Store the named/structural halves; cap by sampling rather than first-N
   document order; mask data cells (or weight structural higher); report truncation. A data-heavy app
   must not lose the layout signal because of its rows.
6. **Fix `filterCited`** to require the cited node on the suspect side (and ideally a cited region
   that exists there). Store a hash of the model reply or the raw reply for audit.

### Phase 2 — Make the evidence pack usable (P0/P1)

7. **Gate the notices.** Do not render a DMCA/App Store draft that asserts infringement when
   `Copied` is false or `Inconclusive` is true; show a “not enough evidence” draft instead.
8. **Use the signed pack.** Build Lineup’s export on `internal/evidence` (or embed its
   `pack.json` + Ed25519 signature + `ChainReport` + `Limitations`). It already answers “who copied
   us” and verifies on a machine that never heard of Sentinel.
9. **Add source excerpts.** For each hit, include a bounded excerpt of the file/body around the mark
   and the SHA-256 of the exact bytes; for a served id, include the ledger’s `body_sha` and path.
10. **Carry the public locator.** For a GitHub hit, store `repo URL` + commit + path; the DMCA must
    identify the public repo, not `~/.local/share/.../clones/...`.
11. **Fix the witness chronology.** Pin the bundle at run time; on load, never attach a newer one;
    check `bundle.Created <= report.Created` and (ideally) `<= suspect firstSeen`; otherwise say
    “no contemporaneous witness”.
12. **Add capture provenance.** Per-step timestamps, browser version, response status/hash, and a HAR
    or body hashes; the current pack cannot prove what the suspect served when.

### Phase 3 — Cover the real inputs (P1)

13. **Decode-only mode.** Run Tripwire on a folder (or a zip/bundle/HAR/text) with no live URL,
    produce a report with `steps: []`, `inconclusive: true`-style “capture not attempted”, and still
    build the evidence pack. This unblocks Nightscope’s GitHub handoff and desktop/binary copies.
14. **Cross-origin data.** Allow a configured API origin (or capture a HAR) so SPA data marks are
    seen; if blocked, list the blocked origins in the report.
15. **Report every skip.** Add a `Capture`/`Coverage` section: bodies omitted/truncated, response
    types not scanned, nav labels dropped, nodes/text truncated, bodies evicted, origins blocked.
16. **Desktop.** State that a native app is out of scope, or add a capture target (Electron dev URL,
    screenshot bundle import). Do not list desktop apps as supported without a path.
17. **One app identity / mark set.** Warn when the selected app has zero canaries; link the web and
    source rows or run against all canaries in the install (the Tripwire decode route already has an
    “all” fallback, `core.go:1676-1723`). Show the canary count next to the Run button.

### Phase 4 — Product/ops (P2)

18. Add MCP `lineup_run` / `lineup_report` / `lineup_export`, and include Lineup in `measure`.
19. Add report delete/retention, dedupe identical runs (same app/suspect/flow/result), and a
    “same suspect” group in the list.
20. Add a Nightscope → Lineup job (or a button that runs immediately after the clone) and a
    notification when a comparison finds a hit/session.
21. Fix the consent title (“screenshots and accessibility text”).
22. Parse the ledger once per run (`ledgerView` reuse) — D18.
23. Sanitize/store the original URL and suspect credentials; keep absolute roots.

### Tests that would have caught the P0s

- A report with `Hits == 0` and an asserted `Sessions` entry must not say “independent app” or
  “not copied”; the UI must render the session.
- A `LineupRecord` with zero canaries must record that fact and the summary must say “not looked
  for”.
- A stored report from the old formula must be labelled/versioned; `verdictOf` must not count a
  phantom distance 0 as comparable without both shots.
- `evidenceLines` and `renderHTML` must use the same comparable predicate; a 64 must never be
  printed as a comparable distance.
- `filterCited` must reject a claim whose only cited node is on the original side.
- A folder-only run must succeed (decode-only) with an honest “capture skipped”.
- A Nightscope GitHub handoff must carry the repo URL and not block on a missing suspect URL if
  decode-only is available.
- A `Hit` from a served id must tie to its session in the UI and the notice.

---

## 9. What works today (so it is not all negative)

- The capture pipeline is real and hardened: origin guard, dialog dismissal, per-flow timeouts,
  bounded bodies/text, one run at a time, sandbox unless root/container.
- Tripwire decoding is layered and honest about ambiguity: canary/mark, served ids (two promote),
  key orders (unique + non-sorted), candidates vs asserted sessions, `Skipped` for unread files.
- The AI judge is careful about hostile input (untrusted blocks, no tools, markup stripping,
  order-swapped runs, citation filter, batching, token budget) and the claims in report 16 are
  genuinely specific (“page intro and empty line-items copy”, 100%; “stacked card grid”, 96%).
- The report/pack architecture is clean: stored report is the single source, screenshots are
  id-scoped, the HTML is self-contained with no script, notices are drafts with bracketed identity.
- The demo hit case works: report 17/16 find 14 marks, name the session and the first-seen time, and
  the pack carries the ledger lines and the witness bundle. That is the seed of a real feature.

---

## 10. Reproduction appendix

All commands were read-only or isolated under `/tmp/lineup-LineupCode`; no product file was edited.

### Live state (GET only)

```sh
curl -s http://127.0.0.1:7710/api/apps | jq -r '.[] | "\(.id)\t\(.name)\t\(.kind)\t\(.url // .root)"'
for i in 1 3; do curl -s "http://127.0.0.1:7710/api/lineup/reports?appId=$i" | jq -c '.[]'; done
curl -s "http://127.0.0.1:7710/api/lineup/report?id=3" | jq '{steps,a11yJaccard,tripwire,verdict,witness}'
curl -s "http://127.0.0.1:7710/api/lineup/report?id=16" | jq '{verdict,stage2}'
curl -s "http://127.0.0.1:7710/api/tripwire/canaries?appId=1" | jq -c '[.[]|{value,kind,created}]'
for id in 1 3 17; do curl -s -o pack-$id.zip "http://127.0.0.1:7710/api/lineup/export?id=$id"; unzip -l pack-$id.zip; done
```

Diff reports 1 and 3 after deleting `id`/`created`: only `a11yJaccard`, `steps[4].phashDistance`,
`verdict.similarity` differ.

### Isolated decode (current code, real clone)

Built from the working tree (HEAD `12e67f7`; the lineup/tripwire sources cited here are unmodified —
`git status` shows only the untracked research docs) to `/tmp/lineup-LineupCode/sentinel-vantage`;
temp DB/data/ledger set via `SENTINEL_DB`, `SENTINEL_DATA_DIR`, `PERIMETER_TRIPWIRE_LEDGER`.

```sh
# One ledger order line: session s_eb73…, shape 11e0fd1d23e3baae (sha256 of sorted keys)
/tmp/lineup-LineupCode/sentinel-vantage tripwire decode demo/clone
# -> {"hits":[],"sessions":[{"session":"s_eb73fae708c32817",
#     "evidence":["key order of {category, stock, unit, sku, brand, leadDays, basePrice, name} records"], ...}]}

# Same folder, with the canary the clone actually carries:
/tmp/lineup-LineupCode/sentinel-vantage tripwire decode demo/clone --canary BM-9124-Q
# -> 14 hits, all with mark PUUFZKE5, plus the key-order session

# v3 served-id path (synthetic ledger): one id -> record hit + candidate;
# two distinct ids -> asserted session with "served ids AD-10222-L, AD-10254-U"
```

The decode reproduction is exact for report 3’s Tripwire block: 0 hits + one asserted key-order
session. The difference between that and the working report 17 is the canary list, not the folder.

### Arithmetic

```python
# report 3, old formula: mean(1-d/64) over 5 steps, blend 50/50 with a11y
0.5*((1-2/64)+(1-2/64)+(1-4/64)+(1-6/64)+0)/5 + 0.5*0.20872641509433962
# 0.4824882075471698

# report 3, current formula: 4 comparable steps, pixel scale 32
0.5*(1-14/(4*32)) + 0.5*0.20872641509433962
# 0.5496757075471698

# report 16, current formula with 11 protectable claims
avg = sum([1,.96,.96,.955,.95,.94,.925,.9,.9,.525,.425])/11   # .8581818
.4*(1-14/128) + .3*0.22072468874794454 + .3*avg
# 0.6799219520789288  (stored value, exact)
```

### Not run

Lineup was **not** run end-to-end against the user’s store: `POST /api/lineup/run` would write a
report and screenshots into the user’s data dir, which this audit must not touch, and a fresh DB is
locked by the Overclock gate. The isolated decode + the stored reports + the exported packs cover
the same code paths for the questions asked. The clone at `:8090` is down, so no fresh capture of the
original demo comparison was possible.

---

## 11. Audit limits

- The exact Dec 6 build is not in git history (`git log` shows no lineup commits in that window), so
  the old formula is reconstructed from the stored numbers and the current test comment, not from the
  old source.
- The a11y named/structural split is not stored, so the claim that the 21% is data-dominated is
  [INFERENCE] from the code and the 601-vs-2,000 catalog difference recorded in the Lineup task file
  (`plans/lead/03-lineup.md`, “Jaccard” decision); it cannot be proved from the report.
- The live ledger was read only through the core’s exports (pack 17’s `tripwire-ledger.jsonl`), not
  from `~/.local/share/sentinel`.
- The AI claims’ citations cannot be verified against the original/suspect trees because the trees are
  not stored; the claims are quoted as the model’s output, not as proved facts.

The stored screenshots this audit refers to are served by `GET /api/lineup/shot?id=&name=`; the
exported pack embeds them inline.
