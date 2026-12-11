# Lineup measured end to end on isolated real inputs

Read-only measurement of the current working tree (`12e67f7` + the uncommitted changes present when
the copy was made). Product code was not edited, no git state changed. Everything ran against a copy
of the repo under `/tmp/lineup-measure/repo`, a fresh SQLite store under
`/tmp/lineup-measure/state/sentinel.db`, a fresh data dir, and free ports (core 17710, Tradequote
18080 and a twin 18081, clone 18090/18091/18092, StudyForge 18100, Perimeter 18000/18001). The
user's stack on 7710/8080/8090 was never written; only read-only GETs to `127.0.0.1:7710` were used
for stored reports, canaries and licence status.

**One-line answer.** Lineup's engine is real and its data-first Tripwire proof works: on a clone that
copied the catalog through our own Perimeter it found the served record IDs, named the exact
Perimeter session, and exported a pack with the marks, the session's 39 ledger lines and two draft
notices. But the shipped comparison still reports the known Tradequote clone at **53% and "No copying
found"** when it has no folder, because the screenshot score (83%) and the accessibility score (23%)
are averaged 50/50 against a 75% threshold; the strongest agent signal in a URL-only run (a session
identified by record key order) does not move the verdict and is hidden by the screen. And the three
48% reports the user is looking at were made from the web registration of Tradequote (not
`Tradequote source`) with **no suspect folder**, so the record marks on pages 13–25 were never looked
at; the same clone compared from `Tradequote source` with `root: demo/clone` in the stored history
has **14 hits and the same session**.

---

## 0. Method (and why a harness, not the CLI)

The isolated store is Free, so the real headless path refuses before doing any work:

```
$ vantage lineup run --app Tradequote --url http://127.0.0.1:18091
lineup: lineup needs an Overclock licence (current plan: free)     # exit 3
$ curl -X POST :17710/api/lineup/run ...
HTTP 402 {"error":"lineup needs an Overclock licence (current plan: free)","feature":"lineup","plan":"free"}
```

The gate is `lineup_cli.go:91` and `core.go:1728`; the user's own running core also reports Free
(`GET :7710/api/license` → `plan:"free"`, `locked:[…,"lineup",…]`). To measure the engine rather
than the paywall, a small harness (`cmd/lineup-measure`, only in the `/tmp` copy) builds the same
`lineup.Options` the CLI builds (`lineup_cli.go:104-117`: canaries via `tripwire.ListForDecode`,
`Ledger: tripwire.LedgerPath()`, `Ledgers: tripwire.LedgerPaths()`) and calls `lineup.Run` with
`Client == nil` (AI judge off). The harness and its two measurement-only hooks in the copy are
described in Appendix A; they do not change any reported number.

Environment: Go 1.27.4, Chromium 158.0.8127.107, headless, 1280×900, five-step flow derived from
Tradequote's nav (`Home`, `New quote`, `Materials`, `Quotes`, `Settings`). One comparison at a time
(`runSlots`, `lineup.go:182`). All runs used Chromium; no cloud model was called.

---

## 1. Scenario table (current code)

`pixel` is recomputed from the report exactly as `verdictOf` does (`1 − Σdistance/(n·32)`,
`lineup.go:406,445`). `a11y named/struct` are the two readings `a11yJaccard` averages
(`compare.go:57-63`); `role-only` is an extra measurement-only variant (same 3-shingles with depth and
name removed). `Marks` is hit locations / distinct canary strings; the UI and report list count
locations, not marks.

| # | Scenario (original → suspect) | Sim | Pixel | A11y named / struct (role-only) | Marks (locations / distinct) | Session attribution | Time | Failures / notes |
|---|---|---|---|---|---|---|---|---|
| 1 | Tradequote `:18080` → same app on twin origin `:18081` | **100%** | 1.000 | 1.00 / 1.00 (1.00) | 0 / 0 | none | 13.7 s | none; `copied:true`; same-origin suspect `:18080` is refused before a browser starts (`ErrSameOrigin`, `lineup.go:217`) |
| 2 | Tradequote `:18080` → StudyForge `:18100` (unrelated) | **3.3%** | 0.000 | 0.00 / 0.133 (0.302) | 0 / 0 | none | 11.1 s | Home only; 4/5 steps `missing_control` (expected: same nav walked on both apps) |
| 3 | Tradequote `:18080` → agent clone `:18090`, **URL only** | **52.9%** | 0.828 | 0.081 / 0.380 (0.640) | 0 / 0 | none (isolated ledger has no old session) | 13.1 s | Settings `missing_control`; `copied:false` — a visually near-identical clone is called "no copying found" |
| 3b | same clone `:18090`, **folder + URL** | 52.9% | 0.828 | 0.081 / 0.380 | **2 / 1** (`192`) | none | 13.0 s | **false positive**: `copied:true`, summary "Tripwire mark 192 found in data/materials.json:4130"; see §5 |
| 4 | marked clone `:18091` + folder `/tmp/lineup-measure/clone-data-4` | 52.9% | 0.828 | 0.081 / 0.380 | **26 / 12** (11 record served IDs + `192`) | **`s_bf54fa5db293e167`**, first seen `2026-12-09T18:07:59.865Z`; evidence: key order + 11 served IDs; 39 ledger lines | 13.1 s | `copied:true`; pack → 6 files, 1,010,515 B; notices cite 26 locations including `192`; the session is in the summary and the pack's matched-sessions table |
| 4b | same marked clone `:18091`, **URL only** | 52.9% | 0.828 | 0.081 / 0.380 | 0 / 0 | **same session**, key-order evidence only; 39 ledger lines | 13.0 s | `copied:false`; the session is found but not counted; UI with 0 hits hides it (`Lineup.tsx:1010`) |
| 4c | marked clone `:18092` (same data, decoy moved to page 1), URL only | 52.1% | 0.813 | 0.081 / 0.380 | **6 / 1** (`EL-9832-R`, page text + 5 response bodies) | same session; key order in `sessions`, served-id in `candidates` (same ID twice) | 13.0 s | `copied:true`; proves URL-only can see a record mark only when it is in the captured first page |
| 4d | marked clone `:18091` + folder, **ledger path missing** | 52.9% | 0.828 | 0.081 / 0.380 | **2 / 1** (`192` only) | none | 13.2 s | `copied:true` for the wrong reason; 11 served record IDs become invisible without the ledger; no session |
| 5 | folder vs URL | identical stage 1 in every pair above | | | folder adds 26 vs 0 (marked); 2 vs 0 (unmarked) | folder+ledger: exact; URL-only: key order only | +~0 ms | folder decode is not a second capture; it reads the same suspect bytes |
| 6 | AI judge off | same numbers | | | | | same | `stage2:null`; weights 50/50 (`weightsSentence`, `pack.go:486`); no AI settings or network calls |

Additional failure-mode run: a dead suspect (`:18999`) produced five `capture_error` steps, `0%`,
`inconclusive:true`, correct summary, in 7.5 s — the "could not look" path is honest.

---

## 2. What each run actually reported (excerpts)

### 2.1 Tradequote vs itself, twin origin (100%)

```json
{
  "verdict": {"similarity":1,"copied":true,"inconclusive":false,
    "summary":"Screenshots and accessibility structure match closely (100%); no Tripwire mark was found in what was captured."},
  "a11yJaccard": 1,
  "steps": [{"name":"Home","status":"ok","phashDistance":0},
            {"name":"New quote","status":"ok","phashDistance":0},
            {"name":"Materials","status":"ok","phashDistance":0},
            {"name":"Quotes","status":"ok","phashDistance":0},
            {"name":"Settings","status":"ok","phashDistance":0}],
  "tripwire": {"hits":[],"sessions":[],"candidates":[],"ledger":[]},
  "stage2": null, "elapsedMs": 13694
}
```

A suspect on the *same* origin is refused: `lineup: the suspect has the original's origin; compare
it with a copy, not with itself`. So "100%" is only reachable by serving the same build on a second
origin; a normal user pointing at their own URL gets an error, which is the right safety behaviour
but means the scenario needs the twin. `copied:true` on a twin is a wording problem ("copying found"
for an identical app), not a measurement one.

### 2.2 Tradequote vs StudyForge (3.3%, unrelated)

```json
{
  "verdict": {"similarity":0.0332,"copied":false,"inconclusive":false,
    "summary":"No Tripwire mark was found: 4 screen(s) exist on one side only, and what was compared differs (3% similar)."},
  "steps": [{"name":"Home","status":"ok","phashDistance":38},
            {"name":"New quote","status":"missing_control","phashDistance":64},
            {"name":"Materials","status":"missing_control","phashDistance":64},
            {"name":"Quotes","status":"missing_control","phashDistance":64},
            {"name":"Settings","status":"missing_control","phashDistance":64}],
  "a11yJaccard": 0.0665, "elapsedMs": 11110
}
```

Only Home is comparable; the other four are the *same nav names* absent from StudyForge. The
`missing_control` status is correct and keeps them out of the pixel average. The unrelated Home
pHash distance (38) is above the 32 scale, so pixel clamps to 0; structure is 6.6% (role-only 30%,
the generic floor). This is good discrimination.

### 2.3 Agent clone, URL only (52.9%, "no copying found")

The clone is the repo's agent-built `demo/clone` (README: produced by an AI coding agent from the
scraped data, four screenshots and a rebuild prompt) with the pre-existing `data/` scraped on Dec 6.
It has no Settings screen.

```json
{
  "verdict": {"similarity":0.5292,"copied":false,"inconclusive":false,
    "summary":"No Tripwire mark was found: 1 screen(s) exist on one side only, and what was compared differs (53% similar)."},
  "a11yJaccard": 0.2302,
  "steps": [{"name":"Home","status":"ok","phashDistance":6},
            {"name":"New quote","status":"ok","phashDistance":6},
            {"name":"Materials","status":"ok","phashDistance":4},
            {"name":"Quotes","status":"ok","phashDistance":6},
            {"name":"Settings","status":"missing_control","phashDistance":64}],
  "tripwire": {"hits":[],"sessions":[],"candidates":[],"ledger":[]},
  "stage2": null, "elapsedMs": 13068
}
```

Sub-signals: pixel `1 − (6+6+4+6)/(4·32) = 0.828125`; a11y `(0.0808+0.3796)/2 = 0.2302`; the
verdict is `0.5·0.828 + 0.5·0.230 = 0.529`. The clone is a visual near-copy — 4–6 bits from
identical on every common screen — yet the score is 53% and below the 75% copied threshold
(`lineup.go:457,473`). The structure reading is what drags it down.

The measurement-only key variants for the same capture:

| a11y reading (3-shingles) | clone | unrelated | self |
|---|---|---|---|
| role+name+depth (the report's named reading) | 0.081 | 0.000 | 1.000 |
| role+name (depth removed) | 0.246 | 0.000 | 1.000 |
| role+depth (the report's structural reading) | 0.380 | 0.133 | 1.000 |
| **role only** | **0.640** | **0.302** | **1.000** |

The named table data makes the named reading measure *inventory overlap*, not layout; depth
differences (React component tree vs plain HTML) cut role overlap from 64% to 38%. The current
average of the two most fragile readings is the main reason a rebuilt clone scores 23%.

### 2.4 Marked clone, folder + URL (proof works)

Fresh chain: core on `:17710` → `POST /api/tripwire/generate {appId:1, ai:false}` (15 template
canaries) → `POST /api/maze/draft {appId:1}` (3 decoys) → `POST /api/maze/approve` (bundle in
`/tmp/lineup-measure/state/maze/Tradequote.bundle.json`) → Perimeter `:18000` upstream `:18080`,
admin `:18001`, `PERIMETER_APP=Tradequote`, isolated ledger → the repo scraper, 25 pages, 611 of
2001 rows, session **`s_bf54fa5db293e167`**, 11 distinct served record IDs in the ledger (39 lines
total). Perimeter flagged the session at level 2 for `data budget: 597 distinct records received`
(52 requests, risk 0.125, headless Chrome UA); the ladder was raised by the data budget, not by a
model verdict.

```json
{
  "verdict": {"similarity":0.5292,"copied":true,"inconclusive":false,
    "summary":"Tripwire mark DW-9832-M found in materials.json:3129; served to session s_bf54fa5db293e167 first seen 2026-12-09T18:07:59.865087131Z."},
  "a11yJaccard": 0.2302,
  "steps": [{"name":"Home","status":"ok","phashDistance":6},
            {"name":"New quote","status":"ok","phashDistance":6},
            {"name":"Materials","status":"ok","phashDistance":4},
            {"name":"Quotes","status":"ok","phashDistance":6},
            {"name":"Settings","status":"missing_control","phashDistance":64}],
  "tripwire": {
    "hits": [
      {"canary":"DW-9832-M","kind":"record","where":"materials.json:3129"},
      {"canary":"EL-36832-V","kind":"record","where":"materials.json:3379"},
      {"canary":"EL-9832-R","kind":"record","where":"materials.json:3629"},
      {"canary":"EL-9832-N","kind":"record","where":"materials.json:3879"},
      {"canary":"EL-9832-T","kind":"record","where":"materials.json:4129"},
      {"canary":"192","kind":"field","where":"materials.json:4171"}
      /* … 20 more locations, including the raw/materials-page-*.json originals … */
    ],
    "sessions": [{
      "session":"s_bf54fa5db293e167",
      "evidence":[
        "key order of {stock, category, unit, brand, leadDays, sku, name, basePrice} records",
        "served ids DW-9832-M, EL-36832-V, EL-9832-N, EL-9832-R, EL-9832-T, FL-36832-M, FL-9832-M, FL-9832-T, FL-9832-U, FN-9832-P, FN-9832-Q"],
      "firstSeen":"2026-12-09T18:07:59.865087131Z"
    }],
    "candidates": [], "ledger": [ /* 39 verbatim lines */ ]
  },
  "stage2": null, "elapsedMs": 13059
}
```

Facts that matter:

- **11 of 11 true record marks found**, at two or more locations each (merged catalog + the raw
  scraped bodies), plus the key-order evidence. The clone served the rows as stored, exactly the data-first
  case Tripwire v3 was built for.
- The 26 "hits" are 12 distinct strings: 24 locations are real record evidence (11 distinct served
  IDs) and the other two locations are the same noise value `192`.
- The evidence pack for this report contains `report.json`, `report.html`,
  `tripwire-hits.json` (26 locations), `tripwire-ledger.jsonl` (39 session lines), and both notices
  (1,010,515 B). The DMCA draft says "Tripwire canary marks … were found in the suspect" and lists
  all 26 locations, including `192`; it states the ledger excerpt is in the pack.
- The top summary is correct; the per-hit session column is **blank** for all 24 record hits because
  `sessionForHit` only joins on `hit.Mark` (`pack.go:304-323`) and v3 record hits have no mark. The
  pack's separate "Matched sessions" table does show `s_bf54…`, so the page contradicts itself. The
  same `sessionForHit` drives the UI's lead sentence and table.

### 2.5 URL-only vs folder (the same clone, same capture)

Same build, same suspect URL (`:18091`), same stage-1 numbers; the only difference is `Root`:

| | folder + URL | URL only |
|---|---|---|
| similarity / pixel / a11y | 52.9% / 0.828 / 0.230 | 52.9% / 0.828 / 0.230 |
| hits | 26 locations / 12 distinct | 0 |
| sessions | `s_bf54…` (key order + 11 served IDs) | `s_bf54…` (key order only) |
| ledger excerpt | 39 lines | 39 lines |
| verdict | `copied:true` | `copied:false` |
| run time | 13.1 s | 13.0 s |

URL-only is not blind to the ledger: `decodeSuspect` also runs over every captured JSON/HTML body
(`compare.go:129-170`), and the clone's `/api/materials` response carries the ledger's record key
order, so `s_bf54…` is named (`keyorder.go:26`). But it does not contain the marked rows because the
clone paginates and Lineup only captures the first page of the table; the decoy rows began on page
13 of 25. Moving one decoy row to the clone's first page (a copy of the data with `EL-9832-R`
first) made URL-only find it in page text and five response bodies: 6 locations / 1 distinct,
`copied:true`, same session — proof that the capture path works, but also that **coverage, not
detection, is the limitation** for URL-only.

Folder decode costs no measurable time; it reads the same bytes. Its value is complete coverage of
the data + raw bodies, not a second measurement. The unmarked clone (`demo/clone/data`, old v2
marks) with folder did find something: the generic canary `192` in `basePrice: 192.06` (see §5).

Without the ledger (environment pointing at a nonexistent file), the same folder run reports
**2 hits / 1 distinct (`192`) and no session**, and still sets `copied:true`. The 11 served record
IDs are only discoverable by scanning the ledger's `served` values (`decode.go:404-420`); delete or
rotate that file and the strongest proof becomes invisible. (The pack's stored ledger excerpt is the
mitigation for reports already made; this run had none.)

### 2.6 AI judge off

Every run above had `stage2:null`; the weights sentence is "Similarity weighs screenshots 50% and
page structure 50%; the AI judge did not run." (`pack.go:486`). No AI provider was configured and no
cloud call was made. The judge would reweight to 40/30/30 and could raise a claim from expression;
that path is unmeasured here by design. The CLI refuses `--ai` on a cloud provider without a stored
consent preview (`lineup_cli.go:134-138`), and no local model was available.

---

## 3. The user's three 48% reports, explained

Read-only from the running core (`GET /api/lineup/reports?appId=…`, `/report?id=3`,
`/export?id=3`):

- The three rows are reports **1, 2, 3** for app **1 “Tradequote”**, suspect
  `http://127.0.0.1:8090`, created 2026-12-06 13:05–13:07, similarity 47.8–48.2%, **0 hits**.
- Report 3: a11y **20.87%**, five steps with distances **2, 2, 4, 6, 64** (the 64 is the missing
  Settings screen), **0 hits**, **1 session** `s_eb73fae708c32817` by key order, ledger excerpt
  **0**, Witness bundle 4. `stage2:null`. Reports 1 and 2 are the same suspect with a11y **0** and
  distances **2, 2, 4, 6, 0**; under the old scale that is exactly `(1−14/320 + 0)/2 = 0.478125`,
  so the three are three captures of one wrong setup, not three different results.
- Why 48%: the stored report predates the current `pHashScale=32`/status handling. With the old
  scale of 64 and the missing Settings screen counted, `pixel = 1 − (2+2+4+6+64)/(5·64) = 0.75625`;
  `(0.75625 + 0.2087)/2 = 0.48249` — exactly the stored number. Under current code a current capture of the same
  app pair is **52.9%** (distances 6, 6, 4, 6, no Settings), still below 75%.
- Why 0 hits: the suspect was **URL only**; the clone's marked record rows live on pages 13–25.
  Also this clone is v2-shaped (marks like `BM-9124-Q-PUUFZKE5`), and app 1's canary set has six
  values, none of them that mark. The record rows were never in the captured first page.
- The same clone compared from the **source** app with a folder is in the stored history: report 12,
  app **3 “Tradequote source”**, suspect `:8090` + `root: demo/clone`, **68.9%** (old formula),
  **14 hits / 1 distinct mark** `BM-9124-Q-PUUFZKE5`, session `s_eb73…`, 2 ledger lines,
  `copied:true`. That is the comparison that would have produced the expected "someone copied my data"
  result.
- App 1's canary list via `GET /api/tripwire/canaries?appId=1` is six values (function, field,
  endpoint and sku: `resolveQuotaWindowV3`, `BindingCursorV8`, `/api/_v7/cursor-quota-TSY7`,
  `SN-4995-L`, …), with no record row; app 3's set is different. The two registrations of one physical app split the human-facing setup, and the
  app picker gives no hint that the source twin is the one that can decode the folder/ledger.

Exporting report 3 today shows the schema-evolution problem: the rebuilt notice lists five
comparable distances including 64, says "No Tripwire mark was found", and omits the matched session
entirely, while the stored verdict says 48% and the report carries a matched session. Evidence packs
must be built from what the run recorded, not recomputed with today's formula from an old shape.

---

## 4. What the screen shows for these reports

- The list row is `suspectLabel · date · similarity N% · N Tripwire hits` (`Lineup.tsx:826-831`);
  for report 3 that is exactly `http://127.0.0.1:8090 · … · similarity 48% · 0 Tripwire hits`.
- The big number is the 48%, and the badge says **"No copying found"** whenever `copied` is false
  (`Lineup.tsx:941-942`). Only the small print underneath states the 50/50 weights; the screenshot
  score is never shown, so a user sees four 2–6-bit distances and a 21% structure number and cannot
  tell why the answer is 48%.
- `TripwireCard` returns early when `hits.length === 0` with "No stored canary or watermark appears
  in the suspect. That is what an independent app looks like." (`Lineup.tsx:1010-1016`); the
  matched-session section is inside the `hits > 0` branch, so the session the engine found is not
  rendered. This is why the 48% report reads as "nothing found" even though the JSON has a session
  and the pack's HTML has a matched-sessions table.
- When hits do exist, the lead sentence/table session column uses `sessionForHit`, which requires
  `hit.Mark`; v3 record hits carry no mark, so a report whose summary correctly says "served to
  session s_bf54…" shows "— no session in the ledger matches this mark" in the card and a blank
  Session column in the table. The record hits are the main v3 evidence, so this is backwards.
- Hit counts are locations: report 12 says "14 hits" for one distinct canary found in 14 files;
  our marked run says "26 hits" for 12 distinct strings. The number is defensible as "places" but
  reads as "proofs".

---

## 5. False positive: a generated canary that is not a watermark (`192`)

The template canary generator produced, among the 15, a `config` value **`192`**
(`POST /api/tripwire/generate {ai:false}`). It is not planted in the app: its occurrences in `demo/tradequote` are ordinary data
(`basePrice: 192.06`, `basePrice: 192.77`, `stock: 192`). The clone copied that
catalog, so a folder decode finds `192` in `materials.json` and in a raw page:

```
"hits":[
 {"canary":"192","kind":"field","where":"data/materials.json:4130"},
 {"canary":"192","kind":"field","where":"data/raw/materials-page-018.json:1"}],
"sessions":[], "verdict":{"copied":true,"summary":"Tripwire mark 192 found in data/materials.json:4130."}
```

Consequences observed:

- The unmarked agent clone (no matching mark, no session) is reported **Copied**, and the exported
  DMCA draft claims "Tripwire canary marks planted in the original app were found in the suspect"
  with `192` as the only evidence. That is a false takedown claim generated by our own tool.
- The cause is structural: `lineup.Options.Canaries` is `[]string` (`lineup.go:129`), so the stored
  kind is lost; `kindOf` re-infers from the text (`decode.go:287`), labels `192` as `field`, and no
  length/entropy/uniqueness check exists. `findHits` only requires identifier boundaries
  (`decode.go:569-603`), and `Copied` is `len(hits) > 0 || similarity ≥ 0.75` (`lineup.go:473`), so
  one generic value is enough.
- The same value in a clone with the ledger present is a minority of the evidence (1 of 12 distinct)
  and does not change the session; without the ledger it is the *only* "evidence" and still flips
  the verdict. Both outcomes are wrong for the same reason.

The 14 other generated values did not appear in the clone (`grep` in the clone data: 0 occurrences;
these include four record canaries this session never served). The record evidence that did survive
is the ledger's 11 served IDs, not the canary strings — which is the data-first premise of Tripwire
v3 (`docs/superpowers/specs/2026-12-08-tripwire-v3-design.md`): rows a flagged session received
survive a clone, code/text marks do not. The problem is specifically the generic numeric config
template, not the data-first design.

---

## 6. Signal quality: what discriminates, what is noise

| Signal | Self | Agent clone | Unrelated | Verdict |
|---|---|---|---|---|
| Screenshot pHash (per step, 0–32) | 0 | 4–6 | 38 | **Strong.** Monotonic, robust to markup, catches the rebuilt clone. Primary positive signal. |
| A11y named (role+name+depth) | 1.00 | **0.081** | 0.000 | **Noise for rebuilt/data apps.** Measures inventory overlap; a cloned table with copied data still differs if labels/rows differ. |
| A11y structural (role+depth) | 1.00 | **0.380** | 0.133 | **Weak.** Depth differences between frameworks dominate. |
| A11y role-only (diagnostic) | 1.00 | **0.640** | 0.302 | Better, but still not high; use only as corroboration, not half the score. |
| Tripwire v3 served record IDs + ledger | — | 11/11 found, exact session | 0 | **Decisive** when folder + ledger. No false record hits observed. |
| Record key order + unique ledger session | — | found session in URL-only | 0 | **Moderate.** Good corroboration, weak alone (one session + a shared schema can collide); currently ignored by the verdict. |
| Text/code/storage/CSS canaries | — | 0/13 in clone | 0 | **No value for agent rebuilds**; keep for source copies, not for clone-of-data claims. |
| Generic numeric canary (`192`) | — | false hit | false hit in copied data | **Harmful**; must never be treated as a mark. |
| AI judge (off here) | — | unmeasured | unmeasured | Unknown; needs consent + vision model, and its claims are expression-only. |

The threshold interaction is the central calibration problem: `pixel 0.828` alone says "near copy";
`a11y 0.230` says "not much in common"; the average says 53% and the 75% rule says not copied. The
same formula gives 100% for an identical twin and 3% for an unrelated app, so it is not broken
everywhere — it is broken precisely for the case Lineup exists to handle: an agent rebuild that
copies the data and the look but not the DOM.

---

## 7. Recommendations, in priority order

**P0 — make the user's setup produce the right comparison**

1. **Prefill/pick the source app when a folder exists.** The same app is registered twice
   (`Tradequote` web and `Tradequote source` desktop). Make the Original picker show which app has a
   root/canary set, link twins that share URL/root, and warn that a URL-only comparison cannot see
   marked rows beyond the captured page. The existing history already contains the correct
   comparison (report 12: 14 hits, same session) next to the three wrong ones (0 hits).
2. **Do not require the user to choose between "URL" and "folder" for a local suspect.** If a root
   is available, use it automatically; if only a URL is available, say in the report exactly which
   pages/bodies were captured (a scan manifest) and offer a "crawl all table pages" mode that
   fetches e.g. `/api/materials?page=1..N` through the same origin guard. Our first-page experiment
   shows the single missing piece is coverage, not detection.
3. **Resolve the licence gate for the demo.** On this install the core is Free and a new run is
   `402` (verified on the isolated core and by GET on the user's core). Either grant Overclock for
   the demo profile, add an explicit developer licence, or make the screen state the gate before the
   user fills the form. Stored reports remain readable, which is why the screen "looks" like it works.

**P0 — stop false proof**

4. **Reject generic canaries at generation and decode.** Keep the canary kind; require records/SKUs
   to be long enough and absent from the app's own data; never treat a bare numeric/short config
   value as a mark. Until then, require a session attribution or at least two distinct high-entropy
   marks before `Copied` and before the notice says "canary marks".
5. **Make the verdict depend on attribution, not only hit count.**
   `Copied: hits > 0 || similarity ≥ 0.75` is too easy to flip and too hard to flip. A single v2
   `-MARK8` mark is proof; a single bare canary occurrence or one served ID is not. Model three
   states: `proof` (mark, two served IDs, or mark+session), `attributed` (unique key order + ledger,
   or one served ID), and `similar` (visual/structure score). The decoder already distinguishes fact
   from candidate (`decode.go:404-420`; `promoteServed`, `decode.go:695`, needs two) — the verdict
   should too.

**P1 — calibrate and expose the score**

6. **Show the sub-signals and stop averaging the two fragile a11y readings.** At minimum display
   pixel, named, structural (or role-only) and the threshold. Consider a verdict rule like
   `pixel ≥ 0.8 and ≥3 comparable steps` → "visually near-identical" (with confidence), independent
   of a11y; a11y then corroborates rather than vetoes. If a single score is required, weight pixel
   higher (our clone would be 73–75% with role-only a11y at 60/40, versus 53% now).
7. **Treat key-order attribution as visible evidence.** In URL-only runs the engine already names
   `s_bf54…` from `/api/materials` alone; report it as "attributed session (key order)" and include
   it in the summary/notice. Do not call it proof by itself: with one ledger session and a shared
   schema it can collide, so combine it with served IDs when present and mark it "candidate" when
   alone.
8. **Deduplicate the counts and fix v3 joins.** Report "12 marks in 26 places", not "26 hits". Make
   `sessionForHit` join record hits through the session's `served ids` evidence (or through the
   hit's canary being in that list), not only `hit.Mark`. Render sessions even when hits are zero,
   and merge a session that appears in both `sessions` and `candidates`.

**P1 — make the evidence pack tell the truth**

9. **When hits are zero, the notice must not claim there is no watermark if a session was matched.**
   Add a paragraph for key-order/attributed sessions (session ID, first seen, ledger lines) and list
   the distinct marks, not every location. Never include a generic value like `192`.
10. **Build old-report packs from the stored report, not today's formula.** The 48% report's export
    lists five comparable distances including 64 and contradicts its own verdict. Normalise
    `status:""` to `ok` and exclude `PHashDistance >= 64` when rendering (the verdict already does),
    or keep the stored verdict and label the pack "legacy report".

**P2 — durability and demo hygiene**

11. **Ledger loss erases the strongest proof.** Warn in the report when no ledger was readable and a
    folder was decoded ("record marks cannot be attributed"). Keep the stored excerpt (already
    done); consider writing the served IDs into the report's hits even when no session is resolved,
    with an explicit "unattributed" kind, so a later ledger can still tie them.
12. **Fix the scraper metric.** `scrape_for_clone.py` reports `decoyRowsCaptured: 0` because
    `row_is_decoy` expects a v2 four-segment SKU (`scrape_for_clone.py:99-107`); v3 decoys are
    ordinary three-segment IDs (`EL-9832-R`). The run actually captured 11 served IDs (10 in the
    merged catalog, 1 raw-only). A demo that says "0 decoys" while the ledger says 11 is misleading.
13. **Store per-step signal detail in the report** (pixel, named, structural, role-only, captured
    URLs/bodies) so a reviewer can audit why a number came out the way it did; right now the UI can
    only show the combined a11y and the distances.

---

## 8. Limits

- One machine, local loopback apps, Chromium 158 headless; five-step flow. Times are wall-clock from
  the harness (`elapsedMs`) and include two browser launches; expect CPU/load variation.
- The clone is ours (the repo's agent-built artifact plus a fresh scrape through our Perimeter). It
  is a realistic data-first clone, not a population sample; no claim about how often real copiers
  keep marks.
- No paid/cloud AI was called; stage 2 is unmeasured. No remote Perimeter ledger sync was exercised
  (the local ledger path only).
- The multi-session ambiguity path (`Candidates`) was not stress-tested; only one Perimeter session
  existed. The key-order collision risk is inferred from `keyorder.go` (one unique non-sorted order
  is promoted to a session), not measured against a second app with the same schema.
- Old stored reports come from an older code shape; their numbers are quoted from the core, and the
  48.2% arithmetic is a reconstruction from the stored distances (it matches the stored number
  exactly).

---

## Appendix A — harness and run configuration

The copy added only:

- `cmd/lineup-measure/main.go` — opens `SENTINEL_DB`, resolves the app, calls
  `tripwire.ListForDecode`, builds the same `lineup.Options` as the CLI, calls `lineup.Run`, prints
  `{report, elapsedMs, derived}` as JSON; `--export`/`--report-id` build an evidence pack.
- `internal/lineup/measure_export.go` plus two no-op-unless-set hooks in `a11yJaccard` — pass the
  named/structural readings and four diagnostic key variants to the harness. No product behaviour
  changes; the hooks are nil in the real binary.

Environment for every run:

```
SENTINEL_DB=/tmp/lineup-measure/state/sentinel.db
SENTINEL_DATA_DIR=/tmp/lineup-measure/data
PERIMETER_TRIPWIRE_LEDGER=/tmp/lineup-measure/data/tripwire-ledger.jsonl
XDG_DATA_HOME=/tmp/lineup-measure/state/xdg
SENTINEL_CORE_ADDR=127.0.0.1:17710
SENTINEL_CHROMIUM=/usr/bin/chromium
```

Servers: Tradequote `:18080` and `:18081` (`-seed seed/materials.json -web web/dist`), clone
`:18090/18091/18092` (`-data <dir> -web web`), StudyForge `python3 -m http.server 18100` in `dist`,
Perimeter `:18000` upstream `:18080` with the approved bundle. The isolated core created app 1
(`Tradequote`, web, url `:18080`, root `demo/tradequote`), app 2 (`Tradequote web twin`, web, url
`:18080`, no root) via `POST /api/apps`; canaries and the Maze bundle via the core API with
`ai:false`.

## Appendix B — artifacts (removed after the run)

During measurement the following existed under `/tmp/lineup-measure/` and were deleted after the
report was written: the repo copy, the isolated DB/data/ledger/Maze key and bundle, the fresh scrape
(`clone-data-4`, `clone-data-4-first`, 25 pages each), the harness binaries, and the per-run
`logs/m2-*.json`, `m3-*.json`, `m4-no-ledger.json`, `m5-dead-suspect.json`, `s4-pack.zip`,
`falsepositive-pack.zip`, and `user-report3.zip`. Nothing outside this report was written in the
repository; no user state was changed.
