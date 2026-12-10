# Lineup / Copies — functional audit and information architecture

Read-only audit of `Copies` as a user: `screens/Lineup.tsx`, `screens/Nightscope.tsx`,
`screens/Witness.tsx`, their shared components, `lib/api.ts`, and the shell that mounts them.
The user's running core was read with GETs only (`:7710`); one isolated copy of the current
frontend was served next to it through a GET-only same-origin proxy (no POST could leave the
browser), and headless Chromium took the screenshots listed in Appendix B. No repo file other
than this one was written.

Verdict in one line: **Lineup is a real comparison engine with a real evidence pack and two
draft notices, but the screen is a form bolted onto a report: it has two app pickers that
disagree, an older report that it misreads as "0 of 5 steps, no capture" and shows broken
images, a Tripwire card that contradicts the pack it exports, one action (download), a lead
handoff that forgets where it came from, and no path to the Witness proof it cites. The feature
the copy promises — "review the draft notice before sending" — is not on screen at all.**

---

## 0. Bottom line

1. **Two app pickers, two answers.** The shell's `APP` selector and Lineup's `ORIGINAL`
   chips are independent state (`App.tsx:533-556`, `Lineup.tsx:279-283`). Measured: with the
   shell on **StudyForge**, Lineup still had **Tradequote** checked; picking **Horus** in
   Lineup left the shell on StudyForge. Nightscope repeats the same pattern
   (`Nightscope.tsx:363`, `:575-588`), while Witness uses the shell's selection
   (`Witness.tsx:77`). Within one group, two screens follow two different rules.
2. **The stored reports the user is looking at are misread by today's UI.** All three rows are
   the same suspect (`http://127.0.0.1:8090`), 48%, 0 hits. Opening the newest shows
   **"Steps compared 0 of 5"**, **"no capture"** on every step, and the explanation "No step
   was captured on both sides, so similarity is the accessibility overlap alone" — while the
   same report lists pHash distances `2, 2, 4, 6, 64` and an accessibility overlap of 21%.
   Cause: older reports carry `status: ""`, and the UI uses `s.status ?? 'ok'`, which keeps
   `""` (`Lineup.tsx:913`, `:1190`); the core's documented rule is that `""` reads as `ok`
   (`lib/api.ts:760-770`, `internal/lineup/lineup.go:424-439`).
3. **The screen and its own export disagree about the Tripwire result.** Report #3 has
   **0 hits but 1 matched session** (`s_eb73fae708c32817`, evidence: key order of the materials
   records). The screen says "No stored canary or watermark appears in the suspect. That is
   what an independent app looks like" (`Lineup.tsx:1010-1016`) because sessions render only
   inside the `hits > 0` branch (`:1090-1121`). The exported `report.html` from the same core
   prints **"Matched sessions"** with that row — verified by downloading
   `/api/lineup/export?id=3`.
4. **The one action is a download; the promised action surface is missing.** After a comparison
   the only control is "Export evidence pack" (`Lineup.tsx:897`). The pack already contains
   `notice-dmca.md` and `notice-appstore-5.2.md` plus the Witness bundle (verified: 6–7 files
   in the two packs), but the UI never names them, never previews them, and has no link to the
   Witness proof it cites in the header.
5. **On this install Run Lineup would answer 402** (not triggered; the gate is in HEAD and the licence is free — Appendix C). `/api/license` reports
   `{"plan":"free","active":false,"locked":["hosted_perimeter","nightscope","lineup","cloud_ai"]}`,
   and `POST /api/lineup/run` checks the entitlement before reading the body
   (`core.go:1748-1754`). The UI has no licence awareness (`grep` finds none in any screen
   except Overclock) and maps 402 to the generic "Try again… the core log on :7710" hint
   (`Lineup.tsx:78-97`). `api.license()` and `licenseUnlocked()` already exist
   (`lib/api.ts:2326`, `:1145`) — this is frontend-only work.

---

## 1. Inventory — what is on screen, block by block

### 1.1 Shell, Copies group (`App.tsx`)

| Element | Where | What it does | Verdict |
|---|---|---|---|
| `h1` "Copies" + "Find copies and act on them" | `App.tsx:519-528` | Group title | Keep |
| Section tabs Nightscope · Lineup · Witness with one-line questions | `App.tsx:110-125`, `components/SectionTabs.tsx` | Sub-navigation | Keep; the questions are good ("Tell me when someone copies", "Help me act", "Prove it is mine") |
| `APP` select (`aria-label="App"`) | `App.tsx:533-556` | One selection for the whole shell | Keep, but make Copies actually use it (see §1.2, §5.1) |
| `+` Add app | `App.tsx:558-566` | Works | Keep |
| Per-screen `h1` | `Lineup.tsx:500-507`, `Nightscope.tsx:518-521` | Repeats the tab name | Remove: Dragnet, Tripwire, Carbon, Perimeter, Witness have no own `h1` |

The tab order implies Nightscope → Lineup → Witness. Semantically Witness is an *input* to
Lineup (its bundle is what the pack cites as "you had it first"), not a third step after it.
The IA doc fixed this order; §5.4 keeps it but makes the dependency explicit instead of
reordering.

### 1.2 Lineup — the form (`Lineup.tsx:530-708`)

| Element | Where | What it does | Problems |
|---|---|---|---|
| `Original` chips (one per app, `aria-pressed`) | `:538-563` | Picks the app compared | Duplicates the shell picker, disagrees with it, and grows with the app list (9 apps wrap to 2 rows at 1280 px — screenshot 08). Private state also resets to `apps[0]` on every tab switch |
| `Original URL` (only for folder apps) | `:565-590` | Where the folder app is served, needed by capture | Asked on **every** run (never remembered), and not stored in the report, so the comparison is not reproducible |
| `Suspect` type `URL` / `Folder` | `:590-617` | Picks the suspect kind | Implemented as `role="tablist"`/`role="tab"` with no `tabpanel` and no `aria-controls` — a segmented control, not tabs |
| Suspect input (label `sr-only`) | `:619-650` | The URL or folder | No visible label; placeholder is the only instruction. Value is lost on tab switch (measured) |
| `Browse…` for folders | `:644-649` | Native folder picker | Keep |
| `Suspect running URL` (folder only) | `:651-675` | Where the cloned folder is served | Keep, but same "not remembered" issue |
| `Use AI judge` switch | `:212-268`, rendered `:675-690` | Enables stage 2 | Copy duplication of `AiTriageToggle`; label reads "Use AI judge off"; note is right-aligned inside a 24 rem box on the left, so it appears as an orphaned caption mid-page (screenshot 03). Dragnet's identical toggle sits next to the primary action |
| `Run Lineup` + blocked reason | `:683-701`, `:481-496` | Starts the run | The reason list is good (offline/app/URL). No duration estimate for a 1–6 minute run. A 402 has no dedicated reason |
| Offline banner, no-apps card | `:511-530` | States | Good |
| `runProblem` / `listProblem` alerts | `:710-755` | Errors | 402 and same-origin are not mapped; both fall to "Nothing was uploaded. Try again…" |
| `stage1Offer` strip | `:717-737` | Offered after declining the cloud consent | The dialog's "Not now" then requires a second click; "Not now" reads like cancel |
| Consent dialog | `:1390-1441` | Names exactly what leaves: one screenshot per step, accessibility text | Keep; it is the best copy on the screen |

Notes on state: Lineup is unmounted whenever the sub-tab changes (`App.tsx:573-590`,
`AnimatePresence` keyed by `group/sub`). Measured: typing a suspect, visiting Nightscope and
coming back leaves the suspect field **empty** and the Original reset to the first app.

### 1.3 Lineup — the report (`Lineup.tsx:758-781`)

| Element | Where | What it does | Problems |
|---|---|---|---|
| Report header: `app vs suspect`, date, `report #id`, Witness digest, Export | `:863-900` | Context + the one action | Appears directly under the form with no boundary or heading; the form stays above it. "Witness digest" is 16 hex chars with a tooltip; it is actually a snapshot *taken before the run* (report #3: bundle 4, Dec 6 11:24), so the date, not the digest, is the meaningful part |
| Verdict card | `:904-983` | Big %, badge, summary, `dl` of a11y / steps / hits / claims, weights sentence | See defect (2): `Steps compared 0 of 5` for older reports, and a false explanation. Jargon: "a11y Jaccard". The screenshot score (the number the user would recognise) is not shown as its own figure — only the raw distances are, further down |
| Tripwire card | `:987-1165` | Hit table, lead sentence, sessions, candidates, skipped files | Sessions hidden when hits = 0 (contradicts the pack). "A mark ties a copy to the session that took it" is false for key-order-only sessions, which is exactly the state of report #3 |
| Steps card | `:1168-1234` | Per-step screenshots + pHash distance | Older reports show "no capture" on every step; 404 screenshots render a broken-image glyph instead of the dashed "No screenshot" placeholder; no scale (the pack says "32 = unrelated", the card says only "higher is less alike"); "Settings" step with distance 64 shows "no capture" even when the suspect simply lacks the screen |
| `Shot` | `:1236-1264` | `<img>` from `/api/lineup/shot` | No `onError` fallback; report #3's files are gone (core answers 404), so the user sees broken images that look like a page bug |
| Stage 2 card | `:1273-1388` | Claims table with protectability + evidence | Good table; the empty state ("Turn on Use AI judge and run it again") offers no way to do that from the report |
| Past reports | `:783-846` | Newest-first list, Open per row | Three rows read identical: same URL, same 48%, same 0 hits; only the minute differs (2:05, 2:06, 2:07). No outcome badge, no suspect kind, no AI/lead marker, no grouping by suspect |

### 1.4 Nightscope (`Nightscope.tsx`)

| Element | Where | What it does | Problems |
|---|---|---|---|
| `Run now` + last-sweep line | `:522-545` | Gated sweep | On a free plan it is enabled and answers 402; `readProblem` has no 402 case (`:36-72`) → misleading hint |
| `APP` chips | `:575-588` | Private app choice | Same duplicate-picker problem; hits load for a different app than the shell shows |
| Sources row | `:591-616` | Enabled/disabled sources | Renders raw env var names ("set SENTINEL_GITHUB_TOKEN (or GITHUB_TOKEN)…") to an end user; three of the four sources are off on this install |
| `lastResult` banner | `:618-638` | Run outcome + notification | Good |
| Hit rows | `:97-172` | Badge, source, title, URL/path, canary, snippet, first/last seen, Open, Open in Lineup | Good separation of canary vs lookalike. "Open in Lineup" is honest for GitHub hits (clones the repo), but for an App Store lookalike the core returns the listing URL as the suspect (`core.go:2249-2266`) and the button still says "Cloning…" (`:164`), then Lineup will capture `apps.apple.com`. The badge also prints the iTunes search score as "100% similar" (`:106-109`) — a name match, not a comparison |
| `Alerts and scope` | `:246-360` | Webhook, ignore repos, own listings, interval | Good, plain-language; could host the source configuration instead of the env-var row |

Live state: 2 hits, both `lookalike` from the iTunes source (TradeQuote Pro / Tradequote);
GitHub code, GitHub repos and web search are disabled for lack of tokens/keys. No canary hit.
That is why the demo's "tell me when someone copies" story currently has no mark to show.

### 1.5 Witness (`Witness.tsx`)

| Element | Where | What it does | Problems |
|---|---|---|---|
| Take snapshot | `:240-260` | Hashes and timestamps | Good |
| Timeline of snapshot cards | `:325-462` | FreeTSA + Rekor badges, digest, Verify, Details | 12 cards for 3 distinct contents (9 share `aa764e35…`, 2 share `4a0fcc…`); nothing says "same content as above" |
| Verify + VerifyPanel | `:421-450`, `:501-560` | names which files changed | Good |
| `Evidence pack` panel | `Witness.tsx:467-471`, `components/EvidencePanel.tsx` | Builds/verifies a *session attribution* pack (ledger + mark + timestamp) | The third artifact called "evidence pack" on the same group's screens (Lineup's export is also "evidence pack"). It sits under the snapshot timeline although it is about a copied session, not about the app's own history |

---

## 2. What the live install actually shows (2026-12-09, read-only)

### 2.1 The three identical past comparisons

`GET /api/lineup/reports?appId=1`:

```
id 3  created 2026-12-06T13:07:22Z  suspect http://127.0.0.1:8090  similarity 0.482488  hits 0
id 2  created 2026-12-06T13:06:45Z  suspect http://127.0.0.1:8090  similarity 0.478125  hits 0
id 1  created 2026-12-06T13:05:40Z  suspect http://127.0.0.1:8090  similarity 0.478125  hits 0
```

They are three runs of one comparison against `demo/clone` (the agent-built Tradequote) made
inside two minutes. The list shows exactly what differs (the minute) and nothing about what
each run found. There is no grouping, no outcome badge, no way to delete a throwaway run.

### 2.2 The report the user opens (#3)

`GET /api/lineup/report?id=3`:

```json
{"a11yJaccard":0.2087,"verdict":{"similarity":0.4825,"copied":false,"inconclusive":false},
 "steps":[{"name":"Home","status":"","phashDistance":2},{"name":"New quote","status":"","phashDistance":2},
          {"name":"Materials","status":"","phashDistance":4},{"name":"Quotes","status":"","phashDistance":6},
          {"name":"Settings","status":"","phashDistance":64}],
 "tripwire":{"hits":[],"sessions":[{"session":"s_eb73fae708c32817",
   "evidence":["key order of {category, stock, unit, sku, brand, leadDays, basePrice, name} records"],
   "firstSeen":"2026-12-06T12:51:11.96Z"}]},
 "stage2":null,"witness":{"id":4,"created":"2026-12-06T11:24:47Z"}}
```

- `GET /api/lineup/shot?id=3&name=step-01-original.png` → **404** (all named screenshots are
  gone). Report #17's shots → 200. So the report body names files this machine no longer has,
  and the UI has no missing-file state.
- The UI renders that as **"Steps compared 0 of 5"**, every step "no capture", and the
  sentence "No step was captured on both sides…".
- The **48% is not reproducible with today's weights**. The screen and the pack print
  "screenshots 50% and page structure 50%". With the stored numbers today's formula gives
  `0.5·(1 − (2+2+4+6)/(4·32)) + 0.5·0.2087 = 0.5497` (55%), not 48.25%. The stored 48.25% is
  exactly the *older* formula: mean of `1 − d/64` over all five steps including the 64
  (`0.75625`) × 0.5 + 0.5·0.2087264. Checked on reports 1 and 2 too (`0.95625` → `0.478125`).
  The comparison #17 (14:16, after the change) *does* reproduce today: `0.5·(1−14/128) +
  0.5·0.22072 = 0.55567`, the stored value. So the number under an old report and the method
  sentence over it come from two different builds; the evidence pack repeats the current
  sentence over the old number.
- The exported HTML for the same report says "over 5 comparable screen(s)… 2, 2, 4, 6, 64"
  and prints the matched session, i.e. **the pack and the screen disagree on both the step
  count and the Tripwire finding**.

### 2.3 A comparison that works (#17, `Tradequote source` vs the clone)

`copied: true`, 14 hits of `BM-9124-Q-PUUFZKE5`, one session, similarity 0.5557, four of five
steps captured, one "missing_control". This is the report the screen is designed around, and
it reads well: the lead sentence names the mark and the session, the table gives file and
line, the pack's DMCA draft quotes them. The draft repeats that one mark once per file — 14
near-identical bullets; grouping by mark and listing the locations would read better in a
legal document. The gap is everything around it: no link to the
session in Perimeter, no link to the Witness bundle, no visible draft, and the original's
address is not recorded anywhere (the pack names the app but not `localhost:8080`; the
suspect root is stored as the relative `demo/clone`).

### 2.4 Gate

`GET /api/license` → free, all four features locked. `POST /api/lineup/run` checks the
entitlement first (`core.go:1748-1754`) and `requireFeature` returns `errLocked` for a free
plan (`entitlement.go:54-67`). Nightscope's `run` is gated the same way (`core.go:2017`).
Neither screen reads the licence; the user only finds out after filling the form.

---

## 3. Defects, ranked

| # | Severity | Defect | Evidence | Fix |
|---|---|---|---|---|
| D1 | **High** | `status: ""` read as not-ok → "0 of 5", "no capture", false weight sentence | `Lineup.tsx:913`, `:1190`; core's rule `internal/lineup/lineup.go:424-439`; screenshot 02 | `step.status === '' \|\| step.status === 'ok'`; count `missing_control` separately as "1 only on the original" |
| D2 | **High** | Two app pickers that disagree and one that resets | measured; `App.tsx:533`, `Lineup.tsx:279`, `Nightscope.tsx:363` | One selection from `useAppSelection` in all three screens |
| D3 | **High** | Tripwire hides matched sessions when hits = 0; copy calls the app independent | `Lineup.tsx:1010`, `:1090`; pack shows the session | Render hits and sessions independently; change the copy when `sessions.length > 0` |
| D4 | **High** | 404 screenshots render broken images | core 404 for id 3; `Shot` has no `onError` (`:1236`) | `onError` → same dashed placeholder, with "The screenshot is no longer on this machine" |
| D5 | **High** | Promised draft notice is not on screen | canonical copy `features.tsx:37-41`; pack contains both drafts; Lineup has no action | Add a "Draft notices" card (needs a text endpoint, §7.4) |
| D6 | **High** | 402 handled as a generic error; feature looks broken on a free plan | `/api/license`; `Lineup.tsx:78-97`; `Nightscope.tsx:36-72` | Read `api.license()`; show an Overclock strip with a link to Settings → Overclock; disable with a reason |
| D7 | **Medium** | Numbers under old reports do not match the stated method | arithmetic in §2.2 | Store the sub-scores + method version in the report; print them; or recompute on open |
| D8 | **Medium** | Original URL never recorded (folder apps) | `lineup.Report` has no `originalUrl`; pack for #17 has no `localhost:8080` | Store `originalUrl` (and the resolved suspect URL) in the report |
| D9 | **Medium** | Comparison state lost on tab switch / app switch | measured with `state.mjs` | Lift `{suspect, kind, urls}` into the shell or persist per app in `sessionStorage` |
| D10 | **Medium** | Three past rows indistinguishable | list fields `Lineup.tsx:813-846` | Group by suspect; add outcome + exact time + kind; keep the run history under the group |
| D11 | **Medium** | Nightscope invites a third-party capture from a lookalike | `core.go:2249-2266`; button label "Cloning…" `:164` | Label by source: "Compare the repo" (GitHub) vs "Compare as URL" (web/iTunes), with the domain named in the confirm |
| D12 | **Medium** | Report opening moves nothing; screen reader only hears a sentence | `Lineup.tsx:443-462` | Focus the report `h2` (`tabIndex=-1`), announce the verdict, offer "All comparisons" |
| D13 | **Low** | AI toggle duplicated and misplaced | `Lineup.tsx:212-268` vs `AiTriageToggle.tsx` | Reuse `AiTriageToggle` with a label prop; put it next to Compare |
| D14 | **Low** | "Not now" needs a second confirmation | `Lineup.tsx:434-440`, `:717` | Make dialog secondary action "Compare without AI" and run immediately |
| D15 | **Low** | Same-origin refusal gets the generic hint | `core.go:2852-2856`; `Lineup.tsx:78-97` | Map it: "That is the original's address; compare it with a copy" |
| D16 | **Low** | Suspect type uses tab roles without a panel | `Lineup.tsx:590-617` | `role="group"` + `aria-pressed`, as the Original chips already do |
| D17 | **Low** | Three artifact names for two artifacts ("evidence pack" in Lineup and Witness) | `Lineup.tsx:897`, `EvidencePanel.tsx:40-45` | Rename Witness's to "Session attribution pack"; Lineup's stays "Evidence pack" |
| D18 | **Low** | 12 snapshot cards for 3 contents | `/api/witness/bundles?appId=1`: 9× `aa764e35`, 2× `4a0fcc`, 1× `58679c` | Mark "same content as the snapshot above"; show the latest 5 + "Show earlier" |
| D19 | **Low** | Nightscope prints an iTunes search score as "100% similar" | `Nightscope.tsx:106-109`; both live hits carry `score: 1` | Label it "name match", not similarity; only a Lineup run yields a similarity |

---

## 4. Classification

### KEEP (does a job, keep as is)
Suspect URL/folder input and Browse; suspect running URL; folder original URL field
(pending D8); consent dialog (best copy on the screen); verdict headline % + badge;
Tripwire hit table; Stage 2 claims table; screenshots side by side (once D4 is fixed);
`skipped` files note; `Candidates` (ambiguous sessions) with its "not proof" sentence;
`Past reports` refresh; `role="status"` announcements; 404/501 "core build has no routes"
handling; the Nightscope → Lineup prefill mechanism; `Alerts and scope`; Witness Verify.

### FIX (useful idea, broken or unclear)
Verdict card (D1, D7, jargon); Steps labels + scale (D1, D4); Tripwire sessions (D3); report
header (Witness date + link, original address, lead); 402 (D6); past rows (D10); report focus
(D12); Nightscope lookalike CTA (D11); Witness duplicate snapshots (D18).

### MERGE
- Lineup `Original` chips + Nightscope `APP` chips → the shell `App` selector (one rule).
- `AiJudgeToggle` → `AiTriageToggle` with a `label` prop (they are the same component).
- "report" / "comparison" / "run" → **comparison** everywhere (pack: "Clone comparison").
- Lineup's report area and Witness's proof are two halves of one act: link them by
  `LineupReport.witness.id` (already in the payload).
- Witness's attribution pack and Lineup's pack: one naming scheme, cross-links.

### REMOVE
- Per-screen `h1` in Lineup and Nightscope (the tab already names it).
- Nightscope's env-var source row (move source configuration into `Alerts and scope` with
  plain words).
- The duplicate AI toggle code.
- The "Open in Lineup" affordance for lookalikes as currently worded (replace, D11).
- The 64-char "Witness digest" chip in the report header (replace with the date + link).

---

## 5. Proposed information architecture

Constraint: no new visual language. Same palette, same card/border/tiny-caps vocabulary used
by Monitor and Dragnet (e.g. `ProtectionStrip`, `NeedsYou`, `StepCard`). One accent rule held:
ember only for a found mark/attack; gold for the app's own state.

### 5.0 Principle

The screen should answer three questions in this order, and never show a claim whose evidence
is not next to it:

1. **What am I comparing?** (one original, one suspect — from wherever the lead came)
2. **Is it a copy, and how strong is that?** (score with its scale, the signals that produced
   it, the marks/sessions found)
3. **What do I do now?** (pack, draft notice, proof, the session in Perimeter, compare again)

### 5.1 One app, one place

- Delete the `ORIGINAL` chip row (`Lineup.tsx:538-563`) and Nightscope's `APP` row
  (`Nightscope.tsx:575-588`). Lineup and Nightscope use `useAppSelection()` the way Witness,
  Dragnet, Tripwire, Carbon and Monitor do.
- When Nightscope hands a hit to Lineup, the prefill also calls `setSelectedId(prefill.appId)`
  so the shell selector and the comparison agree. Prefill still sets the suspect.
- If there is no app: the shared "No app to compare yet" card with an "Open Apps" button
  (the pattern in `Monitor.tsx:405-421`).

### 5.2 Lineup, state A — the desk (no comparison open)

```
Copies · Find copies and act on them                    APP [Tradequote ▾]   [+]
Nightscope   Lineup   Witness
──────────────────────────────────────────────────────────────────────────────
Compare a suspect                                   ← one short sentence, no h1

┌ Overclock needed (only when the licence is free) ──────────────────────────┐
│ Lineup is part of Overclock. The comparison and the pack run here, offline.│
│ [See plans]                                    (Settings → Overclock)      │
└────────────────────────────────────────────────────────────────────────────┘

ORIGINAL   Tradequote · live URL · localhost:8080        [Change app]  ← shell only
SUSPECT    (URL | Folder)  [ http://127.0.0.1:8090          ]  [Browse…]
           (folder) Served at [ http://127.0.0.1:8090      ]
           (folder original) Original served at [ http://localhost:8080 ]
AI judge [off]  Sentinel Cloud · deepseek-v4.1 · cloud — you confirm before sending
                                               [ Compare ]   (~1–2 min)
──────────────────────────────────────────────────────────────────────────────
SUSPECTS                                                  [Refresh]
┌────────────────────────────────────────────────────────────────────────────┐
│ http://127.0.0.1:8090             No copying found · 48% · 0 marks         │
│ 3 comparisons · last Dec 6, 2:07 PM · from Nightscope?     [Open] [History]│
└────────────────────────────────────────────────────────────────────────────┘
(no rows) Nothing compared yet. Point Lineup at a URL or a folder above.
```

Changes from today: no chips, no duplicate h1, the AI toggle shares the action row with the
button, the licence is stated *before* the work, and past runs are grouped by suspect with an
outcome. "SUSPECTS" replaces "PAST REPORTS" (it is a list of suspects with their latest
result, not a log of reports).

Grouping needs no backend: `LineupSummary` already carries `suspect`, `created`, `similarity`,
`hits`; group in the browser by `suspect.url + suspect.root`, newest first, and show the other
runs under "History".

### 5.3 Lineup, state B — a comparison open

Selecting a row replaces the desk (form hidden behind "New comparison" on the desk). This
removes the current "form above report" scroll, and gives the report a boundary and a heading.

```
← Suspects

Comparison #17 · Tradequote source vs http://127.0.0.1:8090 · Dec 6, 2:16 PM
From Nightscope · GitHub · owner/repo  (only when the lead came from a hit)
Original served at http://localhost:8080   ·   Witness snapshot Dec 6, 11:33 AM  [Open]
                                                   [Compare again]  [Export evidence pack ▾]

┌ VERDICT ─────────────────────────┐  ┌ PROOF TIMELINE ────────────────────────────┐
│ 56%  Copied                       │  │ ● snapshot 11:33  →  ● mark served 12:51   │
│ Screens ████████░░ 89%            │  │   →  ● comparison 14:16                    │
│ Structure ██░░░░░░░░ 22%          │  │ "The proof predates the copy by 1 h 18 m." │
│ 4 of 5 screens compared           │  └────────────────────────────────────────────┘
│ 14 marks · 1 session              │
│ (bar scale: 0 identical · 32 unrelated)                        │
└───────────────────────────────────┘

┌ TRIPWIRE · 14 marks ────────────────────────────────────────────────────────┐
│ Tripwire found SKU BM-9124-Q-PUUFZKE5 — served only to session s_eb73…      │
│ on Dec 6, 12:51 PM.                                    [Open session in Perimeter]│
│ [mark table]                                                                │
│ Matched sessions · 1        (always shown, also when marks = 0)             │
│ Possible sessions · 0                                                       │
└─────────────────────────────────────────────────────────────────────────────┘

┌ SCREENS · 5 ────────────────────────────────────────────────────────────────┐
│ Home        Same (2)      [original] [suspect]                              │
│ New quote   Same (2)      …                                                 │
│ Settings    Only on the original   [original] [no screenshot on the copy]   │
└─────────────────────────────────────────────────────────────────────────────┘

┌ AI JUDGE · ran / not run / failed ───────────────────────────────────────────┐
│ claims table (unchanged)   [Run the judge on this suspect]  (only when off) │
└─────────────────────────────────────────────────────────────────────────────┘

┌ ACT ────────────────────────────────────────────────────────────────────────┐
│ Evidence pack (zip)  — report.html, report.json, tripwire-hits.json,        │
│                        witness-17.json, notice-dmca.md, notice-appstore.md  │
│                        [Download]                                            │
│ Draft notices        — preview + copy; nothing is sent from Sentinel         │
│                        [DMCA ▾] [App Store 5.2 ▾]                            │
│ Proof                — Witness snapshot Dec 6, 11:33 AM, digest 40c3…       │
│                        [Open in Witness]                                     │
└─────────────────────────────────────────────────────────────────────────────┘
```

Why each new block earns its place:
- **Proof timeline** is the "who had it first" story Lineup currently omits, and every value is
  already in the payload: `report.witness.created`, `session.firstSeen`, `report.created`. It
  is also the honest place to say when there is no snapshot: "No Witness snapshot before this
  comparison — a mark still proves the data came from you, but not the date."
- **Screens** with a word per step (`Same` / `Close` / `Different` / `Only on the original` /
  `Not captured`) replaces "pHash distance 2". The threshold is already in the core
  (`pHashScale = 32`, `internal/lineup/lineup.go:401-406`); the word carries the meaning, the
  number stays as a small mono value.
- **Act** is the "Help me act" tab's promised function, and it is almost entirely a surfacing
  job: the pack and the drafts already exist.

### 5.4 Handoffs

| From | To | Carried | Change |
|---|---|---|---|
| Nightscope hit | Lineup | `{appId, root/url, lead:{hitId, source, repo, title}}` | `prefillLineupSuspect` gains `lead`; the report stores it (§7.5); the shell app selection follows the lead |
| Lineup session | Perimeter | session id = Perimeter client id (ledger `Session` is the gateway session, `internal/perimeter/ledger.go:69`) | `navigateTo('live','perimeter')` + a module-level "open this client" handoff, mirroring `prefillLineupSuspect`; when the client no longer resolves, the link says "the gateway no longer has this session; the ledger line is the record" |
| Lineup report | Witness | `report.witness.id` | "Open in Witness" navigates to copies/witness (optionally focus that snapshot) |
| Witness | Lineup | newest bundle | One sentence under the empty timeline ("Lineup's pack carries this snapshot when you compare"); no code |
| Nightscope lookalike | Lineup | suspect URL | Label "Compare as URL"; name the domain in the form when prefilled so a `apps.apple.com` capture is not a surprise |

The later choice — reorder the tabs to Nightscope · Witness · Lineup — is not part of this
proposal; the IA is settled and the proof block solves the dependency inside Lineup.

### 5.5 Witness

- Rename the bottom panel to **Session attribution pack** and add one line: "Lineup's pack
  answers 'does it look copied'; this one answers 'which session received the marked bytes'."
  Link both ways.
- Group the snapshot list by digest: consecutive entries with the same digest collapse into
  "same content as above"; show the latest 5 and "Show earlier (7)". Frontend-only.
- Keep Verify exactly as it is (it is the strongest state machine in the group).

### 5.6 Copy

| Today | Proposed |
|---|---|
| `Report #3`, `Past reports`, `Opened the comparison`, `No comparisons…` | "Comparison #3", "Suspects", "Opened comparison …", "No comparisons…" — one noun |
| `Page structure (a11y Jaccard)` | "Page structure overlap" + one-line help |
| `pHash distance` / "higher is less alike" | "Screenshot distance (0 identical · 32 unrelated)" + a word per step |
| `Steps compared 0 of 5` | "4 of 5 screens compared · 1 only on the original" |
| "No stored canary … That is what an independent app looks like" (with a session) | "No mark found. The ledger matched 1 session on record shape alone — that suggests your data, but names no mark." |
| `Use AI judge` | "AI judge", shared with Dragnet's toggle; note "cloud — you confirm before sending" |
| `Run Lineup` | "Compare" |
| `Not now` (consent) | "Compare without AI" (runs stage 1 immediately) |
| `Export evidence pack` | "Evidence pack (zip)" with the file list under a disclosure |

---

## 6. States (every block, every truth)

| Block | Loading | Empty | Error | Proposed change |
|---|---|---|---|---|
| Shell app | — | 1 app: selector hidden | — | keep |
| Licence | — | — | core offline | new strip: locked → explain + [See plans]; checking → nothing |
| Form | — | no apps → card | 402/400/502 | map 402, same-origin; estimate the run time; keep typed values across tabs (D9) |
| Compare | "Comparing…" + "Capturing X and Y…" | — | alert + hint | progress card: original → suspect → marks → judge, with elapsed time; it can take minutes |
| Suspects list | "Reading past comparisons…" | "No comparisons yet" | alert / no-routes | add grouped rows + outcome + history |
| Report | — | no steps card copy | export alert | add "this report is from an older build" when the stored method differs; per-step missing-shot state |
| Tripwire | — | no mark **and** no session → independent; no mark with session → say so | skipped files note | split hits/sessions |
| Stage 2 | — | not run → offer to run | failed → keeps stage 1 | offer "Compare again with the judge" |
| Act | packing… | no pack for a report with no shots? still exports | alert | show contents; preview drafts |
| Nightscope | reading hits | "Nothing found yet…" | 402/502 with the right hint | licence-aware Run; source config in the panel |
| Witness | reading snapshots | explanatory card (good) | alert | duplicate-digest grouping |

Rule applied to every block: never state a conclusion the block cannot show evidence for.
"Similarity is the accessibility overlap alone" is the exact failure mode of D1.

---

## 7. Data / API gaps blocking this design, smallest first

1. **Licence awareness** — frontend only: `api.license()` + `licenseUnlocked()` already exist
   (`lib/api.ts:2326`, `:1145`). Add to Lineup and Nightscope; map 402 in `readProblem`.
2. **Summary rows** — `GET /api/lineup/reports` returns only id/suspect/created/similarity/hits
   (`core.go:1849-1861`). Add `copied`, `inconclusive`, `steps`, `judged` (derives from the
   stored body; no schema change) so the list can show an outcome without opening each report.
3. **Reproducible report** — store `originalUrl`, the resolved suspect URL, the sub-scores
   (`pixel`, `a11y`, `judge`) and a `method` string (weights + scale) in `lineup.Report`
   (`internal/lineup/lineup.go:108-122`). Fixes D7/D8 and makes the pack self-describing.
4. **Draft notices as text** — `GET /api/lineup/notices?id=` returning
   `{dmca, appstore}` from the existing `renderDMCA`/`renderAppStore`
   (`internal/lineup/pack.go:346-410`). Needed for the "Draft notices" card (D5).
5. **Lead provenance** — `lead` on `prefillLineupSuspect` and on the stored report (hit id,
   source, repo/title). Needed for §5.4's first row.
6. **Run that survives the tab** — the POST blocks up to 6 minutes (`core.go:2847`); a
   component unmount abandons the UI, though the report is stored. Minimal: poll
   `/reports` while a run is in flight and show it when it lands; better (matches Carbon): a
   job id + status.
7. **Nightscope dismiss** — "Not mine" for a lookalike, so the radar can be kept clean.
   Store-level addition; medium.
8. **Delete a comparison** — `store.DeleteLineupReport` exists (`lineup.go:368`); expose it so
   throwaway runs stop stacking.

---

## 8. Implementation order (utility per hour)

1. D1 (`status === ''`), D4 (`onError`), D3 (always show sessions) — three small edits that
   make the reports the user already has read truthfully.
2. D2 + merge the pickers (delete two chip rows; use `useAppSelection`). Removes the
   contradiction the user noticed.
3. D6 licence strip + 402 mapping.
4. D10 group by suspect, add outcome; D8 store the original URL.
5. Act card: pack contents disclosure, then D5 drafts (needs gap 4), then the Witness link.
6. Proof timeline (no backend), D12 focus, D9 persistence.
7. D11 Nightscope CTA by source; source config in the panel.
8. §5.4 session → Perimeter link (module-level handoff like the Lineup prefill).
9. D7 method/sub-scores, D18 Witness grouping, D17 naming.

---

## Appendix A — readings used

All from `GET http://127.0.0.1:7710/api/...` on 2026-12-09 unless noted; no POST was made
against the user's core.

- `/api/apps` — 9 apps; ids 1..4 `Tradequote`, `StudyForge`, `Tradequote source`,
  `StudyForge source` (folder apps have `"url": null`).
- `/api/license` — `plan free`, `locked` = hosted_perimeter, nightscope, lineup, cloud_ai.
- `/api/ai/status` — configured, cloud, `deepseek/deepseek-v4.1-flash`, provider
  "Sentinel Cloud".
- `/api/lineup/reports?appId=1` — the three rows in §2.1.
- `/api/lineup/report?id=3` — the body in §2.2; `id=17` — copied, 14 hits, 1 session,
  5 steps (2,2,4,6,64 missing_control).
- `/api/lineup/shot?id=3&name=step-01-original.png` — 404; `id=17` — 200, 69,790 bytes.
- `/api/lineup/export?id=3` — 19,828 bytes: `report.json`, `report.html`,
  `tripwire-hits.json`, `witness-4.json`, `notice-dmca.md`, `notice-appstore-5.2.md`.
  `id=17` — 978,892 bytes, plus `tripwire-ledger.jsonl` (2 lines).
- `/api/nightscope/hits?appId=1` — 2 lookalikes (iTunes), no canary; settings show
  `ignoreRepos:["Alejogalim/sentinel"]`, webhook host `discord.com`, interval 6 h;
  latest run id 91 at 16:19, sources: github/github-repos/web disabled, itunes enabled.
- `/api/witness/bundles?appId=1` — 12 bundles; digests 9× `aa764e35…`, 2× `4a0fcc…`,
  1× `58679cec…`.

Arithmetic in §2.2/§2.3 was computed from those stored values:
today `0.5*(1-14/(4*32)) + 0.5*0.2087264 = 0.5497`; old `mean(1-d/64 over [2,2,4,6,64]) =
0.75625`, `0.5*0.75625 + 0.5*0.2087264 = 0.4824882`; report #17 `0.5*(1-14/(4*32)) +
0.5*0.2207247 = 0.5556749` (matches stored 0.5556748).

## Appendix B — screenshots

Taken with the current frontend built to `/tmp/lineup-ui/ui` and served same-origin through a
GET-only proxy to the user's core (any non-GET got 403). Files in `/tmp/lineup-ui/`:

- `01-lineup-form.png` — Lineup desk: shell APP + ORIGINAL chips, suspect field, AI toggle,
  three past rows.
- `02-lineup-report.png` — report #3 open: "0 of 5", "no capture", broken shots, 0 hits,
  Stage 2 not run, three identical past rows.
- `03-tripwire-card.png` — Tripwire 0 hits copy next to the verdict, AI note placement.
- `04-steps-card.png` — step list with "no capture" on captured steps.
- `05-past-reports.png` — the three rows at full width.
- `06-nightscope.png` — APP chips, env-var sources, two iTunes lookalikes, "Open in Lineup".
- `07-witness.png` — 12 snapshot cards, Evidence pack panel.
- `08-lineup-1280.png` — chips wrapping at 1280 px, form and past rows.
- `09-app-mismatch.png` — shell on StudyForge, Lineup checked on Tradequote.

## Appendix C — method and limits

- Frontend source read at HEAD `12e67f7`; this is the code cited. The running core's binary
  date was not read; whether it predates the entitlement gate is an inference, but the gate is
  in HEAD and `/api/license` reports the free plan, so a POST on the current source answers
  402. It was not sent against the user's core.
- Screenshots come from this frontend build against the user's live data through a read-only
  proxy; no report was created or modified. Nightscope's sweep and Lineup's run were not
  triggered (POSTs are blocked by the proxy).
- Report #3's missing screenshots were verified from the core's 404, not by inspecting the
  user's data directory (not touched).
- The "old formula" reconstruction is arithmetic on stored fields; it reproduces reports 1, 2
  and 3 to the last digit, which is why it is stated as fact rather than inference.
- Not audited here (out of scope): the capture/judge internals, the pack's legal wording, and
  the Perimeter ledger's own integrity (see the Perimeter research docs).
