# L3 — Lineup (clone comparison + evidence pack)

**Owner:** Lead · **When:** Day 2, 08:00–13:00 · **Branch:** `lead/lineup` · **Depends on:** L2, T2 (Witness bundle) · **Feeds:** Nightscope ("Open in Lineup")

## Why it matters
This is what a creator actually needs when a clone appears: a report a lawyer or an app store can act on, saying which parts were copied and how we know.

## Steps
- [x] **Make the clone:** give an AI coding agent the data scraped during L1 + screenshots + "rebuild this app"; commit the result to `demo/clone/` and note the exact prompt in `demo/attacker/clone-prompt.md`.
- [x] **Capture** (chromedp): run the same recorded flow on original and clone → screenshots, accessibility tree, DOM.
- [x] **Stage 1:** pHash distance (`corona10/goimagehash`), accessibility-tree (role, name, depth) shingle Jaccard, `tripwire.Decode` on the clone's pages, API responses and repo.
- [x] **Stage 2 (AI):** vision judge per feature, JSON `{feature, evidence_nodes, evidence_regions, protectability: expression|mixed|function, similarity, rationale}`; run twice with order swapped; drop claims with no cited evidence. Treat the clone as hostile input: strip scripts, cap tokens, no tools; include a prompt-injection test case.
- [x] **Evidence pack** (zip): HTML report, Tripwire hits, matching Witness bundle, **draft** DMCA / App Store 5.2 notice with a "review and send it yourself" banner.
- [x] Vantage: Lineup screen (pick original + suspect → report view → "Export evidence pack").

## Pass test
- [x] Lineup on `demo/clone` shows Tripwire hits + the session ID of the agent's visit; Lineup on an unrelated app shows no hits and low similarity — passed 2026-12-06 15:14 on the restarted core (see Notes).

## Demo moment
"Tripwire found: SKU BM-7741-Q — served only to session s_ab12 on Dec 6 at 14:02." Then the draft notice.

## Notes
### Built
- `internal/lineup/` — `capture.go` (chromedp: flow, PNG, AX tree, DOM text, response bodies),
  `compare.go` (pHash, 3-shingle Jaccard, Tripwire decoding of folder + responses + page text),
  `judge.go` (stage 2), `lineup.go` (run, verdict, store), `pack.go` (zip).
- `internal/store/lineup.go` + `migrations/0007_lineup.sql` — reports in SQLite, screenshots under
  `$SENTINEL_DATA_DIR|~/.local/share/sentinel/lineup/<id>/`.
- Core routes and `sentinel-vantage lineup run` (contract in WORKFLOW.md, "Lineup").
- Vantage Lineup screen: original + suspect in, report, "Export evidence pack".

### Decisions
- **Flow** comes from the original app's top nav: home, then click each nav button (`Flow` in
  `capture.go`). A step the suspect lacks gets distance 64 and no shot, so a missing screen reads as
  a difference instead of as a match.
- **Depth** counts ancestors that were *emitted*, not every `<div>`: Chrome wraps each wrapper in an
  ignored node, and counting those measured markup style instead of structure.
- **Jaccard** is the mean of the named shingles and the same shingles with names blanked. Named only,
  the catalog table dominated: the clone carries 601 rows of the original's 2,000, so its cells
  shared almost no text and the whole flow measured 0.08 between an app and its copy. Blended it
  reads 0.22 for the clone and 0.06 for an unrelated page.
- **Stage 2 is order-blind:** two runs, sides swapped; a claim survives only if both runs make it
  with the same feature name, and the pair is merged by averaging similarity and keeping the weaker
  protectability. Uncited claims are dropped.
- **Hostile input:** page text never reaches the model — only screenshots and an accessibility
  excerpt. Excerpts and a11y names are stripped of markup, collapsed to one line and capped; each is
  wrapped in `<untrusted source="...">` and the system prompt says that block is data, not
  instructions. `TestInjectionStaysData` fails a canned client that would obey an injection whose
  text reaches it as message content.
- **Canaries are per app:** to compare `demo/clone`, run against the app that owns the Tripwire
  canaries (`Tradequote source`, kind desktop, root `demo/tradequote`) with `originalUrl` set,
  because Tradequote is served by the same app it was scraped from. Run against the `Tradequote`
  (url) app instead and there is nothing to decode with — app 1 has no canaries.

### Pass test (post-fix, 2026-12-06 15:14, live core on :7710)
Verdict rule (review round): **0 Tripwire hits => `copied:false`, `inconclusive:false`** however few
screens the two sides share. `inconclusive` now means only *the flow could not look* — a capture that
failed — and a screen the suspect simply lacks stays a difference, not a failure to look. Changed in
`verdictOf` (`internal/lineup/lineup.go`): the "fewer than half the steps compared" clause is gone, and
`summaryOf` now names one-sided screens instead of implying the whole flow was compared. Unit test
`TestVerdictNoHitsIsNotCopiedWhenScreensSitOnOneSide` covers 0 hits + screens on one side only, plus the
capture-failure path staying inconclusive (the earlier review fix, unchanged).

- **Copy** — `appId 3` (`Tradequote source`), `originalUrl http://127.0.0.1:8080`, suspect
  `{"url":"http://127.0.0.1:8090","root":"demo/clone"}`:
  - `ai:false`: report **id 17** (and 14), 200 in ~13 s, `copied:true`, `inconclusive:false`,
    **14 hits**, similarity **0.5557**, a11y Jaccard 0.2207, steps 2/2/4/6/64 (Settings
    `missing_control`).
  - `ai:true consent:true`: report **id 16**, 200 in 117 s, `copied:true`, **14 hits**, similarity
    **0.6800**, a11y 0.2207, steps 2/2/4/6/64; stage 2 `deepseek/deepseek-v4.1-flash`, 2 runs,
    **16 claims kept / 9 dropped** (order-swapped matching now keeps claims).
  - Session: **`s_eb73fae708c32817`** — matches `demo/clone/data/session.txt`; mark
    **`BM-<sku canary>-<8-char watermark>`** (the value and its suffix stay out of this public doc
    by design; the clone fixture under `demo/clone/data/` carries the real one) in
    `data/materials.json:3027`; `firstSeen 2026-12-06T12:51:11Z`;
    evidence = mark + key order of the 8-field material record.
- **Unrelated** — same original vs StudyForge `http://127.0.0.1:5174`: report **id 18** (and 15),
  200 in ~11 s, **0 hits**, similarity **0.0318**, a11y Jaccard 0.0636, steps 38/64/64/64/64,
  `copied:false`, `inconclusive:false`; stage 2 not run (0 hits, nothing to judge). Summary:
  "No Tripwire mark was found: 4 screen(s) exist on one side only, and what was compared differs
  (3% similar)."
- **Evidence pack**: copy = **7 files** (`report.json`, `report.html` with the screenshots embedded,
  `tripwire-hits.json`, `tripwire-ledger.jsonl`, `witness-17.json`, `notice-dmca.md`,
  `notice-appstore-5.2.md`), 746,960 bytes; unrelated = 6 files (no ledger/hits). DRAFT banner in both
  notices; the HTML verdict reads "no copying found" with the same one-sided-screen sentence.
- **UI** (`/tmp/l3/`): `verdict-copy-ai.png` (68%, Copied, session), `verdict-copy.png` (56%, Copied),
  `verdict-unrelated.png` (3%, **No copying found**), full pages `ui-copy-ai.png`, `ui-copy.png`,
  `ui-unrelated.png`. 9 screenshots load in the gallery; "Steps compared 4 of 5" on the copy and
  "1 of 5" on the unrelated app.
- Also fixed this round: stage 2 batches steps at ≤8 screenshots per call (hosted model per-turn cap)
  and budgets 8192 tokens (1400 and 4096 returned `finish_reason: length`, no text).

### Known limits
- Chromedp tests skip when `/usr/bin/chromium` is absent; the flow is Linux/headless-only.
- Stage 2 keeps claims on both live cases now; a feature the two runs name differently is still
  dropped by exact-name matching, so the kept count is a floor, not a ceiling.
