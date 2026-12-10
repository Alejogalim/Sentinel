# Lineup — plan (2026-12-09, planning only)

Research (m4, high): `2026-12-09-lineup-research-code.md` (pipeline, defect ledger, §8 phases),
`-measure.md` (real runs in isolation), `-market.md` (channels, evidence standards, law),
`-ui.md` (block-by-block audit, proposed IA, screenshots in `/tmp/lineup-ui/`).

## Diagnosis — what it does and why it looks broken

1. **The pipeline is real.** Headless Chromium walks Home + up to 6 nav items on both apps; pHash per
   screen, accessibility-tree overlap, Tripwire decode over folder files, JSON bodies and page text,
   local + synced Perimeter ledgers; optional two-run vision judge; stored report + zip pack.
2. **Measured:** self 100 %, unrelated app 3.3 %, an agent clone of Tradequote **52.9 % → "no copying
   found"** (pixels 83 %, a11y 23 %). The same clone with the folder + ledger: **12 distinct marks,
   11 served record ids, session `s_bf54…` named** → copied. pHash discriminates (0 / 4–6 / 38);
   a11y is weak against rebuilds; Tripwire data marks + ledger are decisive.
3. **The user's three 48 % rows** are one run repeated, scored by an older formula, against app 1
   (Tradequote URL) whose canaries did not exist yet (created 12-08, reports 12-06), URL-only so the
   marked rows (clone pages 13–25) were never fetched. 0 hits = **0 marks looked for**, not "clean".
4. **The verdict throws away what it found.** A key-order session is asserted, but `verdictOf` only
   counts hits (`lineup.go:473`) and the UI hides sessions when hits = 0 (`Lineup.tsx:1010`), saying
   "that is what an independent app looks like". UI also misreads `status:""` (0 of 5 steps
   compared, broken images).
5. **False positive found:** an ordinary template canary (`192`) matched an unmarked clone, set
   `copied:true` and drafted a DMCA claiming "canary marks". Canary kind is lost (`[]string`), any
   single hit flips the verdict.
6. **The pack contradicts itself.** DMCA/App Store drafts are rendered even when the verdict is "no
   copying found"; unsigned (the signed `internal/evidence` pack exists and is unused); no source
   excerpts, no public locator (Nightscope drops the GitHub URL), no capture provenance, Witness
   bundle can postdate the report.
7. **Doesn't cover the real inputs.** Folder-only/repo-only suspects are refused (needs a URL), so
   Nightscope's GitHub hits can't be compared; cross-origin API data isn't seen; skips aren't listed.
8. **UI:** two app pickers that disagree (shell APP vs ORIGINAL chips), AI toggle detached from Run,
   identical history rows, the action ("send a notice") is hidden inside the zip, Free plan answers
   402 and the UI says "try again".

## What Lineup is for (product statement)

"You found a suspected copy. Lineup gathers the proof — your marks in their data, the visitor who
took it, how alike the screens are — and hands you a ready-to-send notice for the place that hosts
it." Not a similarity score: **evidence strength + next action**.

## Phase 1 — honest result (backend, `internal/lineup`)

1. **Evidence, not a percent.** Result = strength `proof` (a mark of kind ≥ record/served id or an
   asserted Perimeter session) · `strong` (screens near-identical across ≥ 3 comparable screens, or
   judge-cited claims + screens) · `support` (some likeness) · `not_enough` · `not_looked_for` (no
   canaries searched and no ledger). Similarity stays as a supporting component with its parts.
2. **Sessions count.** Key-order / ≥ 2 served ids / mark sessions → proof, linked to the Perimeter
   client (ip hash, UA label, time, records taken) from the ledger.
3. **Mark quality.** Canaries carry their kind; weak kinds (plain numbers, common words) never prove
   alone; single weak hit = support.
4. **Versioned reports** (`v`, inputs: canaries searched count, ledgers + line counts, browser,
   per-step status/time/hash). Old reports labelled "scored by an older version", not rescored.
5. **One comparable predicate** shared by verdict, HTML, notices and UI. a11y split into
   structural/named; structural weighted, data cells masked.
6. **All marks of the app family.** Search the canaries of every app row with the same name/origin
   (web + source rows), warn when zero.
7. **Decode-only mode.** Folder / repo / zip / HAR suspect with no URL → marks + sessions report,
   capture "not attempted". Nightscope GitHub hits pass repo URL + commit + path.
8. **Coverage section**: what was fetched, skipped, truncated, blocked origins.
9. **Judge**: cited node must exist on the suspect side; store reply hash.

## Phase 2 — act on it (pack + notices)

10. **Signed pack** built on `internal/evidence` (Ed25519 + SHA-256 manifest, ledger chain report,
    limitations), plus per-hit source excerpt + byte hash, served-id `body_sha` + path, capture
    provenance, Witness bundle pinned at run time with chronology check.
11. **Notice compiler** with preflight: only when strength ≥ `strong`; fields per channel from the
    market research — DMCA 512(c)(3) (six elements, host's designated agent), host abuse (Vercel,
    Netlify, Cloudflare (forwards), AWS (plaintext), GitHub DMCA), App Store 5.2 / Google Play, EU
    DSA Art. 16. Host detected from the suspect URL (DNS/headers/IP owner). User fills name/contact
    once (Settings). "Not legal advice" line. Below `strong`: "Not enough evidence to send" + what
    would make it enough (put Tripwire record marks, put Perimeter in front, compare the folder).
12. **Case tracking (light):** per suspect: reports, notices drafted/sent (user marks sent), dates.

## Phase 3 — the screen (Copies → Lineup)

Uses the shell's app selection only (no ORIGINAL chips).
```
Lineup — Help me act on a copy                          [licence strip when gated]
┌ Compare a suspect ─────────────────────────────────────────────────────────────┐
│ Suspect: [URL | folder/repo/zip]   marks searched: 18 (Tradequote + source)     │
│ [ ] Ask the AI judge (sends screenshots + page text)          [Compare]         │
└────────────────────────────────────────────────────────────────────────────────┘
Suspects (grouped by suspect, newest result)          from Nightscope: 2 new →
  ● Proof   clone.example.com · 12 marks · visitor s_bf54 (Chrome, 11 rows) · today
  ○ Not looked for   127.0.0.1:8090 · 3 runs · older version
Report (own state, opened from a suspect)
  Verdict line: strength + one-sentence why
  Proof timeline: your Witness snapshot → visitor took data (Perimeter) → marks in their copy
  Marks found (value, kind, where, excerpt) · Visitor (Perimeter client, link to Live)
  Screens side by side with words ("near-identical", "different") · Structure · AI judge
  Coverage (what was / wasn't checked)
  Act: [Draft notice → host detected: Vercel] [Export signed pack] [Prove authorship (Witness)]
       [Compare again]
```
Remove: ORIGINAL chips, raw similarity % headline, duplicate history rows, "independent app" copy.
Nightscope: each hit gets "Compare in Lineup" (auto-run decode for repos). Witness: snapshots
appear in the proof timeline; pack naming aligned. Perimeter client drawer: "Find their copy" →
Lineup prefilled. Desktop notification when a comparison reaches `proof`.

## Decisions needed

1. Replace the % verdict with evidence strength (recommended) or keep % + threshold.
2. Notice channels for the first build: DMCA + hosts (Vercel/Netlify/Cloudflare/AWS/GitHub) + App
   Store/Play (recommended), add DSA, or DMCA only.
3. Licence gate: Lineup answers 402 on Free. Keep it a paid feature (Overclock) or open it.

## Builders (when approved)

Plan Opus · build m4 (DeepSeek V4.1 Flash 1017, effort high) · brief review m3 medium · one fix
round. Slices: LineupCore (`internal/lineup`, store, migration), EvidenceNotices (`internal/evidence`,
new `internal/notice`, host detection), CoreWire (`cmd/sentinel-vantage` lineup/nightscope routes,
MCP tools, Nightscope handoff), LineupUi (`screens/Lineup.tsx` → `components/lineup/*`,
Nightscope/Witness hooks, Perimeter drawer link, e2e steps).
