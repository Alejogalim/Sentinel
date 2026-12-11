# UI round 2 — every tab in the Tripwire pattern (2026-12-10)

User feedback on round 1 (`2026-12-09-ui-redesign-plan.md`): only the top changed; the tabs still look
like different products (Carbon very unlike Tripwire/Dragnet). **Tripwire is the UI the user likes
most.** Rebuild the *content* of every other tab in Tripwire's pattern. The summary strip is redundant
with the content below: **remove it from all 8 tabs** (Apps keeps its own).

## The pattern (canon = `screens/Tripwire.tsx`)

1. The tab is a **numbered sequence of steps**, each a `Step` (`components/screen/Step.tsx`, promoted
   from Tripwire's StepCard): square marker (number, or a verdigris check when the step's work exists),
   15 px title, one 13 px sentence, the step's **one primary action** top-right (gold outline), then a
   hairline and the step's content. Each step answers one question in the order the user acts.
2. Lists are a **`GroupedTable`** (`components/screen/GroupedTable.tsx`, generalised from Tripwire's
   MarksTable): three columns *thing · detail · status*, rows grouped under a labelled header with a
   count, mono gold values (`RowPrimary`), plain-words middle column, a `Badge` chip (and small
   row actions) on the right; stacks on phones. No per-row cards, no boxes inside steps.
3. Small facts inside a step are **chips** (bordered `Badge`, like "Made from templates", "12 marks")
   or one muted line — not stat blocks. A big number appears only where it is the step's answer
   (Dragnet/Carbon exposure), inside its step.
4. Secondary or rarely used parts are a **collapsed step** at the end (like "Check a suspected copy").
5. Panels are transparent (starfield visible), one border, no nested panels. Same spacing between
   steps as Tripwire. Dialogs/drawers unchanged.

## Step map per tab

| Tab | Steps (title → content → primary action) |
|---|---|
| **Dragnet** | 1 *Scan your app* → exposure number + band + "N things to fix" + scanned time, AI triage toggle → **Scan again** · 2 *Fix what it found* → findings `GroupedTable` grouped by severity (finding · where/what a copier gets · confidence chip + row menu/Agent), keys-to-rotate rows first when any → **Fix N with agent** · 3 *Add protections* → protections `GroupedTable` (protection · what it does · status chip + Preview/Apply) · collapsed: *Dismissed* |
| **Carbon** | 1 *Scan the build* → exposure number/hero facts or start state → **Scan** / **Analyze with agent** · 2 *What to change* → plan `GroupedTable` grouped by kind (change · where · status chip) · 3 *Apply* → job stepper/progress as rows → **Apply** / agent · 4 *Result* → results rows |
| **Perimeter** | 1 *Put Perimeter in front* → protection line (connected chip, public URL → upstream, bundle chip, since), setup card when not connected → **Run self-test** (+ Open protected app) · 2 *Needs you* (only when non-empty) → rows · 3 *Clients* → toolbar (window/filter/search) + clients `GroupedTable` grouped by state (client · records/budget + last path · state chip) · 4 *What happened* → chart + outcome rows · collapsed: *Policy* |
| **Maze** | its flow Check → Plan → Apply → Verify → Result as 5 `Step`s (replace SectionFlow look) with each panel's content inside |
| **Nightscope** | 1 *What to watch* → scope/alerts settings as rows → **Check now** · 2 *Possible copies* → hits `GroupedTable` grouped by source (hit · where/why · status chip + **Compare in Lineup**) |
| **Lineup desk** | 1 *Compare a suspect* → the form → **Compare** · 2 *Your cases* → cases `GroupedTable` grouped by strength (suspect · top why + host · strength/status chips + View). **Case view**: 1 *Verdict* (strength, why, next) · 2 *Proof* (timeline, marks `GroupedTable`, screens) · 3 *Act* (host, notice, pack, agent, status) · collapsed: *Coverage*, *AI judge* |
| **Witness** | 1 *Take a snapshot* → one sentence on FreeTSA/Rekor → **Take snapshot** · 2 *Your snapshots* → `GroupedTable` grouped by fingerprint (date · source + short digest + Copy · signed/logged chips + Verify/Details) · 3 *Build an evidence pack* → the pack form + packs rows |

## Rules
- Keep behaviour, API calls, state and every accessible name/role/label/text the e2e uses
  (`scripts/e2e-dragnet/ui.mjs` — grep any copy you change; update ui.mjs in the same change if needed).
- Use `Step`, `GroupedTable`, `RowPrimary`, `Badge`; delete now-unused local components and the
  `SummaryStrip` usage from your tabs (do not delete `SummaryStrip`, Apps uses it).
- No horizontal page overflow at 360/390/768/1024/1440/1920; touch targets ≥ 40 px on phones.
- No new colours, gradients, emoji, decorative icons, filler copy; ember only for attacks/proof.
