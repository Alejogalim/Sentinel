# UI redesign — Fortify, Live, Copies (2026-12-09)

Scope: the 8 tabs Dragnet, Tripwire, Carbon (Fortify) · Perimeter, Maze (Live) · Nightscope, Lineup,
Witness (Copies), plus the shared group header (title, app picker, tabs) they sit under.
**Apps is the reference and is not redesigned.** Vantage, Settings, Overclock, Posture, Wizard: out
of scope. Behaviour, data, routes and copy meaning stay the same: this is a visual/layout rebuild.

User brief: same concept as Apps; "galactic" — the starfield background stays visible; more premium,
better finish, polished; responsive on every screen size. Decisions (user, 2026-12-09): every tab gets
a summary strip like Apps; motion is subtle.

Current state (screens captured read-only, `/tmp/redesign-before/{d,m}-*.png`, 1440 and 390 px):
- **Mobile overflows horizontally** on most tabs (page widths 446 px on a 390 viewport; Tripwire 637).
- Panels are inconsistent: some solid black boxes hide the starfield, some transparent; boxes inside
  boxes (Dragnet Protections, Tripwire steps, Witness digest rows, Perimeter "What happened").
- Weak hierarchy: tiny tab labels, many 11–13 px grey lines, actions scattered on the right edge,
  long lists of identical rows (Witness 12 near-identical cards), wide empty areas.
- Duplicated controls: per-screen app pickers next to the shell's, repeated "Scan again".

## The Apps world (what to copy)

From `screens/Apps.tsx` and `components/ui/*`:
- Page: `h1` + one-line muted description; primary action top-right (square gold-outline `+`).
- **Summary strip**: 3 cells in a row, each with a thin top rule (gold on the first/active cell,
  seam on the others), uppercase 11 px tracking label in `ash-dim`, big mono tabular number in ivory.
- **Cards**: `Card` = 1 px border (`seam`), transparent background so the starfield shows, inset top
  highlight, generous padding; status chip flush in the top-right corner (Badge with border, no
  top/right border); title 15 px semibold ivory; mono 11 px path/subtitle; a big state number with
  its band colour; one line of plain facts; an action row (primary gold-outline, secondary neutral,
  icon button).
- Palette and type: `docs/superpowers/specs/2026-12-05-sentinel-design.md` "Visual identity" (black
  & gold; verdigris = fine, amber = moderate, ember = attack/proof only; ash text). Fonts as today.

## Shared kit (build first, in `components/screen/`)

Reusable pieces every tab uses, so the 8 tabs look like one product:
1. `SummaryStrip` — `{items: {label, value, tone?, hint?}[]}` exactly the Apps strip (extract it from
   Apps.tsx and make Apps use it too — no visual change to Apps). 2–4 items; wraps to 2 columns < 640
   px; value `—` when not measured, never invented.
2. `Panel` — the Apps card treatment for a section: optional corner chip, title + one-line
   description, optional actions slot (right on ≥ 768 px, below on mobile), body. **No panel inside
   a panel**: inner grouping uses a hairline divider and spacing only.
3. `PanelList` / `Row` — divided list rows (title, mono meta, right-side chip/actions) that collapse
   to stacked layout on mobile; replaces ad-hoc tables. Tables that must stay tables scroll inside
   their own container (`overflow-x-auto`) and never widen the page.
4. `StatusChip` — the corner chip (tones: gold, verdigris, amber, ember, muted).
5. `EmptyState` — centred title + one sentence + one action, the Apps "No apps yet" style.
6. `Section` spacing tokens: 40 px between panels on desktop, 24 px mobile; content max width as Apps.
Transparency rule: page-level surfaces are transparent or ≤ 40 % black with backdrop blur only where
text over stars would fail contrast (WCAG AA). Dialogs/drawers stay opaque.

Group header (`App.tsx` shell region for groups): title + description left; the app picker and `+`
right; tabs below as larger tabs (feature name 14 px + question 11 px, gold underline on the active
one, horizontally scrollable on mobile without page overflow). Keep the tablist semantics and every
accessible name (`role=tab` named by feature, `navigation "Features"`, `combobox /^App/`, "Open
sections").

Motion (subtle): 160–220 ms opacity/translate-y-4 entrance per panel (staggered ≤ 3), hover border
brighten, tab underline slide; all disabled under `prefers-reduced-motion`.

## Per tab (top to bottom)

**Dragnet** — strip: Exposure (band colour) · To fix · Protections ready. Hero panel: big exposure
number + band + bar + "lower is better" left; "N things to fix" + severity counts + scanned time
right; Scan again in the panel's actions (remove the duplicate second Scan again). Findings as
`Row`s. Protections as one panel with divided rows (each: name, chip, one sentence, action) — no
inner boxes.
**Tripwire** — strip: Marks · In your app · Found in copies. Three step panels (Make marks · Your
marks · Put them in) with a numbered step marker; marks table → `Row`s grouped by kind on mobile;
"Check a suspected copy" as a collapsed panel.
**Carbon** — strip from its real numbers (score/items/applied). Same panel/row language for plan
items and the analysis state.
**Perimeter** — strip: Clients (15 m) · Records served · Stopped · Marks. Protection status becomes
the hero panel (connected dot, public URL → upstream, bundle state, since); Needs you as ember/amber
rows only when present; Clients panel with window chips + filter + search on one toolbar line
(wraps on mobile); What happened chart full-width inside one panel without inner box; Policy
collapsed panel.
**Maze** — strip: published state · honest files · traps. Keep its Check→Plan→Apply→Verify flow
(`components/agent/SectionFlow`) but restyle to the panel language.
**Nightscope** — strip: Watching · New hits · Last check. Hits as `Row`s with "Compare in Lineup".
**Lineup** — strip: Open cases · Proof · Notices sent. Compare form as one panel; cases as `Row`s
with strength chip; case view keeps its sections as panels, verdict as hero panel.
**Witness** — strip: Snapshots · Verified · Last snapshot. Snapshots as a compact `PanelList`
(date, source, digest short + Copy, chips, Verify/Details) — the 12 tall cards become 12 rows;
consecutive identical digests grouped ("3 more with the same fingerprint").

## Rules for the build

- Read before editing: `skill://impeccable/reference/craft-floor.md`, this plan, the design doc's
  visual identity, `screens/Apps.tsx`, `components/ui/*`, `App.tsx` shell.
- Keep behaviour, API calls, state and accessible names; e2e (`scripts/e2e-dragnet/ui.mjs`) selects by
  role/name/label/text — check each selector you could break (`grep` the copy you change) and keep the
  same names, or update ui.mjs in the same change.
- No new colours, gradients on surfaces, glass blobs, emoji, decorative icons, stat tiles beyond the
  one strip, card-in-card, or filler copy.
- Responsive: no horizontal page overflow at 360, 390, 768, 1024, 1440, 1920 px; touch targets ≥ 40
  px on mobile.
- Never delete `frontend/dist/`; after `vite build` run `touch dist/.gitkeep`.

## Verification

1. `npx tsc -b 2>&1 | grep '^src/'` empty; `npx vite build`.
2. Screenshots of every tab at 1440/768/390 from the running dev UI (`http://localhost:5173`, read-only:
   navigate and look, never click scan/run/apply/publish/delete) with `/tmp/redesign-before/shot.mjs`
   adapted; assert `document.documentElement.scrollWidth <= innerWidth` per tab and width.
3. `impeccable detect --json --changed` once at the end.
4. The integrator runs `scripts/e2e-dragnet/run.sh`.
