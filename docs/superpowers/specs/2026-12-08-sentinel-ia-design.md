# Sentinel information architecture — phase 1 (regroup)

Approved by the user on 2026-12-08: Sentinel is a product, not a demo. The user
should see one loop (protect → watch live → catch copies), not eight tools.
Phase 1 regroups the navigation only. No feature, screen, route or backend
behaviour is removed; every existing screen component is mounted unchanged
inside a group. Feature names stay (settled decision): they become the
sub-section names.

## Groups (Sentinel brand)

| Group id  | Label     | Question under the title          | Sub-sections, in order (first is default)              |
|-----------|-----------|-----------------------------------|--------------------------------------------------------|
| `apps`    | Apps      | (none, unchanged screen)          | — (the `Apps` screen)                                  |
| `fortify` | Fortify   | Make the app harder to copy       | `dragnet` Dragnet · `tripwire` Tripwire · `carbon` Carbon |
| `live`    | Live      | Watch it while it runs            | `perimeter` Perimeter · `maze` Maze                    |
| `copies`  | Copies    | Find copies and act on them       | `nightscope` Nightscope · `lineup` Lineup · `witness` Witness |
| `settings`| Settings  | (none)                            | `general` General · `overclock` Overclock              |

Vantage brand (attack product, do NOT change its screens): its bar shows
`apps`, `posture` (Posture), `vantage` (Red Team), `settings`. Posture and Red
Team are single screens (no sub-sections). Settings has the same two
sub-sections in both brands.

Each sub-section tab carries the feature name and a one-line question (from
`screens/features.tsx` where present; Carbon: "Make shipped code costly to
read"; Maze: "Feed agents the truth, or decoys"; Overclock: "Your plan";
General: "Core, events, data").

## Shell behaviour (`App.tsx`)

- Top bar (and the narrow-window drawer, both `aria-label="Features"`) list the
  groups only. Icons: Apps `LayoutGrid`, Fortify `ScanSearch`, Live `Radar`,
  Copies `Moon`, Settings `SettingsIcon`, Posture `Activity`, Red Team
  `Crosshair`.
- The `h1` shows the group label. Under it, for groups with sub-sections, a
  sub-navigation `SectionTabs` (new file `components/SectionTabs.tsx`):
  `role="tablist"` with `aria-label="<Group> sections"`, each tab a `button`
  `role="tab"` with `aria-selected`, accessible name = feature name only
  (e.g. "Dragnet"), the question as a smaller second line (`aria-hidden` is NOT
  used; put the question in `aria-describedby` or a visually secondary span
  outside the accessible name, e.g. `title`). Arrow-left/right move between
  tabs (roving tabindex). Visual: the palette (black/gold), the existing
  `NavButton` look; active tab has the gold underline/ink. No new colours.
- Tabpanel: `role="tabpanel"` wrapping the mounted screen, `aria-labelledby`
  the active tab.
- State: `{ group, sub }`. Each group remembers its last sub-section.
  Persist in `localStorage` key `sentinel.nav.v2` as JSON
  `{ group: string, subs: Record<string,string> }`. On load, if `v2` is absent
  migrate from the old `sentinel.screen.v1` value: `dragnet|tripwire|carbon` →
  fortify/<it>; `perimeter|maze` → live/<it>; `nightscope|lineup|witness` →
  copies/<it>; `overclock` → settings/overclock; `apps|posture|vantage|settings`
  → that group. Unknown or invalid stored values fall back to `apps`. Brand
  switch keeps its current behaviour (Vantage → `vantage`, Sentinel → `apps`).
  A group not visible in the current brand falls back to `apps`.
- Cross-links keep working and land on the right sub-section:
  `Apps.onReview` → fortify/dragnet; `Monitor.onOpenMaze` → live/maze;
  `Nightscope.onOpenLineup` → copies/lineup; `Posture.onGoTo(id)` maps a
  legacy screen id through the same migration table.
- The app selector shows on every group except `apps` and `settings`
  (unchanged rule, now by group).
- Focus/scroll reset fires on group change, and on sub change it moves focus to
  the active tab (not the h1) so keyboard users stay in the tablist.
- `Settings` group: `general` renders `<Settings … mode="advanced" />`
  unchanged; `overclock` renders `<Overclock status=… />`.

## Tests

`scripts/e2e-dragnet/ui.mjs` `goScreen(name)` is updated: a group name clicks
the group; a feature name (Dragnet, Tripwire, …) clicks its group, then the
tab with that exact accessible name. All existing calls (`goScreen('Dragnet')`,
`goScreen('Apps')`) keep working. Add checks: the bar has exactly the Sentinel
groups (Apps, Fortify, Live, Copies, Settings); Fortify shows a tablist with
Dragnet selected; arrow-right moves to Tripwire; reloading restores
fortify/tripwire; a stored `sentinel.screen.v1 = "lineup"` (with no v2) opens
Copies/Lineup.

## Non-goals

- No change inside any feature screen component, except removing nothing.
- No backend change. `screens/Wizard.tsx` and `screens/features.tsx`'s
  `FeatureScreen` are not touched (features.tsx may be imported for questions).
- Phase 2 (Fortify protections plan) is a separate contract.
