# Dragnet overhaul: scan, one click, watch the number fall

Short design. Decided with the user on 2026-12-08: do not reopen. Scope is the Dragnet screen and
what it calls. Never touch the Vantage attack simulation (`internal/adversary`, `vantage*.go`,
`screens/Vantage.tsx`).

## Why

A real run showed the pieces work (scan, agent hand-off, verify) but the product feels broken:
after the agent fixed the code the score did not move, `verify_fix` could not close a finding, the
screen is dense (groups, chips, filters, expanders) and the user has to know what to click and in
what order. Goal: **exaggeratedly simple**. Scan, one obvious button, the number goes down on its
own, and it feels premium.

## The flow the user sees

1. Pick an app. If it was never scanned: one button, **Scan now**.
2. After the scan the screen answers three things: *how copyable is my app* (the score), *what is
   wrong* (a short prioritised list in plain words), *what do I do* (ONE primary button).
3. The primary button is chosen by state:
   - automatic fixes exist: **Fix N automatically** (applies them all on a branch, rescans).
   - only agent-fixable findings left: **Fix N with agent** (one hand-off for all of them).
   - agent running: a calm "Agent is working" strip; the screen watches the stored report and
     updates by itself when the agent's `verify_fix` runs.
   - nothing left: **Nothing left to fix**, with Scan again.
4. When the score moves, it counts down/up with a short animation, a "was 40, now 12" delta shows,
   and fixed findings appear as a green "Fixed just now" group before fading from the list.
5. The agent and model are chosen once (remembered). Later clicks launch directly; a small
   "Change" control next to the button reopens the picker.
6. Per finding, a row has one quiet action menu: Fix with agent, Copy fix, Not an issue.

## Backend contracts (additive; existing routes keep their shape)

```
GET  /api/dragnet/history?appId=&limit=      -> [ScanPoint]   oldest first, default 30, max 200
     ScanPoint = { scannedAt, score, findings, critical, high, medium, low }   // score = hardening (100 = clean)
     One row is appended every time a Dragnet report is stored (scan route, apply-all, dismiss, verify rescan).
POST /api/dragnet/fix/apply-all { appId, branch? } -> ApplyAllResult
     ApplyAllResult = { applied:[{findingId,title,path}], remaining, branch?, from?, score }
     Applies every automatic fix, one after another, rescanning between fixes until none is left (max 20
     rounds), all on ONE branch `sentinel/fix-all-<UTC yyyymmdd-hhmmss>` when branch:true, then stores the
     fresh report. 409 app has no folder; 200 with applied:[] when nothing is automatic.
POST /api/dragnet/agent/launch { appId, agent, model?, dryRun?, findingId? | findingIds? | all? }
     Exactly one of findingId / findingIds[] / all:true. all = every finding of the stored report
     (dismissed ones are already gone). Response gains count (number of findings in the report).
     One report lists the findings most severe first and tells the agent to fix them one by one and call
     verify_fix after EACH, on one branch `sentinel/agent-<appId>-<UTC yyyymmdd-hhmmss>`.
```
`verify_fix` on EVERY item kind (including logic items) must finish by running a fresh Dragnet scan and
storing the report, so the screen and the score always match the folder. A closed verdict resets
`needs_human` for that item.

Scanner: `endpoint_map` is `low` unless the exposed routes look sensitive (path contains admin,
internal, debug, export, secret, token, billing, user, account), then `medium`.

## Frontend structure (new files under `src/components/dragnet/` unless noted)

Palette: black and gold; ember only for detected attacks and errors; verdigris for success. Reuse
`components/ui/*`, `lib/score.ts`, `lib/findings.ts` (`findingKey`, `plainTitle`, `effortOf`,
`categoryLabel`, `shortLocation`). No new colours or libraries (Motion is already installed).

```ts
// ScoreHero.tsx
export function ScoreHero(p: {
  hardening: number | null            // report.score; null = never scanned
  history: ScanPoint[]                // oldest first
  counts: FindingCounts
  autofixable: number
  scanning: boolean
  scannedAt?: string
  agentWorking: boolean
}): JSX.Element
// Sparkline.tsx   export function Sparkline(p: { values: number[]; width?: number; height?: number; className?: string })
// lib/useCountUp.ts (src/lib)   export function useCountUp(target: number, ms = 700): number   // respects prefers-reduced-motion

// NextStep.tsx
export type AgentChoice = { agent: AgentInfo['id']; model: string }
export function NextStep(p: {
  state: 'never' | 'scanning' | 'ready' | 'working' | 'clean'
  hasFolder: boolean
  counts: FindingCounts
  autofixable: number
  applyingAuto: boolean
  agents: AgentsResponse | null       // null while loading or when the core predates /api/agents
  choice: AgentChoice | null          // remembered choice, null = not chosen yet
  error?: string | null
  onScan: () => void
  onFixAuto: () => void
  onFixWithAgent: (c: AgentChoice) => void   // launches directly with the (possibly new) choice
  onChangeChoice: (c: AgentChoice) => void   // persist only
  onCheckNow: () => void                      // "I'm done": rescan while the agent strip is showing
}): JSX.Element

// FindingList.tsx
export function FindingList(p: {
  findings: Finding[]                 // open, already filtered by the screen
  fixed: Finding[]                    // closed since the previous report, shown first with a check
  hasFolder: boolean
  query: string
  onQuery: (q: string) => void
  onFixWithAgent: (f: Finding) => void
  onFixAuto: (f: Finding) => void     // opens the existing FixDialog
  onCopyFix: (f: Finding) => void
  onDismiss: (f: Finding) => void
}): JSX.Element
```
`screens/Dragnet.tsx` becomes a thin shell that owns the state machine (never / scanning / ready /
working / clean), the remembered agent choice (`localStorage` `sentinel.agentChoice`), polling of the
stored report (every 2.5 s while `working`, stop after 30 min or when the user leaves), the
"fixed since" diff by `findingKey`, and toasts for results. It keeps using `FixDialog`,
`AgentFixDialog` (only as the "Change agent" and error path), `DismissFindingDialog`,
`DismissedList`, `ConsentDialog`, `AiTriageToggle`.

Premium details: score count-up, delta chip, sparkline, skeleton while loading, consistent 8 px
spacing, visible focus rings, keyboard shortcuts (S scan, F primary action) shown as hints, a11y
live region announcing score changes, reduced-motion respected, empty and error states with a
next step, never a raw JSON error.
