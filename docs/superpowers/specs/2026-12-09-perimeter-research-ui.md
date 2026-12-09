# Perimeter / Live group — functional audit and information architecture

Read-only audit. No repo edits, no git writes, no state-changing requests. The running dev stack (`:7710`, `:7701`, `:8000`, `:34115`) was read with GET/SSE only; a browser session on the Wails dev server was used for screenshots. Paths below are repo-relative to `/home/alejogalim/Documents/Projects/Sentinel`.

**Evidence files:** `/tmp/perimeter-ui/live-perimeter.png`, `perimeter-detail.png`, `perimeter-all.png`, `live-maze.png`, `posture.png`, `settings.png`, `live-default.png`. Playwright ran from `demo/attacker/node_modules/playwright-core` with `/usr/bin/chromium`, headless, viewport 1600×1000.

---

## 0. Bottom line

1. **The list of "agents" is real data, but it is not an attack.** At audit time the gateway held 42 live sessions; every one was the same client: `opencode/latest/2.4.6/cli`, one request each, level 2, reason `cookie-less request flood from this address`, paths `/health` and `/v1/models`. Two probes every 30 s with no cookie create a fresh session per request (`internal/perimeter/detector.go:412-431`); the 10-minute session TTL (`internal/perimeter/gateway.go:29-30`) therefore keeps ~40 rows alive at once. `/tmp/perimeter-ui/live-perimeter.png` shows 42 sessions, 42 "agents caught", 0 absorbed, 0 blocked, 0.0 s detection.
2. **Returning-client memory makes it permanent.** The same address + User-Agent is floored at level 2 (`internal/perimeter/reputation.go:149-177`), and memory lasts 168 h with 1 level/day decay (`internal/perimeter/config.go:125`). `/api/perimeter/reputation` reported **1,036 remembered session rows for one client** (1,012 on the first read a few minutes earlier), one per cookie-less request, so every new session starts at "Agent" before doing anything.
3. **The screen cannot fix the false positive.** There is no Allow/ignore action in the UI. `GET /reputation` and `POST /allow` exist (`internal/perimeter/admin.go:37-38`, `internal/perimeter/admin.go:229-262`, core wrapper `cmd/sentinel-vantage/core.go:425-475`) but `api.ts` never calls them (`cmd/sentinel-vantage/frontend/src/lib/api.ts:1637-1648`). The only actions are **Reset** (per session, whack-a-mole) and **Release address** (after a reset reports it is still pinned).
4. **"Perimeter isn't doing anything" is structurally true for this traffic.** Level 2 has no effect on `/health` (health paths are exempt, `internal/perimeter/gateway.go:1252-1264`) or on `/v1/models` (tarpit starts at level 3, `internal/perimeter/gateway.go:525`). Decoys are only served when a decoy route is requested (`internal/perimeter/gateway.go:507-519`), and these probes never request one. The live feed filters out `request` events (`Monitor.tsx:35-42`) and `ladder` fires only when the level increases (`internal/perimeter/gateway.go:488-501`); a steady level 2 therefore produces **no feed rows at all**. The screen is silent while "42 agents" sit in the table.
5. **Two other screens show Perimeter numbers that are false or unreachable.** Posture shows **Defense 100/100** with "Gateway requests judged 0" and "refused or trapped 0" (`/tmp/perimeter-ui/posture.png`); the handler is registered without `RecentEvents` (`cmd/sentinel-vantage/core.go:491-496`), so those counts are **always zero** and Defense is computed from clones/canaries only (`internal/posture/posture.go:271-292`). Monitor claims "Serving the built-in stub bundle" (`Monitor.tsx:513-517`) while the gateway has actually discovered and serves `~/.local/share/sentinel/maze/Tradequote.bundle.json` (discovery path `internal/perimeter/maze.go:129-176`; `/config` only reports the configured `maze_bundle`, which is empty).

---

## 1. Inventory — Live → Perimeter (`screens/Monitor.tsx`)

Data: `GET /api/perimeter/sessions` (5 s poll, `Monitor.tsx:280-305`), `GET/PUT /api/perimeter/config` (`Monitor.tsx:307-312`, `Monitor.tsx:351-369`), SSE `GET /api/perimeter/events` (`Monitor.tsx:272-279`). Endpoint sources: admin `internal/perimeter/admin.go:22-38`; sessions handler `internal/perimeter/admin.go:60-84`; reset `internal/perimeter/admin.go:91-150`; the core reverse-proxies all of it at `cmd/sentinel-vantage/core.go:72-127`.

| # | Block (file:line) | Shows | Data source (endpoint → handler) | Real / derived / static | Action offered | Verdict |
|---|---|---|---|---|---|---|
| P1 | Watch ring, `Monitor.tsx:136-218`, used `:434` | Gold radar; turns ember when `agents > 0` | Derived from sessions: `level >= 2` (`Monitor.tsx:368-372`) | **Derived** | none | **FIX** — alert means "any session ≥2 in the last 10 min", which is almost always true here. Tie it to material events (attack/tarpit/decoy in the last N min) or make it a pure status ornament. |
| P2 | Five-stat row, `Monitor.tsx:423-444` | Sessions, Agents caught, Requests absorbed, Attacks blocked, Fastest detection | sessions list + `absorbed`, `blocked` from `/sessions` (`admin.go:70-83`); latency from sessions | **Derived / cumulative** | none | **FIX** — see §4.3. Split "absorbed" vs "blocked"; add `tarpit_seconds` (sent but not typed); drop "Fastest detection" or only show it with its sample. "Attacks blocked" is wrong: `blocked` also counts cookieless/coverage/record budgets (`gateway.go:448`, `:1361`, `:1410`, `:1422`). |
| P3 | Threshold strip, `Monitor.tsx:447-452` | `Suspicious ≥ 0.50 · Agent ≥ 0.75 · Tarpit ≥ 0.90` | `GET /config` | **Real** config | none | **MERGE** into the ladder card as a sensitivity control (PUT accepts thresholds, `admin.go:153-201`). Raw floats in the primary view mean nothing to a user. |
| P4 | Offline banner, `Monitor.tsx:454-461` | "Perimeter offline — start it with make dev" | poll failure sets `offline` (`Monitor.tsx:292-295`) | **Real** state | none | **FIX** — developer instruction in an end-user product; no endpoint, no retry, no "wire it" action; stale snapshot is still rendered underneath. |
| P5 | Response-ladder card, `Monitor.tsx:463-529` | 3 live toggles (decoy links, serve decoys, tarpit), bundle note, Open Maze | `GET/PUT /config` | **Real** config/actions | toggles, Open Maze | **FIX** — toggles are genuinely useful. Bundle note is wrong (config-only; discovery result not exposed). Missing: listen/upstream, shield/budget state, effect per level, thresholds (P3). |
| P6 | Empty state, `Monitor.tsx:530-537` | "No sessions yet… start Perimeter with make dev" | local | **Static copy** | none | **FIX** — shown only when Perimeter is up; says "start it" (it is running). Must say "no traffic reached the gateway" and give the proxy URL/wire action. |
| P7 | Sessions header + filters, `Monitor.tsx:539-584` | N live, N flagged, counts per level, text filter, level chips | sessions | **Derived** | filter | **FIX** — sessions are not clients. For cookie-less clients this is one row per request; add client grouping and a "clean/humans" default that does not call them agents. |
| P8 | Session rows, `Monitor.tsx:585-767` | level dot, short session id, risk bar, requests, age, ≤2 signal chips, reason, Reset / Release address | sessions; reset → `POST /sessions/{id}/reset` | **Real** + action | Reset, Release address | **FIX** — no IP/client hash, no UA, no paths, no records taken, no app/upstream, no Allow. Reset per session is unusable when every request is a new session. Group by client (address hash + UA) and act there. |
| P9 | Show all / fewer, `Monitor.tsx:745-760` | expands one level past 10 rows | local | local UI | expand | **MERGE** — grouping removes the need; keep pagination or virtualisation only. |
| P10 | Live feed, `Monitor.tsx:770-804` | last 20 events of kinds ladder/score/decoy_hit/tarpit/attack | SSE `/api/perimeter/events` | **Real stream, structurally empty** | none (rows not clickable) | **FIX** — hides `request`; `score` only exists with an AI key (`gateway.go:1875`); `ladder` only on increase. Steady state = "Waiting for Perimeter events…" forever. Show material events + a request-rate sparkline, and make a row open the client. |
| P11 | Session dialog, `Monitor.tsx:806-912` | risk, requests, detection latency, first/last clock, history sparkline, signals, reason, UA | session object | **Real** but incomplete | none | **FIX** — it is the right place for "why" and "what did they take": add `records` (server sends it), `features` + contributions (server sends them; `model.go:38-45`), canary/decoy served, IP hash, paths, and actions (Allow, Reset). No way to see the thing being protected. |

**Can the user act on these blocks?** Only on P5 (three ladder toggles), P8 (Reset / Release address) and P7 filters. P1–P4, P6, P9–P11 offer no action; in particular the user cannot allow or ignore a false-positive client, cannot raise/lower sensitivity, cannot see the served bundle, and cannot click a feed row to inspect the session.

### What is genuinely good here
- The header/detail components are honest about data provenance; the session payload already carries `records`, `features`, `tarpit_seconds` — the UI just ignores them.
- Reset/Release-address semantics are correctly documented and implemented (`admin.go:86-150`, `Monitor.tsx:314-349`).
- The SSE reconnect logic is solid (`lib/useEvents.ts:33-112`); the problem is what is allowed through the filter.

---

## 2. Inventory — Live → Maze (`screens/Maze.tsx`)

Data: `GET /api/maze/bundle` (`cmd/sentinel-vantage/core.go:1412`), `POST /api/maze/draft` (`core.go:1258`), `POST /api/maze/approve` (`core.go:1338`), `GET /api/maze/stats` (`core.go:1463-1503`), `PATCH /api/apps/{id}` for terms (`core.go:193`).

| # | Block (file:line) | Shows | Source (endpoint → handler) | Real / derived / static | Action | Verdict |
|---|---|---|---|---|---|---|
| M1 | Header + Generate draft, `Maze.tsx:354-381` | one-line thesis; draft button + blocked reason | `POST /api/maze/draft` | **Real** action | draft | **KEEP** |
| M2 | Core-offline banner, `Maze.tsx:384-392` | core not running | `status` prop | **Real** | none | **KEEP** |
| M3 | No-apps card, `Maze.tsx:394-403` | "Nothing to write for yet" | apps | **Real** empty state | none | **KEEP** |
| M4 | Terms for agents, `Maze.tsx:405-411`, def `:1058-1131` | licence + permission contact, saved on the app | `PATCH /api/apps/{id}` | **Real** config/action | save | **KEEP** (function is real; consider collapsing or moving to the app detail later). It correctly warns a re-draft is needed. |
| M5 | Problem notices / loading, `Maze.tsx:413-419` | route errors, stored-bundle read | API errors | **Real** | none | **KEEP** |
| M6 | Signed bundles list, `Maze.tsx:421-444` | other apps with stored bundles; click to switch | `GET /api/maze/bundle` per app | **Real** | switch app | **KEEP** |
| M7 | Stage primer, `Maze.tsx:448`, def `:866-931` | static "what a draft contains" 3-column explainer | none | **Static** | none | **REMOVE** from the normal path. It is documentation, not state; fold one sentence into the no-bundle empty state. |
| M8 | "Absorbed and stopped", `Maze.tsx:449`, def `:934-1013` | decoy hits, agent/human "requests" | `GET /api/maze/stats` | **Real but global and hidden** | none | **MERGE** into Perimeter activity. It is rendered only while `!bundle` (`Maze.tsx:421-449`), so it disappears on the screen users actually see (`/tmp/perimeter-ui/live-maze.png` has no counters). Counts are gateway-wide, not per app, despite the `appId` query (`core.go:1476-1484`), and "agent" there means level ≥1 while Monitor means level ≥2. |
| M9 | Bundle status, `Maze.tsx:455-465`, def `:659-757` | signed/stale, rotation, v, counts, signature, 3-stage strip | bundle | **Real** | copy signature | **KEEP** — the best block on the screen. |
| M10 | Honest files list + viewer + copy, `Maze.tsx:467-505`, `:525-560` | AGENTS.md / llms.txt / robots.txt content | bundle | **Real** content | copy | **KEEP** |
| M11 | Decoys list + body + canary copy, `Maze.tsx:507-523`, `:545-580` | routes, kind, body, canary | bundle | **Real** content | copy | **KEEP** |
| M12 | Sign-off gate / linter, `Maze.tsx:606-615`, def `:762-863` | blocking/warn problems, Approve & sign | draft verdict + `POST /api/maze/approve` | **Real** | approve | **KEEP** |
| M13 | Honesty footer, `Maze.tsx:621-623` | signature ≠ uncopyable; rotation | static | **Static** (true) | none | **KEEP** (merge into M9). |
| M14 | Pre-bundle paragraph, `Maze.tsx:624-629` | what drafting reads/writes | static | **Static** | none | **MERGE** into the empty state. |

**Can the user act on these blocks?** Yes on M1 (draft), M4 (save terms), M6 (switch app), M9 (copy signature), M10/M11 (copy content) and M12 (approve & sign). M7/M8/M13/M14 are read-only; M8 is also invisible on the screen users actually use.

### Maze's empty / offline states
- No app: card says add an app (good).
- Core offline: banner + disabled Generate (good).
- App selected, no bundle yet: Terms card, optional "signed bundles" list, Stage primer, and (if `stats` returns) the absorbed counters. It does not say **whether Perimeter is running** or whether the last signed bundle is what is being served — it says "ready for Perimeter" (`Maze.tsx:250`) even if Perimeter is down.
- Stored bundle: status + files/decoys/linter; all live counters disappear (M8). `/api/maze/stats` answering 502 when Perimeter is down is handled by hiding the block entirely (`Maze.tsx:275-289`), which is honest but indistinguishable from "no numbers yet".

---

## 3. Perimeter bits outside Live

| Area | Block (file:line) | Shows | Source | Real? | Action | Verdict |
|---|---|---|---|---|---|---|
| Posture | Defense score card, `Posture.tsx:115-125` | 100/100 "what the app did about it" | `GET /api/posture/{id}` → `internal/posture/posture.go:271-292` | **Derived, currently misleading** | See Perimeter | **REMOVE** from Posture (or wire real events first, then keep one line). With 0 gateway events it is 100 solely because two lookalikes were found; the card implies the gateway pushed back. |
| Posture | Gateway rows, `Posture.tsx:176-187` | requests judged / refused or trapped | same | **Static zero** — handler registered without `RecentEvents` (`core.go:491-496`), so `CountGateway` never runs (`internal/posture/route.go:87-94`) | none | **REMOVE** until wired. The endpoint has the machinery (`internal/posture/posture.go:394-409`); it is simply not connected. |
| Posture | `pressure` line mentioning the gateway, `internal/posture/posture.go:312-314` | "put Perimeter in front" | derived | Real but unreachable while other pressure exists | cross-link | **KEEP** text; **MOVE** the gateway detail to Live. |
| Settings | Services list + diagnostics, `Settings.tsx:58-63`, `:92-97`, `:183-188` | static `localhost:8000/7701/7700` URLs | hard-coded strings | **Static** | Copy diagnostics | **FIX** (live health dots via proxied `/api/perimeter/healthz`, core `/api/health`) or **REMOVE** the "Services" card; a URL is not a status. |
| Settings | Event stream count, `Settings.tsx:58-60`/shell `App.tsx:217` | "live · 0 received" | core `/api/events` (`core.go:252-254`) | Real, but not Perimeter's stream | none | **FIX** label: it counts the core bus, not gateway events; otherwise it reads as "Perimeter dead". |
| Fortify | Protections panel, `components/fortify/ProtectionsPanel.tsx` | canaries, honest files, robots trap | `internal/protect/plan.go:48-89` | Real | apply/preview | No Perimeter item in the GUI. The P-perimeter gateway config exists only as MCP tools (`cmd/sentinel-vantage/mcp_write.go:779`, `:983-1079`) and the package route (`core.go:385-417`), which no React screen calls. **ADD** a "wire the gateway" entry (see §7.3). |
| Apps | App selector, `App.tsx:343`, `:516-520` | shows app dropdown on every non-Apps/Settings group | selected app | Real selection | select | **FIX/REMOVE for Perimeter**: `Monitor` receives only `onOpenMaze` (`Monitor.tsx:253`), so the selector does nothing. Use it to bind the upstream, or hide it. |
| Global | Brand/Posture cross-link, `Posture.tsx:120` → `App.tsx:295-305` | "See Perimeter" switches brand to Sentinel/Live | nav | Real | navigate | **KEEP**; it should land on the new status strip, not the old table. |

There are no other Perimeter references in the frontend: `rg -i "perimeter|gateway"` over `cmd/sentinel-vantage/frontend/src` returns only Monitor, Maze, App/nav, Settings strings, Posture, the API types, the event hook comment, and the Witness evidence copy (`components/EvidencePanel.tsx:166`).

---

## 4. Why the screen says "lots of agents" and "nothing is attacking"

### 4.1 "Lots of agents" = one client, one row per request

The list is **observed live traffic**, not a catalog of known agents: `/sessions` is the gateway's live session map (`admin.go:62-83`) and nothing in it is pre-seeded. The number grows with traffic because of the mechanics below.

1. No cookie → fresh random session id and a `Set-Cookie` (`internal/perimeter/detector.go:412-431`). The observed client never sends it back, so every request is a new session.
2. Two probes (`/health`, `/v1/models`) every 30 s = 4 requests/min. Session TTL is 10 min (`gateway.go:29-30`), so ~40 rows are alive at any time. The screenshot's 42/40 matches this exactly.
3. Each of those new sessions is immediately floored to level 2 by returning-client memory (`gateway.go:558-567`, `reputation.go:149-177`) and/or the cookie-less flood budget (`gateway.go:568-576`; default 30 per 10 min, `config.go:57-59`). Latency is set in the same scoring call as `FirstSeen`, so it is **0.0 s** (`gateway.go:715-719`) — the "Fastest detection" stat is an artifact of reputation, not a detection.
4. `/api/perimeter/reputation` showed **1,036 remembered session rows, one client** (`ipHash d9cf…`, UA `opencode/…`, decayed level 2). The memory lasts 168 h (`config.go:125`) and there is no UI to allow it.
5. The table is grouped by level, not by client; all 42 rows look identical. Even a careful user cannot tell it is one client unless they read the identical reason/UA in the dialog.

### 4.2 "Nothing is attacking" = no action exists at this level/path
- `/health` is exempt at every level (`gateway.go:1257-1264`); `/v1/models` is a data path but tarpit requires level 3 (`gateway.go:525`). Level 2 changes nothing for either.
- Maze decoys are only served when the client requests a decoy route (`gateway.go:507-519`); these probes don't.
- `absorbed` only increments on decoy serves and tarpit/withhold (`gateway.go:508`, `:1350`, `:1798`); `blocked` only on shield/budget (`gateway.go:423`, `:448`, `:1361`, `:1410`, `:1422`). Both were 0, correctly.
- The feed filters `request` out (`Monitor.tsx:35-42`, `Monitor.tsx:273`) and ladder events fire only on an increase (`gateway.go:490-501`). A level that stays at 2 emits nothing, so the "Live feed" says "Waiting for Perimeter events…" even with 42 sessions.
- The SSE probe confirmed the stream itself works: it delivered `{"kind":"request","path":"/health"}` and `{"kind":"request","path":"/v1/models"}` events every 30 s. The screen is hiding the only thing that is happening.

### 4.3 Numbers whose labels overclaim
| UI label | Source | Reality |
|---|---|---|
| Agents caught | sessions with `level >= 2` (`Monitor.tsx:369`, `:425`) | Classification only; level 2 has no enforcement on ordinary paths. Includes returning tooling. |
| Requests absorbed | `snapshot.absorbed` (`Monitor.tsx:426`) | Decoys + tarpit/withhold, cumulative since process start, gateway-wide. |
| Attacks blocked | `snapshot.blocked` (`Monitor.tsx:427`) | Shield **and** cookieless/coverage/record-budget refusals; not all are "attacks". |
| Fastest detection | min `latency_ms` over live sessions (`Monitor.tsx:106-117`, `:428`) | 0.0 s for reputation-floored sessions; not a detection quality measure. |
| Serving the built-in stub bundle | `config.maze_bundle` only (`Monitor.tsx:513-517`) | Gateway discovered and serves `Tradequote.bundle.json` (`maze.go:129-176`). Copy is also stale: the fallback is `HonestOnlyBundle`, not a "stub". |
| Defense 100/100 | `internal/posture/posture.go:271-292` | No gateway events were ever supplied (`core.go:491-496`); the score is 100 because of lookalikes/canaries. |
| Maze "absorbed" | `/api/maze/stats` (`core.go:1463-1503`) | Gateway-wide, not per app; counts level ≥1 as "agent" while Monitor uses ≥2; hidden once a bundle exists. |

---

## 5. Empty / idle / offline states — what the user actually sees

| Situation | Current rendering | Problem |
|---|---|---|
| Perimeter down, first load (also after restart) | Offline banner (`Monitor.tsx:454-461`); ladder card absent (`config === null`); sessions section rendered with `0 live · 0 flagged` and then **"No sessions match this filter." + Clear filters** (`Monitor.tsx:539-584`, `:603-620`), plus "Waiting for Perimeter events…" | No traffic is impossible to distinguish from "filtered out"; no way to start/wire; the main advice is `make dev`. |
| Perimeter down after data was seen | Banner + **stale snapshot rows** still rendered (snapshot never cleared on error) | User can act on sessions that may be gone; risk numbers age silently. |
| Perimeter up, no traffic | "No sessions yet. Start Perimeter with make dev and traffic will appear here." (`Monitor.tsx:530-537`) | It is already started; tells the user to start it again; never gives the proxy URL or says "put the gateway in front of the app". |
| Traffic, all clean | 0 agents, 0 absorbed, 0 blocked, a level-0 group; no all-clear message | No positive confirmation that protection is working; the screen reads as empty. |
| Traffic, one cookie-less tool | 42 rows, 42 agents, identical reason, 0 outcomes | Looks like an attack wave; no allow/ignore; reset is futile (new session next request). |
| Perimeter up, bundle stale | Monitor says "Serving <app> · signed" (or stub), no rotation/stale check; Maze says "Signed — stale" | The two screens disagree; Live never warns that the bundle is 9 days old (`/tmp/perimeter-ui/live-maze.png`). |
| Maze with a signed bundle | No absorbed/agent counters (`Maze.tsx:421-449`) | The only screen with a bundle hides the only live outcome. |
| Core down in Maze | Banner + disabled actions (good) | Missing "Perimeter is also down, so nothing is being served" when core is up but gateway is not. |
| Settings | static Services list, event count 0 (`Settings.tsx:58-63`, `:92-97`) | No live check; "0 received" looks like failure even while 40 gateway sessions exist. |
| Posture | Defense 100, gateway rows 0 (`Posture.tsx:115-125`, `:176-187`) | A perfect score with no gateway traffic. |

---

## 6. Classification (strict: no function → remove)

### KEEP (real, useful, action or trustworthy state)
- Maze: Generate draft, offline/empty cards, problem notices, signed bundles, bundle status, honest-file viewer/copy, decoy viewer/canary copy, sign-off gate/linter, terms (real config), honesty footer.
- Perimeter: reset/release-address actions (keep inside a client drawer), ladder toggles, SSE subscription/reconnect.
- Posture: the cross-link to Perimeter (once the numbers move).
- Fortify: the existing three protections plan (unchanged).

### FIX (useful idea, broken/misleading/unclear)
- Watch ring alert rule; five-stat row; offline banner; ladder card truth; no-sessions copy; session header/filters; session rows (client grouping); feed; session dialog; Settings services/event label; app selector on Perimeter; Maze absorbed counters (placement + per-app label); core-vs-gateway status in Maze.
- Backend wiring: served-bundle status, client identity in `/sessions`, posture gateway events.

### MERGE
- Threshold strip → ladder card.
- Show-all control → client list pagination/virtualisation.
- Maze StagePrimer + pre-bundle paragraph → one empty-state paragraph.
- Maze "Absorbed and stopped" → Perimeter activity/summary.
- Posture gateway rows → Live status strip (or delete).
- Settings services → diagnostics with live checks.

### REMOVE
- "Agents caught"/"Sessions" as the primary pair (replace with "clients seen" + "needs attention"; sessions are an implementation detail).
- "Fastest detection" (misleading artifact).
- Posture Defense card + gateway rows **until** `RecentEvents` is wired (today they are a static lie).
- "Serving the built-in stub bundle" copy.
- Stage primer as a permanent block.
- Static "Services" list if it cannot be made live.

---

## 7. Proposed information architecture — Live group

The screen must answer, in this order:

1. **Is it protecting?** — gateway up, listening → upstream, in front of which app, which bundle is actually served, shield/ladder on, since when.
2. **Is anyone reaching it?** — traffic in the last 15 min; distinguish *no traffic* from *clean traffic*.
3. **Who is hitting me now?** — clients (not sessions), with identity evidence and level/why; clean clients collapsed.
4. **What did they try / take?** — paths, records, decoy routes, canaries received, tarpit holds.
5. **What did we do?** — ladder raises, decoy served, blocked, tarpitted, absorbed, with time.
6. **What do I do next?** — allow a false positive, adjust sensitivity, open Maze, wire the gateway.
7. **What is being served?** — bundle rotation/staleness/signature (belongs in 1, with a link to Maze).

### 7.1 Proposed Perimeter screen (top to bottom)

```
Perimeter                                              [Open Maze] [Wire gateway]
┌ Protection ───────────────────────────────────────────────────────────────────┐
│ ● Protecting · :8000 → http://localhost:8080 · shield on · ladder on           │
│ Bundle Tradequote 2026-12-06 · signed · stale 3d · 3 files / 3 decoys         │
│ Last 15m: 1 client · 40 requests · 0 refused · 0 tarpitted · 0 decoys served   │
└───────────────────────────────────────────────────────────────────────────────┘
[ Attention banner — only when there is something to do ]
  "1 client is flagged as an agent but looks like local tooling — allow it?"
  | "No request has reached :8000 in 30m — put the gateway in front of the app."
  | "The served bundle is stale — open Maze to re-sign."

Clients · last 15m                          [All] [Needs attention] [Clean] [search]
┌───────────────────────────────────────────────────────────────────────────────┐
│ ● Agent  local tooling · opencode/2.4.6 · 4/min · /v1/models · ⇒ allow       │
│ ● Clean  Chrome 131 · 6/min · /, /api/quote · 12s ago                        │
└───────────────────────────────────────────────────────────────────────────────┘
  (expand a client → risk history, why: top features + contributions, records,
   paths, canaries/decoys served, tarpit time, actions)

What happened · material events only                     requests/min  ▁▂▄▆▃
14:02  decoy served   client d9cf…  /pricing-spec   canary resolveTenant…
14:01  tarpit         client d9cf…  /api/materials  held 2.0 s
13:58  ladder ↑3      client d9cf…  data budget: 312 records
[Show all / by client]

Response ladder & sensitivity · applies live            (collapsed by default)
  decoy links [on]   serve decoys [on]   tarpit [on]
  suspicious 0.50 ─── agent 0.75 ─── tarpit 0.90
```

**Blocks and what they answer**

| Block | Answers | Data (existing unless marked) | Action |
|---|---|---|---|
| Protection strip | Is it protecting, in front of what, with what content? | `/config`: `listen`, `upstream`, `shield`, `budget`, `ladder`; **new** `served_bundle` + `started_at` in `/config` or `/status`; `/sessions` counters | Copy proxy URL; Open Maze; Wire gateway |
| Attention banner | What needs me now? | Derived: no traffic, stale/no bundle, flagged-but-recognized client, upstream down (`GET /healthz` through the proxy; core `GET /api/health` for the core) | Allow, re-draft, wire, dismiss for 1 h |
| Clients | Who is hitting me? At what level, and why? | `/sessions` grouped by `ipHash`+`UA` (**add `ip_hash` to the session JSON**, `hashIP` is keyed/non-reversible at `internal/perimeter/attribution.go:82-93`); `level`, `reason`, `signals`, `requests`, `last_seen`, `ua`, `records` | Allow (from `/reputation`), Reset, Release address, open drawer |
| Client drawer | What did they take? What did we do? | `features` + `model.Contributions` (server already sends `features`, `model.go:38-45`), `records`, `history`, decoy/canary events, tarpit events | Allow/Reset; "Copy evidence" |
| What happened | What changed, and when? | SSE `decoy_hit`, `canary_served`, `tarpit`, `attack`, `ladder` (why the current filter is empty); **add** request-rate aggregation from `request` events (client-side) | Open client |
| Ladder & sensitivity | What will happen at each level; how sensitive am I? | `GET/PUT /config` (thresholds are already writable, `admin.go:153-201`) | toggles + sliders (Ratchet) |
| Recognized clients (drawer) | Why do flags persist across sessions? | `GET /reputation` (`admin.go:37`, `serveReputation` `:212-222`) — **group by ipHash+UA**: it currently returns one entry per session (1,036 for one client) | Allow for 7 days (`POST /api/perimeter/allow`, core `core.go:425-475`) |

**Deliberate removals from the current screen:** the five big stats as the hero, level-grouped session rows, the threshold line as a separate block, "Fastest detection", the show-all control, and the empty-state `make dev` copy.

### 7.2 Proposed Maze screen (authoring, not telemetry)

Keep Maze as "what agents are served", in this order:

1. **Bundle status** (signed/stale, rotation, files, decoys, signature) — with one new line: *"Perimeter is serving this bundle"* or *"Perimeter is not running / is serving another app"* (same served-bundle source as the status strip).
2. **Honest files** (view/copy) and **Decoys** (view body/canary).
3. **Sign-off gate** (linter + Approve & sign), next to the content it signs.
4. **Signed bundles** switcher (only when there are others).
5. **Terms for agents**, collapsed by default; still per app; still warns re-draft is required.
6. **Empty state only:** one sentence on the three stages + Generate draft.

Remove the absorbed counters from Maze (they move to Perimeter). Remove the permanent StagePrimer. Keep the honesty footer as a line under the signature.

### 7.3 What moves where

| Block | From | To | Why |
|---|---|---|---|
| Absorbed/decoy counters | Maze | Perimeter summary/activity | They are live gateway outcomes, gateway-wide, not bundle content. |
| Defense score + gateway rows | Posture | Live Perimeter (or delete) | Posture must not show a gateway number it cannot source. |
| Wire/start gateway (P-perimeter preview, apply, verify, package) | MCP only | **Fortify → Protections** (a fourth item) *and* Live empty-state action | It is an installation step and the only way "Protect it" becomes true in the product. Reuse the existing MCP logic (`mcp_write.go:983-1120`) and package route (`core.go:385-417`). |
| Static services list | Settings | Settings diagnostics with live checks, or remove | A URL is not a status. |
| Canary/attribution story | Perimeter (missing) | Copies → Witness evidence / Lineup | Evidence already exists (`components/EvidencePanel.tsx:160-176`); Perimeter should link "who received it" there rather than duplicate it. |
| App selector | Live | Apps / gateway binding | On Perimeter it currently does nothing (`Monitor.tsx:252`); use the selected app only if it can set/verify `upstream`. |

### 7.4 State model for the new Live screen

| State | Condition | What is shown |
|---|---|---|
| Gateway down | `/healthz` or `/sessions` fails | Red status, endpoint, "Wire gateway / start it" instructions + copied run command; no stale client table. |
| Up, not fronting an app | `/config.upstream` does not match any app URL | Amber status: "Gateway is on :8000 but fronts `x`, not this app"; use the app selector to fix. |
| Up, no bundle | served bundle = honest-only | Amber: "Serving honest notices only; no decoys will be served" + Open Maze. |
| Up, bundle stale | `rotation < today` | Amber: "Bundle is N days stale; serving last verified" + Open Maze. |
| Up, no traffic in 15 m | 0 clients | Calm: "Watching. No request has reached :8000 yet" + proxy URL + "open the protected app". |
| Up, clean traffic | clients > 0, none ≥1 | Green: "N clients, all below the suspicious threshold" (no "agent" language). |
| Up, flagged client | any client ≥2 | Client list sorted by risk; attention banner only if actionable (new client, material event, allow candidate). |
| Up, material activity | decoy/tarpit/attack/ladder-up | Activity rows + counters; WatchRing pulses once per material event, not continuously. |

The watch ring then has a real meaning (a material event in the last N minutes), not "any level-2 session exists".

---

## 8. Data/API gaps blocking the design (smallest possible work)

1. **Client identity:** add `ip_hash` (already computed by `hashIP`, `attribution.go:82-93`) to the session JSON in `admin.go:60-84`, or add `GET /clients` aggregating live sessions by `ip_hash`+`UA`. The UI cannot group or allow without it.
2. **Served bundle truth:** expose the bundle the gateway actually loaded (app, rotation, signature, path, whether decoys exist) and `started_at`/uptime. Today `/config.maze_bundle` is the config string, not discovery (`config.go:22`, `main.go:63-80`).
3. **Frontend types:** `PerimeterSnapshot` is missing `tarpit_seconds` (sent at `admin.go:81`), `PerimeterSession` is missing `records` (sent at `admin.go:66-68` and in `gateway.go:145-169`), `PerimeterConfig` is missing `listen`, `upstream`, `shield`, `budget` (all sent at `config.go:14-39`). This is a pure win.
4. **Allow action:** `POST /api/perimeter/allow` exists and clears durable rows (`core.go:425-475`). Add it to `api.ts` and the client drawer. Note honestly: allowing clears reputation only; an allowlisted address can still be raised by the cookie-less **budget** (`gateway.go:568-576` checks only the count, not the allowlist). Either accept "Allow suppresses history but the 30/10 min budget still applies", or add an allowed-address bypass in `observe` for the local-tooling case and say so in the UI.
5. **Posture:** wire `RecentEvents` in `core.go:491-496` (function exists at `posture.go:394-409`) or remove the two rows. Prefer wiring, and change the defense card to say "in the last 5 minutes" with the event count.
6. **Maze per-app:** Perimeter sees one gateway; either label the absorbed counters "this gateway (all apps)" or remove them from Maze. They are already going to Perimeter in this proposal.
7. **History:** `/sessions` has one point per live session and a 10-min TTL. "What happened" across the last hour needs either the SSE ring in the core or the durable `events` table (`SaveAttributionEvent`, `internal/store/attribution.go:154-170`) exposed read-only. Without it, the activity block can only show the current page session.

---

## 9. Implementation order (highest utility per hour)

1. **Truthful status + states (UI + small `/status`)**: protection strip from `/config`, served bundle, gateway down / no traffic / clean / flagged states. Removes the "nothing is happening" failure.
2. **Clients, not sessions**: add `ip_hash`; group; show UA; collapse clean; add Allow (from `/reputation`) and Reset/Release in the drawer. Removes the "lots of agents" failure.
3. **Feed becomes activity**: show decoy/canary/tarpit/attack/ladder and a request-rate line; make rows clickable. Fixes the permanent "Waiting…".
4. **Maze cleanup**: remove counters and StagePrimer, add "serving this bundle" truth, keep bundle/linter/content. Fixes the screen that actually has a bundle.
5. **Posture honesty**: wire events or remove the two rows/card. Fixes the 100/100 lie.
6. **Wire the gateway in the product**: surface P-perimeter preview/apply/verify (and `POST /api/perimeter/package`) in Fortify + Live empty state, so "Protect it" is an action, not a prerequisite.
7. **Nice-to-have after the demo:** sensitivity sliders (Ratchet), detection-quality panel (Assay), per-client evidence export.

**Do not** add new decorative blocks before 1–4: the current failure is not a lack of panels, it is that three existing panels report the wrong thing.

---

## Appendix A — Live readings used in this audit (2026-12-09, ~08:55–08:59 CET)

```
GET :7710/api/perimeter/sessions
{"absorbed":0,"blocked":0,"tarpit_seconds":0,
 "sessions":[42 rows, all: ua "opencode/latest/2.4.6/cli", level 2, risk .999,
             reason "cookie-less request flood from this address",
             signals ["reputation","cookieless_flood"], requests 1, records 0]}

GET :7710/api/perimeter/config
listen ":8000", upstream "http://localhost:8080", admin "127.0.0.1:7701"
thresholds [0.5,0.75,0.9], ladder {decoy_links:true,maze:true,tarpit:true}
shield.enabled true, budget {cookieless_per_10m:30, cookieless_data_per_10m:5,
 records_per_session:300, records_per_ip_day:800, coverage_per_hour:0}
reputation {max_age_hours:168, decay_hours:24}, retention {days:30}
maze_bundle ""          ← configured value; discovery still loaded Tradequote

GET :7710/api/perimeter/reputation
remembered 1036 (1012 on the first read); grouped by ipHash+UA: 1 client,
1036 session entries, max level 2, decayed 2

SSE :7710/api/perimeter/events (35 s)
: ok
data {"kind":"request","path":"/health","level":2,...}
data {"kind":"request","path":"/v1/models","level":2,...}
(2 events/30 s; no ladder/decoy/tarpit/attack events)

Disk: ~/.local/share/sentinel/maze/Tradequote.bundle.json
{app:"Tradequote", rotation:"2026-12-06", signature 88 chars, 3 files, 3 decoys}
today: 2026-12-09 → the served bundle is stale.

Posture (Tradequote): exposure 49, defense 100,
inputs.gatewayEvents 0, inputs.gatewayBlocked 0.
```

## Appendix B — Screenshots

- `/tmp/perimeter-ui/live-perimeter.png` — 42 sessions / 42 agents / 0 absorbed / 0 blocked / 0.0 s; ten identical "Agent" rows and a "Waiting for Perimeter events…" feed.
- `/tmp/perimeter-ui/perimeter-all.png` — the same list expanded to all 42.
- `/tmp/perimeter-ui/perimeter-detail.png` — a session dialog: risk 1.00, 1 request, 0.0 s, `reputation` + `cookieless_flood`, UA `opencode`, no address, no path, no action.
- `/tmp/perimeter-ui/live-maze.png` — a signed (stale) bundle; no live counters anywhere.
- `/tmp/perimeter-ui/posture.png` — Defense 100/100, gateway judged 0, refused 0.
- `/tmp/perimeter-ui/settings.png` — static Services URLs, "live · 0 received".
- `/tmp/perimeter-ui/live-default.png` — Live group default (Perimeter).

## Appendix C — References

- IA constraints and approved group names: `docs/superpowers/specs/2026-12-08-sentinel-ia-design.md`.
- Measurement candidates that map to the proposed blocks (Assay = detection quality, Ratchet = threshold cost, Tally = per-session explanation): `docs/research/2026-12-06-measurement-and-ops.md`.
- Perimeter contract (admin routes, session shape, counters, beacon, ladder): `WORKFLOW.md` lines ~774-915.
- Design rule "every number shown comes from a real run" and "the watch ring is the one bold element": `AGENTS.md` and `docs/superpowers/specs/2026-12-05-sentinel-design.md` (visual identity section).

## Appendix D — Verification method / limits

- Read-only GETs to the core (`:7710`) and the admin API (via the core proxy); one SSE read for 35 s. No request was sent through the gateway `:8000` and no UI control that writes state was activated; the Playwright session clicked only navigation tabs, one session row (opens a dialog), "Show all", and the brand toggle.
- The dev stack was already running the audit harness itself; the 42 "agent" sessions are that harness polling `/health` and `/v1/models`, not a simulated attacker. This is still a valid reproduction of the false-positive loop, and the arithmetic (4 req/min × 10 min TTL ≈ 40 rows) explains the user's "lots of agents".
- Screenshots use system Chromium because Playwright's browser cache on this machine has only Firefox; Playwright itself came from `demo/attacker/node_modules/playwright-core`.
