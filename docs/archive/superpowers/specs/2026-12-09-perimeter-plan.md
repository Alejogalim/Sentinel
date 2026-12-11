# Perimeter — plan (2026-12-09, planning only)

Research (m4, read-only, measured in isolated copies):
`2026-12-09-perimeter-research-code.md` (what the code does, defect ledger, live readings),
`-market.md` (Cloudflare, DataDome, HUMAN, Arcjet, Vercel BotID, Anubis, tarpits, TollBit,
Web Bot Auth, deployment modes, legal limits), `-ui.md` (block-by-block audit, IA).

## Diagnosis — why it "does nothing"

1. **No traffic goes through it.** Apps store and open `:8080`; Red Team attacks `app.URL`; the
   gateway listens on `:8000`; the screen never shows the gateway URL or says traffic bypasses it.
2. **The 42 "agents" are one client: our own `opencode` CLI.** Cookie-less requests make a new
   session per hit; a per-IP flood rule pins it at level 2; reputation remembers 1,043 copies and
   reloads them on restart. Reset clears one session; the only cure (`POST /allow`) has no UI.
3. **Nothing on screen is an outcome.** "Agents caught" = sessions at level ≥ 2; "fastest detection
   0.0 s" is an artefact; absorbed/blocked are in-memory; the feed hides `request` events and
   `ladder` only fires on increases, so it waits forever; "built-in stub bundle" is false (the real
   Tradequote bundle is served); Posture's Defense 100/100 has its gateway inputs unwired.
4. **What actually works is invisible.** In an isolated run the gateway stopped a clean Chrome
   scraper at its data budget (610 records), marked 10 decoy rows, wrote 36 response digests and 4
   key orders to the ledger in one minute. None of it reaches the screen. The bench just showed
   copied **data** is what survives into clones, so these marks are Sentinel's strongest evidence.
5. **It breaks legitimate clients.** Any non-browser client (API, mobile, curl) reaches level 3
   (tarpit 30 s + 429) in about 5 requests. A clean beacon switches the model off and is forgeable;
   modern browser agents get it for free, so the budgets are the real defence.
6. **It only works where the owner controls the edge.** Reverse proxy only; nothing for Vercel /
   Netlify / Cloudflare-hosted apps; "hosted Perimeter" in Nucleus is a comment.

## What Perimeter is for (product statement)

"See who takes your app's data, stop them at a budget, mark what they took, and hand you the
evidence." Not an AI detector score. Outcomes are records taken, marks served, refusals, and the
client that did it.

## Phase 1 — make it real (backend)

1. **Protected URL.** Each app gets `protected_url` (the gateway address in front of it). Apps
   "Open", Red Team, Tripwire Check and Lineup use it when set. The gateway knows which app it
   fronts (upstream ↔ app match). Without this the process is unused.
2. **Clients, not sessions.** Group by `ip_hash + UA` (`ip_hash` already computed). New
   `GET /clients` with requests, records/budget, last path, top paths, level, why, marks served.
3. **False positives fixed.** `POST /forget` (session, client or address: clears reputation,
   durable rows, address window); Allow also bypasses the cookie-less budget for that client;
   loopback tooling (our own CLIs, dev servers) is labelled, not counted as attacks.
4. **API policy.** Per-path mode: `browser` (today's model + beacon) vs `api` (budgets only, no
   headless/no-JS scoring), plus declared clients (generalised Vouch token). Default: JSON routes
   that the app's own frontend calls with a session stay `browser`; others `api`.
5. **Persistence that matters.** Persist hard flag, per-session and per-address record counts and
   pin expiry; a restart never forgives a copier. Persist `ladder`, `attack`, `tarpit`, `withheld`,
   `decoy_hit`, `canary_served` events.
6. **Bridge to the core.** Core subscribes to the gateway's SSE, stores events, exposes
   `GET /api/perimeter/overview` (running, upstream health, served bundle, last request, counts by
   window, outcome counters, warnings) and `GET /api/perimeter/activity` (1 h / 24 h / 7 d).
   Posture's gateway inputs read from it. `/api/maze/stats` reads it per app.
7. **Marks feed.** `GET /api/perimeter/marks` = ledger tail (canary, served id, session, path,
   time), linked to Lineup/evidence packs.
8. **Self-test.** `POST /api/perimeter/selftest`: a labelled loopback client (curl pager + Playwright
   if present) goes through the gateway; returns first level, actions, records, pass/fail. Answers
   "is it working?" without waiting for an attacker; never counted as real traffic.
9. **Truthful bundle.** `/status` reports the bundle actually loaded (app, rotation, signature, has
   decoys), uptime, and the model's provenance ("simulated corpus, n=1099").
10. **Defaults not tied to Tradequote.** Shield page-size caps, Vouch path, probe skips become
    config generated per app (from Dragnet's endpoint map).

## Phase 2 — the Perimeter screen (what is on it, in order)

```
Perimeter                                       [Open protected app] [Run self-test]
┌ Protection ───────────────────────────────────────────────────────────────────┐
│ ● Protecting Tradequote · :8000 → :8080 · bundle signed today · since 09:12    │
│ Last 15 min: 3 clients · 214 requests · 612 records served · 1 stopped         │
└───────────────────────────────────────────────────────────────────────────────┘
[Needs you] only when actionable: gateway down · traffic bypasses the gateway ·
            stale bundle · a flagged client that looks like your own tooling (Allow)

Clients · last 15 min                    [Needs attention] [All] [search]
  ● Stopped   Chrome 131 · d9cf… · 610 / 300 records · /api/materials p26 · 10 marks served
  ● Watching  python-httpx · 4c1a… · 40 req · api policy · 0 marks
  ○ 2 visitors (collapsed)
  → drawer: records vs budget, timeline (paths + actions), marks + served ids,
    beacon facts, why (top signals), [Allow] [Forget] [Copy evidence] [Open in Lineup]

What happened · outcomes only               requests/records ▁▂▄▆▃ (1h/24h/7d)
  14:02 stopped at budget   d9cf…  612 records
  14:01 decoy rows marked   d9cf…  2 rows, ids BM-…
  13:58 attack refused      7a21…  /../.env (shield)

Policy (collapsed): routes browser/api · budgets 300/800 · ladder steps · sensitivity
            — saved to the gateway config, not "applies live" and lost on restart
```

Quiet state: "Watching. No client crossed a budget or received a mark in the last 24 h."
Never an empty session list, never "agents caught" for tooling.

Remove: the 5 hero stats (Sessions, Agents caught, Absorbed, Blocked, Fastest detection), the
level-grouped 42-row census, the threshold line, "Show all", the radar ring driven by level counts
(keep it only as a pulse on a real outcome), the empty live feed, the stub-bundle line, the
make-dev empty copy, the App selector when it cannot change the upstream.

Maze tab becomes authoring only: bundle status ("Perimeter is serving this bundle" / not),
honest files, decoys, linter + sign, terms. Its absorbed counters move to Perimeter; the permanent
stage primer goes.

Elsewhere: Posture's Defense card reads the bridged events or is removed. Fortify gets a 4th
protection **"Put Perimeter in front"** (existing `P-perimeter` preview/apply/verify + package
route), verified by the self-test, not just by the YAML loading. Settings' static services list
becomes live checks or goes.

## Where it lives

Perimeter stays in **Live** (monitoring, clients, outcomes, policy). Only the one-time setup step
"Put Perimeter in front" is also listed in Fortify's protections plan, because that is where the
user installs things; it links back to Live once the self-test passes.

## Alerts (desktop notification + webhook)

- Sent by the core (it already receives the gateway's events), so they work while the window is
  closed or minimised, as long as the core runs. When the core is down, nothing is sent; the
  gateway keeps enforcing.
- Channels: OS desktop notification (Wails/libnotify — library to confirm at build time), and the
  webhook Nightscope already has (`nightscope_settings` + test route) for Slack/Discord/email.
- Only outcomes, never levels: a client stopped at its data budget; marked decoy rows served to a
  new client; a burst of refused attacks (shield); the gateway down or traffic bypassing it.
- Never for our own tooling, the self-test, or an allowed client. One notification per client per
  hour (grouped: "3 clients stopped in the last hour"); quiet hours; per-type toggles in Settings.
- Click opens Live → Perimeter on that client's drawer. Each alert is also a row in "What happened".

## Phase 3 — reach every host (after the screen is honest)

1. **Log ingestion** (read-only, universal): Vercel log drains, Cloudflare Logpush, nginx/Apache
   files. Same client table, labelled with what that mode cannot see (no bodies → no records).
2. **Middleware snippets**: Next.js `proxy.ts`, Express/Hono, Go `http.Handler` — budgets, marks
   and decoy rows inside the app, reporting to the core.
3. **Cloudflare Worker template** reading `cf.botManagement` and enforcing the exported policy.
4. **Identity**: verified crawler lists (rDNS / published IP ranges for GPTBot, ClaudeBot, etc.),
   Web Bot Auth signature verification (`Signature-Agent`, RFC 9421) → "signed by chatgpt.com".
   Agentic browsers without signatures are treated as the account holder (budgets apply).
5. **Policy export**: robots / Content Signals, Cloudflare WAF expression, `vercel.json`
   mitigate, nginx map — then verify via logs.

## Decisions needed

1. Scope before Dec 12: Phase 1 + 2 only (recommended), or include one Phase 3 mode.
2. API clients: per-route `browser`/`api` policy with `api` = budgets only (recommended), or
   declare Perimeter a browser-app gateway only.
3. Which Phase 3 mode first: log ingestion (recommended — works for every host) or Next middleware.

## Builders (when approved)

Plan with Opus, build with the user's chosen model, ≤ 3 builders with disjoint files:
GatewayCore (`internal/perimeter`, `cmd/sentinel-perimeter`), CoreBridge (`cmd/sentinel-vantage`
perimeter/posture/maze routes, store, Apps protected URL, Fortify item), LiveUi
(`screens/Monitor.tsx`, `screens/Maze.tsx`, Posture card). Brief Sonnet medium review at the end;
one fix round.
