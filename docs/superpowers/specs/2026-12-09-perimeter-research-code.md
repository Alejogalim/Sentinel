# Perimeter — code audit and screen redesign inputs

Read-only audit of `cmd/sentinel-perimeter` + `internal/perimeter`, the core endpoints that expose it,
the Monitor screen that renders it, and every feature that reads what it produces. No repo edits.
The user's live stack was only read (GET); one isolated copy was run on `127.0.0.1:18000` with its own
DB/ledger (`/tmp/perimeter-audit`) to measure current-build behaviour.

Verdict in one line: **Perimeter is a working reverse proxy with real watermark/budget machinery, but
the screen is showing a self-inflicted false-positive census (our own CLI), almost no traffic goes
through the gateway, and the only defence that still works against a competent browser agent is the
record budget. The ML score is mostly a User-Agent test and is deliberately switched off for any client
that runs the beacon.**

---

## 0. What the user is looking at (live state at 08:54 local, before any probe)

Source: read-only GETs, no mutations.

`GET http://127.0.0.1:7710/api/perimeter/sessions` (proxied to `:7701/sessions`):

```json
{"absorbed":0,"blocked":0,"tarpit_seconds":0,
 "sessions":[{"id":"s_781bb4712b627b56","requests":1,"risk":0.999461608101976,"level":2,
   "reason":"cookie-less request flood from this address","latency_ms":0,
   "ua":"opencode/latest/2.4.6/cli",
   "signals":["reputation","cookieless_flood"],"records":0, ...}]}
```

- 42 live sessions, **all level 2**, **all one request**, **all the same UA** (`opencode/latest/2.4.6/cli`),
  all risk `0.9994616`, all `latency_ms: 0`, all reason `cookie-less request flood from this address`
  or `returning client: same address and client signature`.
- `GET /api/maze/stats`: `{"agentRequests":42,"agentSessions":42,"humanSessions":0,"absorbedRequests":0,"decoyHits":0,"tarpitSeconds":0}`.
- `GET /api/posture` for Tradequote: `exposure:49`, `defense:100`, but `inputs.gatewayEvents:0`,
  `inputs.gatewayBlocked:0` (the gateway has never been counted, yet defense says 100).
- `GET /api/perimeter/events` (SSE): `: ok` and then nothing for 3 s — the feed is empty.
- `GET /api/perimeter/config`: thresholds `[0.5,0.75,0.9]`, all ladder steps on, budgets
  `30/5/300/800`, `maze_bundle:""`.
- `GET /api/license`: `{"plan":"free","active":false,"locked":["hosted_perimeter","nightscope","lineup","cloud_ai"]}` —
  so Lineup/Nightscope, the only consumers that turn Perimeter marks into a named copy, are locked
  in the current app state.
- Durable store: `sessions` 1048 rows, `events` **0** rows, all session rows from the same CLI UA.
- `GET /reputation`: after our probes, 1043 remembered clients, all `decayed:2`.

The only established client connection to `:8000` at read time:

```
ss -tnp | grep :8000
ESTAB 127.0.0.1:58018 -> 127.0.0.1:8000 users:(("opencode.exe",pid=7241))
```

**These are not attackers. They are the agent harness polling the demo every 30 s.** The flood counter
is per-address and never expires while that polling continues, and the reputation map remembers the
result across restarts. The screen has no vocabulary for "this is our own tooling", so it calls them
agents.

The core reason there is no real attack: `GET /api/apps` records Tradequote as
`http://localhost:8080/`; the Apps screen "Open" button opens exactly that (`Apps.tsx:283-285`);
Red Team also targets `app.URL` directly (`core.go`/`vantage.go:502`). The gateway is on `:8000`
(`Makefile:45-52`), and only an explicit visit to `:8000` puts traffic in front of it. Nothing in the
Vantage UI ever shows the gateway address, opens the protected URL, or says "your app is also open
directly at :8080". This is the primary product gap.

---

## 1. Architecture

### 1.1 Processes, ports, start-up

| Thing | Where | Notes |
|---|---|---|
| Binary / subcommands | `cmd/sentinel-perimeter/main.go:23-37` | `serve` (default), `train`, `package`. Bare args go to `serve`. |
| Gateway listener | `config.go:112` default `:8000` | Plain HTTP, no TLS listener. |
| Admin listener | `config.go:114` default `127.0.0.1:7701` | Loopback-only `hostGuard` (`admin.go:43-58`). |
| Upstream | `config.go:113` default `http://localhost:8080` | `NewGateway` parses it and refuses a bad URL (`gateway.go:282-289`). |
| Dev start | `Makefile:44-55` | `PERIMETER_APP=Tradequote go run ./cmd/sentinel-perimeter`; also core, Nucleus, Wails, Tradequote, StudyForge. |
| Dev ports | `Makefile:14` | 7700, 7701, 7710, 8000, 8080, 5173, 5174, 34115. |
| Release | `Makefile:73-100` | `garble -literals -tiny` for Perimeter/Nucleus; not a functional change. |
| Package | `internal/perimeter/package.go:12-46`, `main.go:203-233` | Writes `perimeter.yaml`, `Dockerfile`, `docker-compose.yml`. |

Start-up sequence (`cmd/sentinel-perimeter/main.go:39-140`):

1. `LoadConfig` (YAML over defaults, env overrides) and `loadModel` (embedded `weights.json`
   unless `-weights`).
2. `loadSecret` — `$PERIMETER_SECRET`, else `~/.local/share/sentinel/perimeter.key`, generated 0600
   (`retention.go:36-70`). Secret signs the session cookie, beacon nonce, marks and IP hashes.
3. Bundle: explicit `maze_bundle`; otherwise `DiscoverBundle(DefaultMazeDir(), $PERIMETER_APP)`;
   otherwise `HonestOnlyBundle` (`main.go:62-83`). A pinned bundle that fails to load is fatal; a
   discovered bundle that does not verify is skipped (`maze.go:176-256`).
4. Optional JSONL recorder (`-record`/`-label`, `main.go:85-95`).
5. `NewGateway`, then SQLite attribution (`store.DefaultPath`, `$SENTINEL_DB`), `SetSink`,
   `loadReputation`, retention sweep every 6 h (`main.go:97-124`).
6. Two `http.Server`s: gateway and admin; no `WriteTimeout` because SSE and the tarpit are long-lived
   (`main.go:130-140`).

### 1.2 Config format

`Config` is `internal/perimeter/config.go:14-39`. Defaults: `config.go:91-126`. YAML/JSON keys:

```yaml
listen: ":8000"
upstream: "http://localhost:8080"
admin: "127.0.0.1:7701"
thresholds: [0.5, 0.75, 0.9]       # L1/L2/L3
ladder: {decoy_links: true, maze: true, tarpit: true}
shield:
  enabled: true
  limits: [{path: /api/materials, param: pageSize, max: 24}]
  app_paths: [/api/, /assets/, /console, /export.zip]
  max_body_bytes: 65536
  writes_per_minute: 20
budget:
  cookieless_per_10m: 30
  cookieless_data_per_10m: 5
  records_per_session: 300          # >300 → L2, >600 → L3
  records_per_ip_day: 800           # rolling 24 h, all sessions
  heavy_reader_records: 0           # 0 → 50
  coverage_per_hour: 0              # 0 = off; protect writes 600
maze_bundle: ""                     # "" = discover newest verifying bundle for PERIMETER_APP
vouch_pub: "~/.local/share/sentinel/vouch.pub.pem"
vouch_exports_per_token: 2
tripwire: {ledger: "~/.local/share/sentinel/tripwire-ledger.jsonl"}
trusted_proxies: []                 # CIDRs whose X-Forwarded-For is believed
retention: {days: 30}
reputation: {max_age_hours: 168, decay_hours: 24}
```

Env overrides: `PERIMETER_LISTEN`, `PERIMETER_UPSTREAM`, `PERIMETER_ADMIN`, `PERIMETER_MAZE`,
`PERIMETER_VOUCH_PUB`, `PERIMETER_TRIPWIRE_LEDGER`, `PERIMETER_RETENTION_DAYS`,
`PERIMETER_REPUTATION_HOURS` (`config.go:131-175`). `PERIMETER_APP`, `SENTINEL_MAZE_CONTACT`,
`SENTINEL_DB`, `PERIMETER_SECRET_FILE`, `SENTINEL_AI_KEY` are read elsewhere.
`GenerateConfig` (`genconfig.go:58-126`) writes a repo-safe file: `~/`-relative paths, omits
`tripwire`/`maze_bundle`/`vouch_pub` when absent, refuses credentials in upstream, turns coverage on at
600/h and heavy-reader at 50.

### 1.3 Request path (every decision point)

`Gateway.ServeHTTP` is `gateway.go:341-542`. In order:

1. **Session key**: `Keyer.Key` verifies/sets the signed `snt_s` cookie (`detector.go:417-477`).
   A request with no valid cookie is a new session; `set != nil` means "cookie-less" and is counted
   per IP. The ID is random and never derived from IP/UA, so NAT users do not share sessions.
2. **Vouch gate**: only `VouchPath` (`/api/materials/export`, hardcoded) is gated; a bad/absent token
   is 403 before scoring/upstream (`gateway.go:350-360`). A verified token also has an export quota
   (`vouchExhausted`, `gateway.go:1893-1935`).
3. **Honest files**: `GET /robots.txt`, `/llms.txt`, `/AGENTS.md` from the bundle are served to everyone
   at every level, unscored; `robots.txt` marks the session `robots`; `AGENTS.md`/`llms.txt` get a
   per-session reference line and a ledger mark (`gateway.go:364-382`).
4. **Beacon endpoints**: `GET /__snt/b.js` serves the script with a fresh per-session nonce;
   `POST /__snt/b` records the answer (`gateway.go:384-403`), never proxied/scored.
5. **Shield**: `Shield.Inspect` looks for scanner UA, TRACE/TRACK/CONNECT, oversized bodies,
   param limits, SQLi/XSS/traversal/CMDi/SSRF/probe signatures, write rate (`gateway.go:412-432`;
   rules `shield.go:122-205, 433-445`). A block is refused before proxy; `Pin` pins level 3.
6. **Cookie-less counters**: `noteCookieless` per IP/10 min (`gateway.go:435-440`); a cooked client
   `n >= cookieless_data_per_10m` gets a 429 before upstream (`gateway.go:443-457`).
7. **IP record pin**: if the address is already pinned by `records_per_ip_day`, the session fact is
   marked and a ladder event is published once (`gateway.go:470-478`).
8. **Score/observe**: `observe` updates the session, reputation floor, features, model, hysteresis,
   hard signals, budgets, de-escalation (`gateway.go:480-485, 545-735`).
9. **Events**: `request` always; `ladder` only when the level increases; AI reason optional
   (`gateway.go:487-500`).
10. **Decoy route**: if the normalized path is a bundle decoy and level ≥ 2 and `ladder.maze`, the
    decoy body is served (canary/mark stamped) and `absorbed` increments (`gateway.go:503-522`).
11. **Tarpit**: level ≥ 3 + `ladder.tarpit` + data request (not asset/document/health) → 30 s hold then
    429 (`gateway.go:524-527, 1790-1813`).
12. **Proxy**: `httputil.ReverseProxy` rewrites URL, deletes `Accept-Encoding` (identity), drops
    `Range`/`If-Range` for non-assets, sets `X-Forwarded-For` from `clientIP`
    (`gateway.go:303-340`).
13. **Response path**: `modify` (`gateway.go:1316-1467`):
    HTML → inject decoy link at ≥2 + beacon; any other 200 that is not asset/health →
    withhold with 429 at level 3 or IP pin; cookie-less data cap; if JSON/text, read ≤2 MiB, count
    canonical record hashes; coverage budget; IP budget pin; watermark key order + decoy rows;
    write `served` ledger line. Oversized bodies are streamed and counted but not watermarked.
14. **Upstream error**: 502 JSON `{"error":"upstream unavailable"}` (`gateway.go:331-335`).

### 1.4 Session state, persistence, admin

Session struct: `gateway.go:134-190`. TTL 10 min (`gateway.go:30`), up to 10 000 live
(`:46-48`), admin reports newest 100 (`:42, admin.go:75-77`). Fields exposed: id, first/last seen,
requests, risk, level, reason, latency, UA, history (60), features, signals, records.

Persistence: `SessionRecord`/`EventRecord`/`Sink` (`attribution.go:24-59`); `storeSink` in
`cmd/sentinel-perimeter/attribution.go:22-45`; SQLite `sessions`/`events` (`0023` migration).
A session is snapshotted at most every 5 s or immediately on level change (`attribution.go:118-160`);
only `decoy_hit`/`canary_served` events are persisted (`gateway.go:1937-1950`). Live `events` = 0.
Reputation is loaded from durable sessions at start (`retention.go:72-119`).

Admin API (`admin.go:17-40`), all host-guarded:
- `GET /healthz` → `ok`
- `GET /events` → SSE bus
- `GET /sessions` → `{absorbed, blocked, tarpit_seconds, sessions[≤100]}`
- `POST /sessions/{id}/reset?scope=ip` → resets one session; `scope=ip` also deletes its address window
- `GET /config`, `PUT /config` (thresholds + three ladder toggles, in-memory only)
- `GET /reputation`, `POST /allow` (clears reputation + durable rows; not exposed in the UI)

---

## 2. Detection

### 2.1 The ten features and the model

`detector.go:22-28` names and `Window.Features` (`detector.go:70-155`) computes them over a 60 s / 256
request window. `Model.Score` is logistic (`model.go:36-47`); thresholds are `0.5/0.75/0.9`
(`model.go:293-306`). Embedded weights: `weights.json` (n=1099, AUC 0.9961, simulated corpus
`data/sessions.jsonl` = 835 human / 264 agent samples).

| # | Feature | Computed at | Weight | What it means |
|---|---|---|---|---|
| 0 | `rpm` | `detector.go:92` | **−0.08** | page requests in the 60 s window (assets excluded). Rate is effectively ignored. |
| 1 | `unique_route_ratio` | `:111` | −0.19 | more distinct routes → lower risk |
| 2 | `route_entropy` | `:112` | +0.39 | route diversity → higher risk |
| 3 | `interarrival_cv` | `:98-109` | −1.36 | uniform timing → higher risk (negative weight) |
| 4 | `backtrack_ratio` | `:114-126` | −1.42 | revisits → lower risk |
| 5 | `seq_enum` | `:128-139` | **+1.91** | ≥4 consecutive advancing pages/IDs → enumeration |
| 6 | `asset_ratio` | `:91` | +0.10 | near-zero influence |
| 7 | `no_js` | `:74-77` | **+0.28** (tiny std 0.080) | HTML + ≥10 pages + beacon never answered |
| 8 | `decoy_hits` | `:93` | +0.12 | also forces score ≥0.95 (`model.go:44-46`) |
| 9 | `headless_hints` | `:76`, `:264-279` | **+3.72** (largest) | UA/AL/Client-Hint automation flags |

Standardized contribution at the values we observed:

- `headless_hints=0.75` (no browser token + missing `Accept-Language`) → **+7.66 logits**, score 0.9995
  on a *single page request with no assets*.
- `seq_enum=1` → **+6.04**.
- `no_js=1` → **+3.46** (because std is 0.08); a human whose beacon fails after 10 pages scores ~0.9998.
- A real homepage load with assets and `headless_hints=0` scores 0.30 at request 1; normal paging with a
  clean beacon would score 0.99, which is why the beacon exemption exists.

So the model is primarily **"did the UA announce a non-browser"** plus **"sequential enumeration"** plus
**"no beacon"**. It is not a general AI-agent classifier, and the 0.996 AUC is on simulated traffic whose
two classes are separated by exactly those tells.

### 2.2 Other signals (not in the model)

| Signal | Code | Effect |
|---|---|---|
| Shield `scanner` UA | `shield.go:141-145` | immediate 403; pins 3 |
| Shield content rules | `shield.go:184-197, 433-445` | SQLi/XSS/traversal/CMDi/SSRF/probe; some pin |
| Method / body / param / write rate | `shield.go:113-205` | 403/413/429; write rate 20/min/session, 60/min/IP |
| Beacon facts | `gateway.go:118-131, 758-788` | `webdriver`, `headlessUA`, `outerZero`, `cdp`; nonce required; any true → automation → headless=1 |
| Cookie-less flood | `gateway.go:558-580` | IP > 30/10 min → new session starts L2, >60 → L3; `hard=true` |
| Session record budget | `gateway.go:653-666` | >300 distinct JSON records → L2, >600 → L3; `hard=true` |
| Address record budget | `gateway.go:1011-1073, 1420-1430` | >800 distinct records/24 h → pin; data responses withheld until window clears |
| Coverage budget | `coverage.go:1-65`, `gateway.go:1397-1418` | heavy readers (>50 records) share 600/h (protect only); response withheld |
| Decoy hit | `gateway.go:643-651` | decoy route + (already L1 or robots) → L3, hard |
| Reputation | `reputation.go:145-176` | returning session keeps level; same ipHash+UA floors at 2; address alone floors at 1 |
| Vouch quota | `gateway.go:1893-1935` | verified export >2/15 min → 429, signal `vouch_quota` |

### 2.3 Ladder 0–3 (there is no level 4)

| Level | What actually happens | Code |
|---|---|---|
| 0 `Watching` | normal proxy; honest files; beacon injected; JSON key order watermarked if ledger on | `gateway.go:1487-1557`, `watermark.go:67-118` |
| 1 `Suspicious` | **nothing**. No decoy link, no decoy rows, no tarpit. Only risk/history/latency recorded. | actions start at `>=2` (`:507, :1495`) |
| 2 `Agent` | HTML gets a decoy link (first page decoy); decoy routes served 200; JSON gets up to 2 synth decoy rows and key-order marks | `gateway.go:503-522, 1495-1503`; `watermark.go:276-390` |
| 3 `Tarpit` | data requests held 30 s then 429; every other 200 non-HTML data response withheld 429; documents/assets/health/beacon/honest files still work; decoy routes still 200 | `gateway.go:524-527, 1345-1355, 1790-1813` |

Hard signals (flood, budget, decoy, IP pin) bypass hysteresis and never de-escalate; model-only levels
drop one level after 2 min below 0.5 (`gateway.go:668-686`). Hysteresis: two consecutive requests at
threshold; model cannot pass L1 until 5 pages (`gateway.go:611-641`).

### 2.4 The beacon exemption — the single most important behaviour

```go
proven := s.beacon && !s.automation && !s.webdriver       // gateway.go:626
...
if proven { modelLevel = 0 }                               // gateway.go:635-637
if proven && !s.hard && candidate > 0 { candidate = 0 }    // gateway.go:628-630
```

The nonce proves the client fetched `/__snt/b.js`; the four facts are **client-claimed**
(`recordBeacon`, `gateway.go:758-788`). Any client that can fetch the script and POST a clean JSON body
is "proven" and **turns the model off entirely**, even while enumerating the catalogue. The code comment
admits the facts are claimed but still calls the client "a real browser" (`gateway.go:620-627`).

Consequences measured in this audit (isolated copy, config below):

- A real headless Chrome with `--disable-blink-features=AutomationControlled`, normal desktop UA,
  loading the app and paging 24 rows/page: **no automation signal, model exempt**, level 2 only when it
  held >300 records (page 14), level 3 at >600 (page 26), stopped at **610 SKUs**. Only signal: `budget`.
- A stock Playwright launch (webdriver true) was caught at **10 requests** with
  `signals:["webdriver","automation"]`, level 3.
- A UA-spoofed `curl` with a Chrome UA + Accept-Language, no JS, paging `?page=N`: level 3 at **page 6**
  (120 records), reason "100% sequential requests"; requests 6+ tarpitted 30 s.

This is the real detection boundary: **run our JS cleanly and you are invisible to the classifier; do
not run it and you are caught quickly.** That is also why legitimate API clients and mobile clients are
treated as agents (see §7, P0-3).

### 2.5 What catches which modern agent

| Agent class | Caught by | Measured / evidence |
|---|---|---|
| `curl`, `wget`, `python`, `httpx`, `aiohttp`, `node-fetch`, `axios`, `go-http-client`, bare `Mozilla/5.0` | header hints → 0.999; L1 in 2 requests, L3 by ~5–10 pages; `no_js` after 10 | plans/lead/01-perimeter.md:31, smoke notes; fresh spoofed-curl run |
| Declared AI crawlers `GPTBot`, `ClaudeBot`, `PerplexityBot` | not in Perimeter's UA list; `GPTBot` misses browser tokens so hints fire; `ChatGPT-User` UA contains Chrome/Safari, so hints do **not** fire | UA strings: <https://developers.openai.com/api/docs/bots>; Perimeter list `detector.go:264-270` |
| Stock Playwright / Puppeteer / Selenium | beacon `webdriver` true → automation; L3 very fast | fresh run: 10 requests, 21 ms to first detection |
| Playwright/Puppeteer with automation flag disabled, `nodriver`, Patchright, browser-use stealth/cloud | **model exempt**; only record/IP budgets; decoys only if it follows an injected link | fresh run: 610 records, 25 pages, L2 at 14; <https://browser-use.com/posts/stealth-benchmark> (81% bypass, 93% Cloudflare; headless 2% vs headful 50%) |
| Headful/cloud browser agent (ChatGPT/Claude agent modes, browser-use cloud) | same as above: beacon clean; budgets, not behaviour | mechanism above; <https://scrapepass.com/blog/headless-browser-tells> (new headless is the real binary; UA/webdriver patchable; Runtime.enable/isolation are the remaining tells) |
| Distributed addresses | coverage 600/h (protect only) or 800/address/day; **3 addresses copied all 2000** | plans/lead/01-perimeter.md:31; `demo/attacker/eval/out/distinct-budget-2026.json` |
| Large export >2 MiB | counted but **not watermarked** (streamed) | `gateway.go:1378-1385` |

Repo-measured numbers (all simulated, stated in the plan):

- Humans: **0/27** flagged; max **178/300** records (`plans/lead/01-perimeter.md:31`).
- Copiers stopped at **600** (Chromium one cookie), **792** (cookie rotation), **792** (POST rotation),
  **120** (cookie-less), **72** (curl + forged beacon), **624** (nonce scraped), **600** (browser-use
  headed), **60** (headless); full **2000** needed **3 addresses** (`plans/lead/01-perimeter.md:31`).
- Coverage budget (`protect` only): over 10 rotating addresses, **2000 → ~1080** (`genconfig.go:21-23`).
- Model **n=1099, AUC 0.996** on simulated sessions (`weights.json`; `main.go:126` logs it).

Fresh isolated run in this audit (binary from HEAD, own DB/ledger, bundle `Tradequote.bundle.json`,
`cookieless_per_10m=10^6` to avoid localhost merging, everything else default):

| Client | Requests | Level | Records | Signals | Notes |
|---|---:|---:|---:|---|---|
| Scripted human (Playwright, webdriver patched, real flows) | 8 | 0 | 24 | — | beacon answered; 0 escalations |
| Stock headless Playwright | 10 | 3 | 23 | `webdriver`,`automation` | latency 21 ms |
| Headless Chrome, normal UA, automation flag disabled, pages catalog | 31 | 3 | 603 | `budget` only | L2 page 14, L3 page 26, 610 SKUs; one 30 s tarpit |
| `curl` Chrome UA/AL, no JS, pages `?page=N` | 12 | 3 | 120 | none | p1–5 200, L3 at p6, 30 s tarpit |

Ledger from that minute: **10 row marks** (real-format IDs `EL-…`, `FL-…`, `FN-…`), **4 key-order marks**,
**36 served-body hashes**. That is the product working; the Vantage screen shows none of it.

---

## 3. Deployment reality

**Only mode that exists: a self-hosted HTTP reverse proxy you put in front of a reachable app.**

- `Listen` is a plain HTTP address (`config.go:112`); there is no TLS/cert/SNI configuration and no
  ClientHello fingerprint (the plan notes TLS is not terminated, `plans/lead/01-perimeter.md:39`).
  To expose it publicly you need Caddy/nginx/Cloudflare/Fly TLS in front.
- If a CDN/proxy is in front and `trusted_proxies` is empty, `clientIP` uses the proxy address, so every
  visitor shares one cookie-less counter and one record budget (`gateway.go:1156-1200`; the generated
  config warns exactly this, `package.go:23-31`). At 30 cookie-less requests/10 min that means all users
  start L2, and at 60 L3. This is a production landmine, not a tuning detail.
- **Vercel/Netlify/Cloudflare-hosted apps:** no adapter, edge function, middleware, SDK or CNAME
  automation exists. Serverless hosting cannot run this long-lived proxy. A user can only deploy
  Perimeter on a host with an always-on process, give it the deployment URL, and point a DNS name at
  the proxy with TLS termination — none of which the app does for them.
- **Desktop apps:** Perimeter protects only HTTP traffic to a backend. It cannot see an Electron/Tauri/
  Wails app's local work or offline binary; that is Dragnet/Carbon's job. There is no embedded SDK or
  middleware mode.
- **Hosted Perimeter:** design-only. Nucleus calls itself the "hosted Perimeter registry"
  (`cmd/sentinel-nucleus/main.go:1-3`) but registers only `/healthz`, `POST /license`,
  `/nightscope/*` (`:169-185`). `hosted_perimeter` exists only as a license feature
  (`internal/overclock/license.go:112-119`). No tenant, route, TLS or registry code.
- **Packaging:** `WritePackage` writes a Dockerfile that does
  `go install github.com/Alejogalim/sentinel/cmd/sentinel-perimeter@latest` (`package.go:12-22`) —
  unpinned, network-dependent, and broken for a private/unpublished module. Compose maps admin to
  loopback, but the shipped comments admit a container cannot reach a `127.0.0.1` upstream
  (`package.go:23-35`).
- **Supervision:** nothing starts or restarts Perimeter. `protect` returns a run command and says
  "Sentinel does not start processes" (`mcp_write.go:985-987`). The Vantage app has no start/stop/health
  control; `make dev` is the only orchestration.

---

## 4. Integration with the rest of Sentinel

| Consumer | What it uses | Status |
|---|---|---|
| **Maze** bundle | `LoadBundle` verifies Ed25519 against `<bundle>.pub.pem`; `DiscoverBundle` by app; honest files served always; decoys at ≥2; row decoys use `internal/synth` from the real page | **Live.** But `config.maze_bundle` is the *configured* path and is `""` when discovered, so the UI says "built-in stub" while a real signed bundle is loaded (`Monitor.tsx:511-516`). |
| **Tripwire** ledger | `order`/`mark`/`served` JSONL lines, prev-hash chain; per-session key order and row ids; `writeServed` records the exact bytes | **Live and real.** Our isolated run wrote 50 lines in a minute. Live user ledger: 12 lines from earlier tests. |
| **Lineup** | Decodes suspect text/folder with canaries + ledger, names sessions (`internal/lineup/compare.go:133-161`) | Code wired; **UI license currently free → Lineup/Nightscope locked** (`/api/license`). |
| **Nightscope** | Same decode sources (`internal/nightscope/nightscope.go:127`) and scheduled runs | Code wired; same license gate. |
| **Witness/evidence** | `evidence.Build` reads ledger, decodes, joins `store.Attribution` by session id (`internal/evidence/pack.go:190, 320-350`) | **Wired**, only via an evidence request; no UI entry point from a Perimeter session. |
| **Posture** | `GatewayCounts` from recent events (`internal/posture/posture.go:240, 270`; `route.go:87-96`) | **Dead.** Core registers with no `RecentEvents` (`core.go:491-496`); Perimeter's bus is in another process. Live `gatewayEvents:0`; defense is 100 from clones anyway. |
| **Vantage/Red Team** | `adversary.Run` on `app.URL` directly (`vantage.go:502`) | **Bypasses Perimeter** when the app URL is `:8080`; no option to target the protected URL. |
| **Fortify `P-perimeter`** | `protect` MCP preview writes `sentinel/perimeter.yaml` with coverage 600/h, bundle/vouch if present; `verify_fix` only loads YAML and compares `upstream` (`mcp_write.go:989-1101`) | **MCP-only.** The Fortify plan has exactly three items — canaries, honest files, trap (`internal/protect/plan.go:31, 73-78`) — so P-perimeter never appears in the UI and "closed" does not mean traffic flows. |
| **MCP `measure`** | Live `/sessions`: sessions listed, agents, absorbed, blocked, tarpit seconds (`mcp_tools.go:354-368`) | Wired; unavailable means `perimeter: not running`, honest. |
| **Core Maze stats** | Projects `/sessions` into `decoyHits/agentSessions/...` (`core.go:1463-1502`) | Partial: ignores `appId`, calls level≥1 "agent", and `decoyHits` is really `absorbed`. |
| **Durable attribution** | SQLite `sessions`/`events` (`internal/store/attribution.go`) | Written; **only evidence reads by id**. No list/history endpoint. `events` is empty because only decoy/canary are persisted. |
| **Reputation** | Loaded from durable sessions at start; floors new sessions | Live, and currently harmful (see P0-2). |

---

## 5. Endpoints the UI uses

Core (`:7710`):

| Route | Behaviour |
|---|---|
| `GET /api/perimeter/sessions` | Reverse proxy to admin `/sessions`; live memory only |
| `GET /api/perimeter/events` | Reverse proxy SSE to admin `/events`; `FlushInterval:-1` (`core.go:108-126`) |
| `GET /api/perimeter/config` | Proxy admin `/config` |
| `PUT /api/perimeter/config` | Proxy admin `/config` (thresholds/ladder, in-memory) |
| `POST /api/perimeter/sessions/{id}/reset?scope=ip` | Proxy admin reset |
| `POST /api/perimeter/package` | Core-local: writes yaml/Dockerfile/compose from `DefaultConfig` + request upstream (`core.go:385-419`) |
| `POST /api/perimeter/allow` | Core-local wrapper: admin `/allow` + `ClearAttribution` (`core.go:425-470`) |
| `GET /api/maze/stats` | Core-local: `/sessions` projection (`core.go:1463-1502`) |

Screen polling: sessions every 5 s (`Monitor.tsx:286-300`), SSE (`:272`), config once (`:308`).
Admin returns `absorbed` (decoys + tarpits + withheld), `blocked` (shield + budget refusals),
`tarpit_seconds`, and the 100 newest live sessions. It does **not** return request totals, rates,
history, marks, last path or budget limits.

The Monitor render (`Monitor.tsx`):

- `WatchRing` + five stats: Sessions, **Agents caught = level≥2** (`:371, 425`), Requests absorbed,
  Attacks blocked, Fastest detection (`:428`).
- Threshold line, three ladder toggles, bundle line (`:511-516`).
- Sessions grouped by level 3→0, each row: short id, risk bar/number, requests, age, 2 signal chips,
  reason, Reset / Release address. All 42 current rows are one-request, level 2, risk 1.00.
- Live feed of `ladder|score|decoy_hit|tarpit|attack` only (`FEED_KINDS`, `:36-42`), 20 events;
  empty now because no level increase occurs for a session born flagged and request events are ignored.
- Detail dialog: risk, requests, latency, first/last, sparkline, signals, reason, UA. **No records,
  paths, marks, budget, beacon state, or actions.**

---

## 6. Defect ledger (ranked)

### P0 — these make the feature look dead in the actual product

1. **No traffic is routed through Perimeter, and the UI never says so.**
   `GET /api/apps` stores `http://localhost:8080/`; Apps "Open" opens it (`Apps.tsx:283-285`);
   Red Team targets `app.URL` (`vantage.go:502`); gateway is `:8000` (`Makefile:45-52`).
   The Monitor never shows the gateway URL or an "open protected app" action. Everything else below is
   moot until a user can see and direct traffic.

2. **Reputation + the cookie-less flood manufacture permanent fake "agents".**
   `Reputation.Floor` floors same `ipHash+UA` at 2 (`reputation.go:145-176`); the gateway remembers every
   session including one-request artifacts (`attribution.go:118-160`); `loadReputation` reloads 1043 of
   them on restart (`retention.go:72-119`). A cookie-less client creates a new session per request, so
   the same client is counted over and over; the per-IP flood at 30/10 min (`gateway.go:558-580`) keeps
   it at L2 with `hard=true`. Live proof: 1048 durable sessions, 1043 remembered, all one UA; 42 on
   screen. `Reset` only clears one session; the next request is a new session and returns at L2. The only
   cure is `POST /allow`, which the UI does not expose. Restarting does **not** help — it reloads the
   memory.

3. **Any legitimate non-browser client is flagged within five requests.**
   `headless_hints` gives +0.5 for "no browser token" and +0.25 for missing `Accept-Language`
   (`detector.go:264-279`); after 5 pages the model can pass L1 and hit L3. At L3 every data request is
   tarpitted 30 s then 429 (`gateway.go:524-527`). Our `curl` with a Chrome UA was L3 at page 6; a
   plain API client (`Python`, `httpx`, mobile) is L3 by ~5. There is no "API clients are expected"
   mode, no authenticated-client exemption except the one hardcoded Vouch path, and no per-route policy.
   A product that protects an API will break its own customers.

4. **A clean beacon turns the classifier off and is trivially forgeable.**
   `proven` → `modelLevel=0` (`gateway.go:626-637`). The nonce only proves the script was fetched, not
   executed in a browser; the four facts are client-claimed (`gateway.go:758-788`). The repo's own eval
   already did this: a scraped nonce + clean POST reached 624 records before the budget
   (`distinct-budget-2026.json` `scraped_nonce`). Modern browser agents (browser-use, Patchright,
   `--disable-blink-features=AutomationControlled`) get this for free; our fresh Chrome run had
   `signals:["budget"]` only and pulled 610 SKUs.

5. **Persistence does not restore the budget or the hard flag; a restart can forgive a proven copier.**
   `store.Attribution.Records` is written, but `Reputation.Floor` ignores it; `ipWindow.records` and
   `session.records` are memory only (`gateway.go:853-935`); `loadReputation` restores only level/risk
   (`retention.go:83-110`). On the first request after restart, `s.hard` is false, so a proven browser
   with a restored L3 is set to `candidate=0` (`gateway.go:628-630`) and starts with fresh 300/800
   allowances. The migration comment promises the opposite (`0024_retention_recognition.sql`).

### P1 — real but not fatal to the demo

6. **Posture's gateway inputs are dead.** `core.go:491-496` registers `posture.Handler` without
   `RecentEvents`; `posture/route.go:87-96` therefore passes zero; live `gatewayEvents:0`. The two
   processes each have their own `events.Bus`. Defense is computed from clones/canaries only.

7. **No history and almost no event persistence.** `/sessions` is a 10-min, 100-entry live map
   (`gateway.go:30, 42`); only decoy/canary events are written (`gateway.go:1937-1950`); live
   `events` table has 0 rows. After a restart the screen cannot show what happened, how much was copied,
   or how many attacks were refused.

8. **The screen misreports the bundle.** `config.maze_bundle` is `""` when the bundle was discovered;
   `Monitor.tsx:511-516` interprets that as "built-in stub". The live gateway actually loaded
   `~/.local/share/sentinel/maze/Tradequote.bundle.json` (`main.go:63-80`).

9. **Config changes are not persisted.** `PUT /config` mutates `g.cfg` only (`admin.go:151-199`); a
   restart restores YAML defaults. The screen says "applies live" but offers no save. Thresholds are
   shown but not editable; budgets are not shown at all.

10. **Level 1 is inert.** Decoy links/rows start at ≥2, tarpit at ≥3 (`gateway.go:507, 525, 1495`).
    A user sees "Suspicious" with no consequence, which reads as "doing nothing".

11. **Counters are in-memory and semantics are inconsistent.** `absorbed`/`blocked`/`tarpit_seconds`
    reset on restart (`gateway.go:1952-1963`). Monitor calls level≥2 "agents caught"; Maze calls level≥1
    "agentSessions" (`core.go:1483-1500`); `decoyHits` is `absorbed`. `fastestDetection` reports 0.0 s for
    sessions born at L2 because latency is first observation minus first seen (`gateway.go:715-719`).

12. **`/api/maze/stats` ignores `appId`.** The handler never reads it (`core.go:1463-1502`), so every
    app's Maze screen shows the one global gateway's numbers. A comment admits there is no per-app split.

13. **`P-perimeter` is invisible.** It exists only as an MCP `protect` tool (`mcp_write.go:989-1101`);
    the Fortify plan and UI expose only M-Honest/M-Trap/T-Canaries (`internal/protect/plan.go:31, 73-78`).
    `verify_fix` only checks that the YAML loads and names the upstream — not that the gateway is running,
    reachable, or actually in front of the app.

14. **Hosted/edge mode and Nucleus registry do not exist.** See §3. The design promises DNS CNAME
    hosted Perimeter; the code has a comment and a license flag.

15. **No TLS and a critical `trusted_proxies` default.** See §3; behind a CDN with the default empty
    list, all visitors share the proxy IP and hit the flood/budget thresholds.

### P2 — correctness, performance, polish

16. **Tradequote-specific defaults leak into the product.** Shield caps `/api/materials.pageSize=24`
    and skips probes on `/console`, `/export.zip` (`shield.go:35-48`); Vouch guards the fixed
    `/api/materials/export` (`vouch.go:26`); generated coverage/heavy values assume Tradequote.
17. **Tarpit is hardcoded 30 s, not configurable or shown.** `defaultTarpitDelay` (`gateway.go:59,
    1807`); docs still describe 15 chunks × 2 s (`demo/attacker/README.md`). At L3 a request waits 30 s
    to get a 429, and all later data responses are immediate 429s.
18. **Every JSON response is re-serialized per session when the ledger is on**, not just flagged
    sessions (`gateway.go:1446-1458`; `watermarkJSON` always orders keys for shapes ≥6). It sets
    `Cache-Control:private`, adds `Vary: Cookie`, and removes `ETag/Content-MD5/Digest`, so shared CDN
    caching is defeated and CPU cost grows with every API response.
19. **Bodies >2 MiB are counted but never watermarked** (`gateway.go:1378-1385`): a large export is
    budgeted but carries no mark.
20. **Decoy hits are mostly a confirmation, not initial detection.** A callable decoy route is only
    discovered from an HTML page at L2 or guessed; the live bundle's robots.txt does not list its decoy
    routes (the test-only `stubRobots` does, `maze.go:75-81`). So "robots follower hits decoy" is not
    true for the shipped bundle.
21. **Beacon failure is a human false positive.** `no_js` after 10 HTML pages scores ~0.9998; a privacy
    extension/CSP that blocks `/__snt/b.js` eventually gets a real visitor tarpitted.
22. **No last-path/top-paths in a session.** The screen cannot answer "what did this client do", only
    counts and features.
23. **No UI for reputation/allow.** `GET /reputation` and `POST /allow` exist (`admin.go:37-38`;
    `core.go:425-470`) but no screen calls them.
24. **`Volume/API` record counting is JSON-only.** HTML-only content scraping is not budgeted
    (`recordHashes` / `inspectableData`, `gateway.go:1633-1730`); images/PDFs/documents are not records.
25. **The Dockerfile builds `@latest` from the network** (`package.go:12-22`), unpinned and likely
    broken for a private repo; the compose upstream caveat is only a comment.

---

## 7. Screen redesign inputs (what is true, what to remove, what to add)

The screen is organised around a census of sessions and a level taxonomy. The user's mental model is
three questions; the screen should be organised around those instead.

### 7.1 Three questions, top to bottom

**A. "Is Perimeter actually protecting my app right now?"** (only this expanded when the answer is no)

Show: gateway URL (`http://…:8000`), upstream, listening/healthy, last request time, requests in the
last 5/15 min, apps whose stored URL bypasses the gateway, bundle (app, path, signed), model (n, AUC,
"simulated corpus"), admin address, and a prominent **"Open protected app"** plus a **"Send test
traffic"** action. If `requests_15m == 0`, say "No traffic has reached the gateway. Your app is also
reachable directly at :8080; traffic there is invisible to Perimeter." This alone fixes the
"isn't doing anything" complaint more than any chart.

**B. "What is happening right now?"** (ranked by evidence, not level)

Replace the level-grouped census with an **incident table** whose primary axis is *what the client did*:

- **Attacks refused** — shield `attack` events and pins (rule, path, status).
- **Copying / over budget** — sessions with `budget`/`ip_budget`/`coverage`, showing
  `records / 300`, address `records / 800`, and the page/response that crossed.
- **Marked** — sessions served decoy rows/pages or canary references; show canary + served id.
- **Automated but not caught** — `webdriver`/`automation`/`no_js`/`seq_enum`, with the honest caveat
  that a clean beacon suppresses the model.
- **Visitors** — collapsed count only; expandable, not 40 rows.

Each row: short session id, client family (UA trimmed), requests, records/budget, last path, last
action, why, time, and actions: **Inspect**, **Reset session**, **Forget client/address** (new endpoint),
**Add to allowlist**, **Open evidence**. Sorting by "records" or "last action", not by `risk`.

**C. "What did Perimeter do about it?"** (real counters, with source)

Four outcome numbers with 15 min/today deltas: **Requests seen**, **Data records served**,
**Actions taken** (decoy rows/pages + marks + withheld responses + tarpit holds), **Refusals**
(shield + budget + coverage). Add a **marks/evidence** strip: "10 decoy rows marked for 1 session",
"36 response digests recorded", link to Lineup/Evidence. Today the screen shows none of the marks that
the isolated run wrote in a minute.

### 7.2 Session detail (drawer, not a modal of fields)

Risk, level and reason are still useful but not the headline. Add:

- **Records**: `603 / 300 (session)`, `603 / 800 (address/day)`, coverage if on, and a progress bar.
- **Actions**: decoys served (route/kind/canary/served id), marks written, responses withheld,
  tarpit holds/seconds, shield blocks, Vouch quota.
- **Beacon**: answered / not; `webdriver`, `headlessUA`, `outerZero`, `cdp`; nonce verified.
- **Timeline**: paths + events (request, ladder, decoy, canary, tarpit, attack) with request index.
- **Detection**: first level≥1 at request N and seconds; the current `latency_ms` alone is not enough.
- **Client**: UA, ipHash (never raw IP unless retention permits), first/last, history sparkline.
- Buttons: reset, forget client/address, allowlist, copy session id, open evidence.

### 7.3 What to remove or demote

- **"Agents caught = level≥2"** as a hero number. It currently counts reputation/flood artifacts.
  Replace with "sessions with evidence" (hard signal, budget, attack, decoy) and "automated clients".
- **The 42-row census grouped by level** as the default view. Level is a response state, not an
  identity; the same client appears as new sessions every request because it drops the cookie.
- **The empty live feed.** Either feed it real actions (and include decoy/canary/withheld) or remove it.
- **"Fastest detection 0.0 s"** unless it is computed from a real first-request→first-action event and
  labelled by method (request index + seconds).
- **The bundle "stub" line** until it reflects the actually loaded bundle.
- **WatchRing alert based on `agents > 0`**: it pulses for our own CLI. If kept, drive it by real
  request/action rate, not flagged session count.

### 7.4 Backend changes needed to support that screen

1. `GET /api/perimeter/overview` — running, gateway/upstream/admin, upstream health, last request,
   request counts by window, live/flagged/evidence counts, action counters (with totals and 15 min),
   bundle (configured + discovered + app + signature), model (n/AUC/provenance), budgets, warnings
   (`trusted_proxies empty`, `upstream unreachable`, `no traffic`, `bundle missing`, `reputation N`).
2. Extend `/sessions` (or a new `/sessions/detail`) with `records`, `record_limit`, `ip_records`,
   `ip_record_limit`, `last_path`, `top_paths`, `marks[]`, `beacon{}`, `actions[]`,
   `detected_at_request`.
3. `GET /api/perimeter/activity?since=&bucket=` — persisted/merged events for a real feed and a
   requests/records/actions chart over 1 h/24 h/7 d. Persist `ladder`, `attack`, `tarpit`,
   `withheld`, `decoy_hit`, `canary_served`, not just the last two.
4. `GET /api/perimeter/marks?limit=` — tail of the ledger (canary, served id, session, path, time) so
   the screen can show what was marked and link to Lineup/evidence.
5. `POST /api/perimeter/forget` `{session|ip|ipHash}` — clear reputation + durable rows + address
   window in one action; the UI needs this to recover from a false-positive flood without curl.
6. `POST /api/perimeter/selftest` (or `verify`) — run a labelled, loopback-only scripted client
   (curl + Playwright if available) through the gateway and stream the observed ladder/actions.
   Return `{requests, first_level, actions, pass}`. This is the honest way to answer "nothing is
   attacking": generate real traffic on demand, labelled as a test.
7. Fix the app routing model: store a `protected_url` (or a per-app gateway mapping), make Apps "Open"
   and Red Team optionally use it, and show "direct URL vs protected URL" in the Monitor. Without this,
   the gateway is an unused process.
8. Bridge events/attribution: either have the core subscribe to the Perimeter admin `/events` SSE and
   fan it into its own bus/store, or have Perimeter publish to the core; persist the events Posture and
   the history view need. This also makes Posture's `GatewayEvents/GatewayBlocked` real.
9. Persist the ladder state that matters across restart: `hard`, per-session record set (or at least
   count), per-address record set, and the IP pin expiry. Do not let `proven` clear a reputation-restored
   level.
10. Make the model provenance visible and the exemption explicit: "beacon clean → behavioural model
    off; budgets only". The screen should not imply the ML score is why a clean browser was stopped.

### 7.5 Product decisions the data forces

- **Decide who Perimeter protects: browser users or APIs.** Today it cannot tell a legit API/mobile
  client from an agent, and it blocks the former at ~5 requests. A real product needs a declared-client
  token (generalise Vouch), an "API paths unscored" policy, or a clear statement that Perimeter is a
  browser-app gateway.
- **Stop calling the model an AI detector.** It is a UA/enumeration/no-JS prior; the durable defence is
  data budgets + per-session marks. The screen should sell what works: "you can only take 300 records
  before I mark and stop you", with evidence.
- **The 300/800 budgets are the product.** Make them first-class, visible, tunable, and persistent;
  show headroom and the crossing page. A demo that says "caught at 610 records, 10 marked decoy rows,
  evidence pack ready" is far stronger than 42 fake agents.

---

## 8. Test/verification notes for the next implementer

- Current live behaviour is reproducible with:
  `go build -o /tmp/perimeter-audit/sentinel-perimeter ./cmd/sentinel-perimeter`;
  config at `/tmp/perimeter-audit/config.yaml` (listen 18000, admin 18001, pinned bundle,
  `vouch_pub:""`, reputation off, `cookieless_per_10m:1000000`), `SENTINEL_DB` and
  `PERIMETER_SECRET_FILE` in `/tmp/perimeter-audit`. That avoids polluting the user's store and avoids
  localhost merging.
- The decisive tests to keep:
  - real headless Chrome with `--disable-blink-features=AutomationControlled` → must be caught by
    **behaviour**, not only after 300 records (this currently fails);
  - a clean beacon forged from a script (nonce scraped) → must not disable detection;
  - a returning proven copier after a Perimeter restart → must not be forgiven;
  - a legitimate API client with a non-browser UA → must not be tarpitted by default (or must be
    explicitly opt-in);
  - a human with the beacon blocked → must not reach L2/L3 after 10 pages (currently ~0.9998
    risk if it does);
  - three addresses copying 2000 rows with coverage on → must be capped near 1080, not 2000;
  - session reset vs forget-client: only the latter may clear the next session's floor.
- The screen has no good empty state; any redesign must include "gateway running, zero traffic" and
  "gateway offline" as first-class states, because those are the current real states.

---

## 9. Citations

Code references are inline. External claims:

- Browser-use stealth benchmark (headless 2%, headful 50%, cloud 81%/93% Cloudflare):
  <https://browser-use.com/posts/stealth-benchmark>.
- New headless Chrome is the real binary; `navigator.webdriver` is driver-controlled; `Runtime.enable`
  and isolated worlds are the remaining tells; JS patches are detectable:
  <https://scrapepass.com/blog/headless-browser-tells>.
- OpenAI crawler user agents, including `ChatGPT-User` with a Chrome/Safari UA:
  <https://developers.openai.com/api/docs/bots>.
