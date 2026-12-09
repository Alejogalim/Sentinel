# Perimeter v2 — build contract (2026-12-09)

Plan: `2026-12-09-perimeter-plan.md` (Phases 1 + 2, alerts). Research: `-research-{code,market,ui}.md`.
Decision (user): Perimeter is a feature **for apps with a server**. It runs on the user's server in
front of the app (package: `docker compose up -d`); Sentinel on the desktop connects to it with a
token over pinned TLS. The local gateway from `make dev` (`:8000` → Tradequote `:8080`, admin
`127.0.0.1:7701`) is the same thing on loopback and is how we demo it. Apps without a server get
"No traffic to protect — protect it with Fortify".

Product sentence (UI copy): **"If your app has a server, Perimeter sits in front of it: it stops
whoever takes your data in bulk, marks what they took, and tells you."**

Rules for every builder: never touch `internal/adversary`, `cmd/sentinel-vantage/vantage*.go`,
`screens/Vantage.tsx`, `demo/` or ports 7710/5173/8080/5174/34115/8000/7701 of the user's dev stack
(tests use `httptest` or free ports). No new numbers in UI that do not come from these endpoints.
Fake keys/tokens in tests: build by concatenation. Never delete
`cmd/sentinel-vantage/frontend/dist/` (run `touch dist/.gitkeep` after `vite build`).

## 1. Gateway (`internal/perimeter`, `cmd/sentinel-perimeter`, `internal/events`)

### Config additions (`perimeter.yaml`, all optional, defaults keep today's behaviour)
```yaml
app: Tradequote            # display name; default $PERIMETER_APP
public_url: ""             # how visitors reach the gateway, shown in Sentinel; default "http://<listen>"
admin_token: ""            # when set: every admin route needs "Authorization: Bearer <token>" and
                           # non-loopback hosts are accepted (hostGuard skipped). Empty: loopback only, no auth (today).
admin_tls: {cert: "", key: ""}   # when set the admin listener serves TLS with this pair
routes: []                 # [{prefix: "/api/public/", mode: api}] ; mode browser (default) | api
alerts: {webhook_url: "", min_interval_minutes: 60}
data_dir: ""               # when set: store = <data_dir>/sentinel.db, secret = <data_dir>/secret,
                           # ledger = <data_dir>/tripwire-ledger.jsonl (env vars still win)
```
`mode: api` = budgets, shield and record counting apply; headless/no-JS/beacon/model scoring do not
raise the level. Browser mode unchanged.

### Events (`internal/events`)
`Event` gains `Client string \`json:"client,omitempty"\``. New kinds: `KindStopped = "stopped"`
(a client/session hit a records budget and was refused/tarpitted — published once per crossing),
`KindAllowed = "allowed"`, `KindForgotten = "forgotten"`, `KindUpstreamDown = "upstream_down"`,
`KindUpstreamUp = "upstream_up"`. Every gateway event carries `Client` when known.

### Client identity
`clientID = hex(sha256(ipHash + "\x00" + userAgent))[:16]`. A client groups all sessions with that
pair. Self-test sessions are flagged and never become reputation, never alert, never persist as
copiers, and are hidden from `/clients` unless `all=1` (state `selftest`).

### Admin API (all JSON; auth per config above; `/healthz` stays open and only says "ok")
| Route | Answer |
|---|---|
| `GET /status` | `{app, listen, upstream, publicUrl, startedAt, version, upstreamUp, lastRequestAt, bundle:{app, source:"configured"\|"discovered"\|"honest-only", rotation, signedAt, decoys:int, verified:bool}, model:{n, auc, source:"simulated corpus"\|"weights file"}, routes:[...], budget:{recordsPerSession, recordsPerIpDay}, last15m:{clients, requests, records, stopped, marks, attacks}}` |
| `GET /clients?window=15m\|1h\|24h\|7d&all=0\|1` | `{clients:[Client], window}` sorted: stopped, then by records desc |
| `GET /clients/{id}` | `Client` + `timeline:[{ts, kind, path, reason, level}]` (≤100, newest first) + `marks:[{ts, canary, served, path}]` |
| `POST /allow` | body `{clientId}` or legacy `{ip}`/`{ipHash}`, `hours` (default 168). Allowed clients skip budgets and levels; state `allowed`. Publishes `allowed`. |
| `POST /forget` | body `{clientId}` or `{sessionId}`: clears reputation, record counters, address window, persisted state and durable attribution rows of those sessions. Publishes `forgotten`. |
| `GET /activity?window=1h\|24h\|7d` | `{window, bucketSeconds, buckets:[{t, requests, records, stopped, marks, attacks}]}` (1h: 60×1 min, 24h: 48×30 min, 7d: 56×3 h) |
| `GET /ledger?from=N&limit=500` | `{lines:[raw JSONL string], next:int, total:int}` — raw watermark ledger lines from line index N, for the desktop to sync |
| `POST /selftest/nonce` | `{nonce, expiresAt}` (random 16 bytes hex, valid 10 min, single gateway) |
| existing `GET /events` (SSE), `GET/PUT /config` (PUT also saves to the config file when the gateway was started with `-config`; answer `{saved:bool}`), `GET /sessions`, `POST /sessions/{id}/reset`, `GET /reputation` stay. |

`Client` JSON:
```
{id, ipHash, ua, uaLabel ("Chrome 131", "python-httpx", "curl", "opencode/2.4.6"…),
 state: "stopped"|"watching"|"visitor"|"allowed"|"selftest",
 level, why:[string] (≤3 top reasons, plain words), firstSeen, lastSeen, requests, sessions,
 records, budget (the records limit that applies to this client), lastPath,
 topPaths:[{path,count}] (≤5), marksServed, attacks, policy:"browser"|"api", allowedUntil?}
```
`stopped` = hit a records budget or level 3 now; `watching` = level ≥1 or records ≥ 25 % of budget or
any attack; `visitor` = the rest.

### Self-test marker
A request with header `X-Sentinel-Selftest: <nonce>` (valid nonce) is processed normally (so the
test proves the ladder) but its session is flagged selftest; every response to it carries
`X-Sentinel-Selftest-Ok: 1`. No other response ever carries that header.

### Persistence (new migration `0029_perimeter_state.sql`, new `internal/store/perimeter_state.go`)
Persist per session/client: hard flag, records count, pin expiry, allowed-until; per address: day
record count. Loaded on start so a restart never forgives a copier. Persist outcome events
(`ladder`, `attack`, `tarpit`, `decoy_hit`, `canary_served`, `stopped`, `allowed`, `forgotten`) with
`client` through the existing sink (add a `client` column to the attribution events table in the
same migration).

### Webhook alerts (gateway side, so they fire while the desktop is closed)
When `alerts.webhook_url` is set, POST JSON `{text, content, app, type, client, uaLabel, summary, at}`
(`text` = Slack, `content` = Discord) for: `stopped`, first `canary_served` to a client,
attack burst (≥5 `attack` from one client within 60 s), `upstream_down` (> 60 s unreachable).
Dedup per (type, client) per `min_interval_minutes`; group extra hits into the next message
("+3 more clients stopped"). Never for selftest or allowed clients. 5 s timeout, errors logged.

### Package (`WritePackage`)
New signature `WritePackage(dir string, cfg Config, opts PackageOptions) (PackageResult, error)`;
`PackageOptions{AdminHost string; BundlePath string}`; `PackageResult{Files []string; Token string; CertSHA256 string}`.
Writes: `perimeter.yaml` (with `admin_token`, `admin_tls` pointing at `/etc/sentinel/admin.{crt,key}`,
`data_dir: /data`, admin `0.0.0.0:7701`, `maze_bundle: /etc/sentinel/maze.bundle.json` when a
bundle is given), `admin.crt`/`admin.key` (self-signed ECDSA P-256, 2 years, SAN = AdminHost when it
is set), `maze.bundle.json` (copy) when given, `Dockerfile` (unchanged), `docker-compose.yml`
(ports `8000:8000` and `7701:7701`; volumes for the config, cert, key, bundle and `./data:/data`;
`restart: unless-stopped`), `README.txt` (3 steps: point upstream, `docker compose up -d`, open
TCP 7701 only to your own IP, paste the address in Sentinel). All-or-nothing as today. CLI
`sentinel-perimeter package` prints the token and fingerprint. `CertSHA256` = hex sha256 of the
leaf certificate DER.

## 2. Core bridge (`cmd/sentinel-vantage/perimeter_*.go` new, route lines in `core.go`, `internal/store/perimeter_targets.go` + `0030_perimeter_targets.sql`, `internal/lineup` / `internal/tripwire` ledger list)

### Targets
Table `perimeter_targets(id INTEGER PK, app_id INTEGER, kind TEXT 'local'|'remote', admin_url TEXT,
public_url TEXT, token TEXT, cert_sha256 TEXT, created_at, last_ok_at, last_error, ledger_offset INTEGER DEFAULT 0)`
and `perimeter_alert_settings(id=1, desktop INTEGER, types TEXT json, quiet_start TEXT, quiet_end TEXT)`.
Tokens live only in SQLite. The local target is implicit: admin `$SENTINEL_PERIMETER_ADMIN` or
`http://127.0.0.1:7701`, no token; it belongs to the app whose name equals the gateway's
`/status.app` (case-insensitive), else to no app.
HTTP client per remote target: TLS with `InsecureSkipVerify` + `VerifyPeerCertificate` comparing
sha256(leaf DER) to `cert_sha256` (pinning), bearer token, 5 s timeout (SSE: none).

### Routes (core `:7710`; `app` = app id)
| Route | Behaviour |
|---|---|
| `GET /api/perimeter/targets` | `[{id, appId, kind, adminUrl, publicUrl, certSha256, lastOkAt, lastError, connected}]` (never the token) |
| `POST /api/perimeter/package` | body `{appId, dir, upstream, adminHost?}` → `perimeter.WritePackage` with the app's signed Maze bundle when one exists; inserts a pending remote target (token, cert, no admin_url). Answer `{targetId, dir, files, certSha256, steps:[string]}` |
| `PATCH /api/perimeter/targets/{id}` | `{adminUrl, publicUrl}` → saves, calls `/status` through the pinned client; 200 with status, or 400 `{error}` in plain words ("certificate does not match the package", "token refused", "cannot reach …:7701") |
| `DELETE /api/perimeter/targets/{id}` | removes a remote target |
| `GET /api/perimeter/overview?app=` | `{target|null, connected, status (gateway /status)|null, needsYou:[{kind, text, action}], hasServer:bool}`. needsYou kinds: `not_connected`, `gateway_down`, `upstream_down`, `bypass` (from the last self-test), `stale_bundle` (Maze has a newer signed bundle than `status.bundle.signedAt`), `honest_only`, `tooling` (a stopped client whose uaLabel matches our own tooling: opencode, claude, codex, curl from loopback → action Allow). `hasServer` = app has a URL or a target. |
| `GET /api/perimeter/clients?app=&window=&all=` · `GET /api/perimeter/clients/{id}?app=` · `GET /api/perimeter/activity?app=&window=` · `POST /api/perimeter/allow` `{app, clientId, hours?}` · `POST /api/perimeter/forget` `{app, clientId}` · `GET/PUT /api/perimeter/config?app=` | relayed to the app's target |
| `GET /api/perimeter/marks?app=` | last 100 marks from the synced/local ledger: `[{ts, clientId?, session, canary, served, path}]` |
| `POST /api/perimeter/selftest` | `{app}` → nonce from the target, then a scripted client against `publicUrl`: (1) `GET /` with a browser UA, (2) cookie-less pager over the first JSON list route the gateway knows (config/Dragnet endpoint; fall back to `/api/`-prefixed paths seen in `/status`) until refused, a 429/tarpit, or 2× the session budget, (3) the same nonce against the app's own URL when it differs from `publicUrl`. Answer `{pass, throughGateway, bypass, firstAction, recordsAtStop, marksServed, durationMs, steps:[{what, result, ok}]}`. pass = every response through the gateway carried `X-Sentinel-Selftest-Ok` and the pager was stopped or marked. Stored per app (last result) for `overview`. |
| `GET /api/perimeter/stream?app=` | SSE relay of the target's non-`request` events (adds `appId`) |
| `GET/PUT /api/perimeter/alerts` | alert settings above |
| `GET /api/apps` (existing) | each app gains `protectedUrl` (target `publicUrl`) and `perimeter: "connected"\|"pending"\|"none"` |

Specific patterns win over the existing catch-all `/api/perimeter/` proxy, which stays for old
paths. `POST /api/perimeter/allow` (existing) is replaced by the new body shape (keep accepting
`{ip}`/`{ipHash}` for the local target).

### Background
- One goroutine per connected target subscribes to `/events` (reconnect with backoff 1→30 s),
  marks `last_ok_at`/`last_error`, feeds `/stream` subscribers and desktop alerts.
- Remote ledger sync every 30 s: `/ledger?from=offset` → append to
  `<data>/perimeter/<targetId>/ledger.jsonl`, save offset. `lineup` and `tripwire decode` read the
  local ledger plus every synced ledger (`tripwire.LedgerPaths() []string`; `lineup.Options` gains
  `Ledgers []string`, `Ledger` keeps working).
- Desktop notifications: same triggers as the gateway webhook (stopped, first mark to a client,
  attack burst, target unreachable > 60 s). Dedup per (app, type, client) per hour, grouped,
  quiet hours, per-type toggles. Linux `notify-send -a Sentinel "<title>" "<body>"`, macOS
  `osascript -e 'display notification …'`, other OS: skip. Body ends "Open Sentinel → Live →
  Perimeter". Never for selftest or allowed clients. The core never sends the webhook (the gateway
  does).
- Posture's Defense inputs (`core.go` ~491–496) read `/status.last15m` of the app's target; with no
  target the card says "not measured".
- MCP `get_app_numbers` "live Perimeter gateway counts": per app target, source "perimeter /status".

## 3. Screen (`screens/Monitor.tsx` → `components/perimeter/*`, `screens/Maze.tsx`, `screens/Posture.tsx`, `screens/Apps.tsx`, `screens/Settings.tsx`, `components/fortify/ProtectionsPanel.tsx`, `lib/api.ts`, `scripts/e2e-dragnet/ui.mjs` Perimeter steps)

Live → Perimeter, for the selected app, top to bottom:
1. **Header**: product sentence (one line, muted) · `[Open protected app]` (publicUrl) · `[Run self-test]`.
2. **Protection strip**: `● Protecting <app> · <publicUrl> → <upstream> · bundle <verified/honest-only> · since <startedAt>`; second line `Last 15 min: N clients · N requests · N records served · N stopped · N marks`. Red dot + reason when not connected/down.
3. **Needs you** (only when `needsYou` non-empty): one row per item with its action button (Allow, Run self-test, Re-sign bundle → Maze, Connect).
4. **Clients** (default window 15 min; chips 15m/1h/24h/7d; filter `Needs attention` = stopped+watching / `All`; search by UA/id): row = state dot, uaLabel, short id, `records / budget` bar, lastPath, marks, why (first reason). Visitors collapsed into one row "N visitors". Drawer on click: records vs budget, timeline, marks with served ids, why list, policy, `[Allow 7 days] [Forget] [Copy evidence JSON] [Open in Lineup]`.
5. **What happened** (outcomes only, from `/stream` live + `/activity` buckets): sparkline (requests/records, 1h/24h/7d) and a list of outcome events (stopped, marks served, attack refused, allowed, forgotten, upstream down/up). Quiet state copy: "Watching. No client crossed a budget or received a mark in the last 24 h."
6. **Policy** (collapsed): routes browser/api table (add/remove prefix), budgets, ladder toggles, sensitivity → `PUT /api/perimeter/config`; says "Saved to the gateway's config" or "Applies until the gateway restarts" from `{saved}`.

**Not connected / no server**: if `hasServer=false`: "No traffic to protect. This app has no server URL — protect its files with Fortify." + link to Fortify. If no target: setup card with the 3 steps — (1) `Generate package` (dir picker text input, upstream prefilled from app URL, admin host) → shows files + fingerprint, (2) "On your server: `docker compose up -d`" (copy button), (3) paste admin address + public URL → `PATCH` → `Run self-test`. Errors shown verbatim.

**Remove** from the Perimeter screen: the 5 hero stats, the level-grouped session census, threshold line, "Show all", radar ring driven by level counts, the request-filtered live feed, the "built-in stub bundle" line, make-dev empty copy, App selector that does not change the upstream (use the global app context like other screens).

**Maze tab**: authoring only — bundle status line from `overview.status.bundle` ("Perimeter is serving this bundle, signed <date>" / "Perimeter serves an older bundle — re-sign and restart" / not connected), honest files, decoys, linter + sign, terms. Drop its absorbed counters and the permanent stage primer.

**Elsewhere**: Posture Defense card uses overview (or "not measured"). Apps: "Open" uses `protectedUrl` when present, with a small "via Perimeter" tag; apps with `perimeter:"none"` and a URL show nothing new. Fortify Protections: 4th card "Put Perimeter in front" — status from overview (`connected` + last self-test pass → done), button → Live → Perimeter setup. Settings: "Perimeter alerts" section (desktop on/off, per type, quiet hours) → `/api/perimeter/alerts`; webhook note "set in perimeter.yaml on the server (alerts.webhook_url)".
On a new outcome event from `/stream` while the app is open: a toast (same text as the desktop alert) that opens the client drawer.
