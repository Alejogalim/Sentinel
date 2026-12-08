# L6 — Evidence pack: proof of who copied us

**Branch:** `lead/evidence` · **Owner:** lead · **Depends on:** L1 Perimeter, L2 Tripwire, T2 Witness

## Goal

Turn "we detect agents" into "we can prove which client took our data". One
artifact — a signed zip — that answers:

> This client, at this address, requested this path at this time, and received
> exactly these bytes, which carry a mark that only we serve. Our marks existed
> before your copy, as a third party timestamped.

## Why this, not another detector

Detection is a commodity (Cloudflare, DataDome, Kasada). Attribution is not, and
it is the only claim a small team can actually act on: a takedown, a licence
negotiation, or a subpoena that a lawyer will take seriously.

## Scope

- **Perimeter**: sessions and decoy/canary events become durable (migration
  0022); the watermark ledger gains client identity and a hash chain.
- **Tripwire**: a reader for the ledger that returns lines and verifies the chain.
- **Witness**: the pack screen, the routes, and the CLI.
- **New** `internal/evidence`: build, sign, save, list, verify.

Explicitly not in scope: naming a human. The pack names a network and a client,
and says so in its own limitations list.

## Pass test

1. Serve one JSON page through Perimeter with a cookie.
2. Feed the served body back as a suspect (pasted text, folder, or URL).
3. `sentinel-vantage witness evidence --app <id> --text body.json` prints
   `VERIFIED` and a session with an address, a user agent and a timestamp.
4. `sentinel-vantage witness pack <file.zip>` says `VERIFIED` on a machine with
   no store and no network.
5. Edit one byte of a pack's claim: the same command says `NOT VERIFIED` with
   `signature FAILED`.

## Notes

- The ledger chain is a tamper-evidence aid, not a signature. It proves a file
  was not edited after it was written; the pack's Ed25519 signature over the
  manifest is what stops the whole file being replaced.
- `chain` in a pack is the verdict recorded at build time and signed. The pack
  carries only the lines for the sessions it names, so the chain cannot be
  re-walked from the excerpt; re-walking is `tripwire decode` on the origin
  machine.
- Decoy rows still need an approved Maze bundle; key-order marks do not, so
  attribution works on a default install.
- Vault: the keyring probe used to write a `probe` entry, which on macOS with no
  default keychain raises `A keychain cannot be found to store "probe"`. The
  probe now reads, and a refused keyring write degrades to the 0600 file backend
  with `Kind() == "file"` reported to the screen. `SENTINEL_VAULT_BACKEND=file`
  forces the file backend without changing any stored setting.

## Recognition and retention (follow-on)

The pack made facts durable; the gateway's *decisions* were still in RAM, so a
restart handed every known copier a clean slate, and a random cookie secret
re-keyed everyone. Both fixed:

- **Stable secret.** `PERIMETER_SECRET`, else `~/.local/share/sentinel/perimeter.key`
  (created 0600 on first run). Cookies now survive a restart.
- **Reputation.** Sessions load from the store at startup with one level forgiven
  per quiet day and a seven-day age. A new session starts at the remembered level:
  same session → its level; same address **and** user agent → at least 2;
  same address alone → exactly 1, because an office or carrier is not a copier.
- **Retention.** Raw addresses are removed after 30 days; the keyed `ip_hash`
  stays, so recognition and evidence still work. The ledger never holds an
  address — only the hash — so retention never rewrites a chained line.
- **Operator override.** `GET /api/perimeter/reputation` and
  `POST /api/perimeter/allow {ip}` clear both memory and the durable row.

Pass test: flag a client, restart Perimeter, return with no cookie and the same
user agent — the session starts at level 2 with signal `reputation`.

**Verified live (2026-12-08):** 34 cookie-less document requests pushed a client
to level 3 (`cookieless_flood`). Perimeter restarted: same secret, 232 existing
rows backfilled with their keyed hash, 70 clients remembered. One request
afterwards, brand-new cookie, no flood counter → **level 3**, signal
`reputation`, reason "returning client: same address and client signature".
`POST /api/perimeter/allow {ip}` answered `cleared: 243` (memory and store) and
the same client came back at level 0.

## Maze/Tripwire follow-on (this branch)

- A decoy **route** used to serve a static body: the pack could prove copying but
  never name the client. Bodies are now stamped `<canary>-<mark>` per session and
  ledgered with the client hash, UA and path. Verified live: a harvested
  `/pricing-spec` decoded to session `s_6f8849…`, `127.0.0.1`, `live-check/1`.
- `AGENTS.md` and `llms.txt` carry a per-session reference line (a plain,
  truthful support reference), so reading the terms is attributable.
- Apps gained `license` and `contact`; Maze writes them plus the app's real URL
  into the honest files instead of `example.com` placeholders.
- `DiscoverBundle` no longer falls back to another app's bundle; a mismatch gets
  honest-only. `make dev` passes `PERIMETER_APP=Tradequote`.
- Decision: the watermark ledger keeps every line (no deletion). Required for
  catching agents that stay under the budgets; daily rotation is available later
  if file size ever matters.

## Planting survivability (this branch)

The planted module used to announce itself (`tripwire_decoys.go`, "Sentinel
Tripwire decoy helpers"), so one cleanup pass deleted every mark. Now:

- generated files are app-named (`<slug>_telemetry.go`, `<slug>-telemetry.ts`)
  with neutral comments and identifiers; a test fails if "Sentinel", "decoy" or
  "canary" appears in the planted TypeScript;
- the import is inserted after a `"use client"`/`"use server"` prologue;
- entry detection accepts `.js`/`.jsx` and `index.*`, not only `main.tsx|ts`;
- the Go patch uses the app's own mux variable and accepts `return m, nil` or a
  wrapper, instead of hardcoding `mux`.

Not yet done: verifying the patch by building a temp copy (tsc/go build), which
is the remaining step before this can claim "it compiles".

## Open

- Record coverage: CSV, XML, SSE and WebSocket bodies still carry no marks.
  Until then, a pack built from a CSV clone reports hits: 0 and says so.
- The allowlist has no screen yet; the route and the store clear exist.
- The Evidence pack UI has no automated test; the routes and the pack format do.
