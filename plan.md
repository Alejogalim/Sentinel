# Soteria — Build Plan

Design: [`docs/superpowers/specs/2026-12-05-soteria-design.md`](docs/superpowers/specs/2026-12-05-soteria-design.md). Read §3 (decisions) before starting.

**Target:** features F0–F9 done in **2 intense days** (Day 1 = Dec 6, Day 2 = Dec 7). Dec 8–11 = overflow, measurements, polish, rehearsal. Dec 12 = freeze by noon PST, submit before 8 PM PST.
**Method:** vertical slices. Each feature ships backend + desktop screen + its demo moment before the next starts. A feature is *done* only when its **Acceptance** passes on the demo apps.
**Owners:** **L** = lead, **T** = teammate (L reviews T's PRs at each checkpoint). Feature order = fallback priority: if time runs out, everything already merged is a complete demo.

---

## Preflight — Dec 5 evening (both, ~2h)

| # | Check | Pass condition | If it fails |
|---|---|---|---|
| P1 | CommandCode API | `curl` an OpenAI-style `/chat/completions` with your key returns a DeepSeek V4.1 Flash reply; terms allow app use | DeepSeek API direct or OpenRouter (only base URL changes) |
| P2 | Vision model | One model that accepts images reachable (CommandCode, Gemini Flash free, or Ollama `qwen2.5-vl`) | Lens stage 2 falls back to text-only (AX tree + DOM) |
| P3 | Wails | `wails doctor` green; `wails init -t react-ts` builds and opens a window | Fix webkit2gtk deps (Linux) before Day 1 |
| P4 | Timestamping | `openssl ts` request to `https://freetsa.org/tsr` returns a token; Rekor public instance reachable | Use only RFC 3161; Rekor marked optional |
| P5 | Agent attacker | `browser-use` runs one task against `localhost` with P1's model | Use a Playwright crawler script as attacker |
| P6 | Tooling | Go ≥1.23, Node ≥20, `garble`, `javascript-obfuscator`, Chromium for chromedp | — |
| P7 | Repo | Monorepo skeleton below committed; both can `make dev` | — |

## Repo layout

```
go.mod                       module github.com/<you>/soteria
Makefile                     dev, build, demo targets
cmd/
  soteria-desktop/           Wails app (main.go, app.go bindings, frontend/ React+TS)
  soteria-gateway/           reverse proxy + admin API
  soteria-server/            license signing, radar scheduler, hosted-gateway registry
internal/
  ai/                        OpenAI-compatible client, presets, redaction, consent preview
  store/                     SQLite (modernc.org/sqlite, no cgo) + migrations
  scan/                      exposure scanners + AI triage
  proof/                     canonical JSON, hashing, RFC 3161, Rekor, verify
  gateway/                   session, features, classifier, ladder, decoys, tarpit, watermark
  canary/                    generate, inject (JS/TS, Go), registry, decode
  lure/                      templates, generator, policy linter
  lens/                      capture, pHash, AX diff, judge, report, notice
  license/                   Ed25519 sign/verify
  radar/                     sources, scheduler, webhook
  harden/                    garble / js-obfuscator wrappers + measurement
  events/                    shared event types for SSE
demo/
  tradequote/                web/ (Vite React TS), api/ (Go), seed/ (materials.json)
  studyforge/                vibecoded Vite React app (leaks kept on purpose)
  clone/                     agent-built Tradequote clone (generated in F4)
  attacker/                  browser-use tasks, crawler script, clone prompt
```

Ports: Tradequote API+web `:8080` · Gateway `:8000` (proxy) / `:7701` (admin) · Server `:7700` · StudyForge `:5174`.

## Shared contracts (agree in F0, don't change without telling the other)

```go
// internal/ai
type Provider struct{ Name, BaseURL, Model, APIKey string; Local bool }
type Client interface {
    Chat(ctx context.Context, msgs []Message, opts ChatOpts) (Reply, error) // opts: JSONSchema, Images, MaxTokens
}
func Redact(s string) (string, []Redaction) // secrets, emails, keys → placeholders
```

```jsonc
// Finding (F1)
{ "id": "F-012", "severity": "critical|high|medium|low",
  "category": "secret|logic_in_client|sourcemap|endpoint_map|prompt_leak|debug_artifact",
  "location": { "url": "...", "file": "...", "line": 42 },
  "evidence": "short excerpt (redacted)", "why": "what a copier gets",
  "fix": "concrete step", "autofix": true }
```

```jsonc
// Gateway event over SSE GET :7701/events (F3/F4)
{ "ts": "...", "session": "s_ab12", "kind": "request|score|ladder|decoy_hit|canary_served|tarpit",
  "path": "/api/materials", "risk": 0.87, "level": 2, "reason": "BFS coverage 34 routes/min, no assets" }
```

```jsonc
// Proof bundle (F2) — file: <app>.soteria-proof.json
{ "v": 1, "subject": { "kind": "folder|url", "name": "tradequote",
    "files": [{ "path": "...", "sha256": "..." }], "screenshots": [{ "name": "...", "sha256": "..." }] },
  "canaries": ["resolveTenantLedgerAliasV7", "SKU BM-7741-Q"],
  "created": "...", "digest": "sha256 of RFC 8785 canonical subject+canaries",
  "tsa": { "url": "https://freetsa.org/tsr", "token": "base64" },
  "rekor": { "uuid": "...", "logIndex": 0, "inclusionProof": {} } }
```

---

## Day 1 — Dec 6

| Block | L | T |
|---|---|---|
| 08:00–11:00 | **F0** core: module, store, ai client, events, gateway skeleton | **F0** apps: Wails shell + layout; Tradequote; StudyForge (vibecoded) |
| 11:00–16:00 | **F3** Gateway + classifier | **F1** Exposure Report |
| 16:00–20:00 | **F3** ladder, decoys, tarpit, live screen | **F2** Proof |
| 20:00–24:00 | **F4a** canaries + watermarks | **F5** Lure |
| 24:00 | **Checkpoint 1:** run StudyForge scan → proof → agent vs Tradequote; record rough screen capture | |

## Day 2 — Dec 7

| Block | L | T |
|---|---|---|
| 08:00–13:00 | **F4b** clone + Lens + evidence pack | **F6** License, Pro gating, dogfooding |
| 13:00–17:00 | **F7** Radar | **F9** Settings/AI providers screen, simple↔advanced polish, pricing page |
| 17:00–21:00 | **F8** Hardening + measurement | **F10** Sentinel (verified tier) |
| 21:00–24:00 | **Checkpoint 2:** full demo script end to end twice, fix breaks, tag `v1-demo` | |

Overflow rule: a feature not done at its block end keeps going only if it's in F0–F4; otherwise it moves to Dec 8 and the owner starts the next block.

---

## F0 — Skeleton (both, 3h)

**L:** `go.mod`, `Makefile` (`dev` runs app+gateway+server), `internal/store` (tables: apps, findings, sessions, events, canaries, proofs, licenses), `internal/ai` (client + presets + `Redact`), `internal/events`, gateway that proxies `:8000 → :8080` unchanged.
**T:**
- Wails app: sidebar (Apps, Exposure, Protection, Proof, Monitor, Settings), Simple/Advanced toggle in header, "Add app" dialog (URL or folder picker). Clean, restrained UI: one accent color, real copy, no lorem ipsum.
- **Tradequote**: screens *New quote*, *Materials*, *Quotes*, *Settings*; `GET /api/materials?q=&page=`, `GET /api/materials/{sku}`, `POST /api/quotes` (pricing engine server-side **and** duplicated in the bundle — intentional leak), `GET /api/quotes`, `GET /api/regions`. Seed ~2,000 materials (3 regions, real-looking brands/SKUs/prices) via a generator script, committed as `seed/materials.json`.
- **StudyForge**: build it with an AI agent in one prompt session; keep: API key in `src/config.ts`, SM-2-style scheduler in the client, `vite build --sourcemap`, system prompt inline. Serve the built `dist/` on `:5174`.

**Acceptance:** `make dev` starts everything; desktop window lists both apps; Tradequote quote flow works through `:8000`.

## F1 — Exposure Report (T, 5h)

1. URL mode: fetch HTML, collect JS/CSS assets, fetch `*.map` when referenced or guessable; folder mode: walk the repo (respect `.gitignore`), detect stack (package.json / go.mod).
2. Deterministic scanners: secret patterns (gitleaks-style regex set + entropy), source maps present, debug artifacts, endpoint extraction from bundles (`fetch(`/axios URLs) → endpoint map.
3. AI triage: chunk the bundle by function; ask the model (JSON schema = Finding) to flag business logic and prompts shipped to the client and propose fixes. Redact first; in cloud mode show the consent preview (exact redacted chunks).
4. Fixes: generate a patch for autofixable items (remove sourcemap flag, move key to env + server proxy stub, move function behind an API route) — shown as diff in advanced mode, "Apply on new branch" in simple mode (folder mode only).
5. Screen: score ring (0–100 "copyability"), findings grouped by severity, each with *why* + *fix*.

**Acceptance:** StudyForge URL scan finds ≥4 planted leaks (key, scheduler, sourcemap, prompt) with zero invented findings; Tradequote folder scan finds the client-side pricing engine. Runs with Ollama and with the cloud preset.

## F2 — Proof (T, 4h)

1. Build subject (file hashes or URL + screenshots via chromedp) + canary list → RFC 8785 canonical JSON → SHA-256.
2. RFC 3161 request to FreeTSA (`github.com/digitorus/timestamp`); store token.
3. Rekor upload of a hashedrekord (`sigstore-go`) with an app-generated Ed25519 key; store inclusion proof.
4. `soteria-desktop proof verify <bundle>` + "Verify" button: recompute digest, verify TSA token signature against FreeTSA cert, verify Rekor inclusion.
5. Auto-snapshot after every scan; timeline view per app.

**Acceptance:** snapshot of Tradequote verifies offline; altering one byte of one file makes verify fail and names the file.

## F3 — Gateway + agent detection (L, 9h)

1. Session key: signed cookie `sot_s`; fallback hash(IP, UA, Accept-Language, TLS ClientHello fingerprint when TLS terminates at the gateway).
2. Feature window (last 60s per session): requests/min, unique-route ratio, route entropy, inter-arrival CV, backtrack ratio, max param enumeration (sequential `page=`/IDs), static-asset ratio, missing-referer ratio, decoy hits, headless hints in headers.
3. **Data:** record ≥15 human sessions (both of you, real use) and ≥15 agent sessions (browser-use tasks + crawler) → `sessions.jsonl`. Train logistic regression **in Go** (`soteria-gateway train`, plain gradient descent), embed weights; report AUC on a held-out split.
4. Ladder: 0 pass · 1 inject decoy links/rows (`noindex`) · 2 serve decoy endpoints + Lure content + flagged-only watermarks · 3 tarpit (chunked 1 row/2s, max 30s, max 50 concurrent). LLM writes `reason` text only.
5. Admin API `:7701`: `/events` (SSE), `/sessions`, `/config` (thresholds, ladder toggles).
6. Monitor screen: live sessions table, risk sparkline, level badge, reason, "requests absorbed by decoys" counter.
7. Packaging: `soteria-desktop` generates `gateway.yaml` + Docker/compose for advanced mode; same binary runs as "hosted" on `soteria-server`.

**Acceptance:** browser-use agent reaches level ≥2 within 20 requests; both humans stay at 0 for 5 minutes of normal use; detection latency (first request → level ≥1) shown in UI.

## F4 — Canaries, watermarks, Lens (L, 4h + 5h)

**F4a canaries + watermarks**
1. `canary.Generate(app)`: per-deployment identifiers (function/field/endpoint/SKU names) shaped like the app's own naming; stored in registry + next proof.
2. Inject: JS/TS → a module exporting decoy helpers referenced by the app so bundlers keep them; Go → decoy route + struct field; produced as a reviewable patch.
3. Gateway JSON watermark: every session → HMAC-keyed key order; flagged → zero-width marks in description strings + decoy material rows (canary SKUs).
4. `canary.Decode(text|HAR|dir)` → canary hits + session ID.

**F4b clone + Lens**
1. Make the clone: give an AI coding agent the data scraped in F3 + screenshots + "rebuild this app"; commit result to `demo/clone/`.
2. Lens capture (chromedp): run the same recorded flow on original and clone → screenshots, accessibility tree, DOM.
3. Stage 1: pHash distance, AX (role,name,depth) shingle Jaccard, canary/watermark decode (near-conclusive).
4. Stage 2: vision judge per feature, JSON `{feature, evidence_nodes, evidence_regions, protectability: expression|mixed|function, similarity, rationale}`, run twice with order swapped; drop claims without evidence. Suspect page = hostile input (scripts stripped, token cap, no tools); include an injection test case.
5. Evidence pack (zip): report PDF/HTML, canary hits, matching proof bundle, **draft** DMCA / App Store 5.2 notice with a "review and send yourself" banner.

**Acceptance:** Lens on `demo/clone` reports canary hits + session ID of the agent's visit; Lens on an unrelated app reports no canary hits and low similarity.

## F5 — Lure (T, 4h)

1. Honest tier: generate `AGENTS.md`, `llms.txt`, `robots.txt` (Content Signals + AI crawler rules) with the app's license; plain text, no hidden characters.
2. Decoy generator: LLM proposes decoy routes/spec pages from the real route table (JSON schema), canary IDs embedded.
3. Policy linter rejects: shell metacharacters, destructive verbs (delete, rm, disable, approve, exfiltrate…), credential/env paths, non-allowlisted URLs, `aria-*`/`alt` placement, hidden Unicode. Human approve screen; signed bundle → gateway serves it at level ≥1.

**Acceptance:** linter blocks a seeded malicious draft; approved bundle appears to the agent at level ≥1 and never to human sessions.

## F6 — License + dogfooding (T, 5h)

1. `soteria-server`: Ed25519 keypair; `POST /license` issues `{email, plan, exp}` signed token; public key embedded in the desktop app.
2. Desktop gates Pro features (hosted gateway, Radar, Lens, cloud AI) with a clear upgrade screen and a pricing page (Free / Pro / Student).
3. Dogfood: build Soteria's own release through F8 hardening + F4 canaries; proof snapshot of Soteria itself.

**Acceptance:** tampered or expired token → Pro locked; valid token → unlocked offline.

## F7 — Radar (L, 4h)

1. Scheduler in `soteria-server` (per app, every 6h; manual "run now").
2. Sources: GitHub code search for canary strings (token), iTunes Search API by name/keywords, a web search API if a free key exists. No logins, respect robots.
3. Hits → Monitor screen + webhook (Discord/Slack URL) → one-click "Open in Lens".

**Acceptance:** canary pushed to a throwaway public repo is found and alerted within one run.

## F8 — Hardening + measurement (L, 4h)

1. Go: wrap `garble -literals -tiny build`; metric = symbols/strings recovered by `go tool nm`/GoReSym before vs after.
2. JS: `javascript-obfuscator` on the pricing module; metric = harness asks the model to reconstruct `computeQuote` from the bundle, runs the result against 50 test vectors (via goja), records success rate, tokens, time — plain vs obfuscated, 5 runs each.
3. Screen: before/after table; honest note that this is a cost tax.

**Acceptance:** numbers come from real runs and are stored with the run log.

## F9 — Providers & modes polish (T, 4h)

Settings: provider presets (Soteria Cloud / BYO key / Ollama auto-detect), model per task in advanced mode, consent preview toggle; simple mode = 3-step wizard (Add → Scan → Protect with recommended toggles); empty states and error states written in plain language.

**Acceptance:** a first-time user goes from install to first report in under 2 minutes without reading docs.

## F10 — Sentinel (T, 4h, first to cut)

Web verified tier: WebAuthn passkey enrolment (`go-webauthn/webauthn`) gating one Tradequote endpoint, plain-language consent screen, basic access unaffected. Desktop slice (optional): Go RASP check (TracerPid, injected modules, self-hash) → signed verdict to gateway.

**Acceptance:** endpoint returns 403 without a verified passkey session, 200 with it.

---

## Dec 8–11 — overflow and polish
- Finish anything unfinished from F0–F10.
- Measurements: rerun F3 AUC with more sessions, F8 runs, detection latency; record numbers in `docs/results.md` with n.
- UI pass (consistency, copy, a11y: keyboard nav, contrast).
- Write the Devpost description (problem, how it works, tech, challenges, limits).
- Rehearse the video script (design §7) 3×; record final + backup take on Dec 11.

## Dec 12 — submit
Freeze at 12:00 PST. Upload video, write-up, repo link. Submit by 18:00 PST (2h buffer before the 20:00 deadline).

## Rules during the build
- Every claim on screen or in the video comes from a real run; no invented numbers.
- Attacks only against `demo/` apps.
- Nothing destructive in Lure content; nothing in the accessibility tree.
- Merge to `main` only when the feature's Acceptance passes; each merge = one vertical slice.
