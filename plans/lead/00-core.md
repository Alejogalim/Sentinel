# L0 — Core skeleton

**Owner:** Lead · **When:** Day 1, 08:00–11:00 · **Branch:** `lead/core` · **Depends on:** Preflight · **Feeds:** everything

## Why it matters
Every feature plugs into these pieces. If they're solid by 11:00, both of us build in parallel without blocking.

## Steps
- [x] `go.mod` (`github.com/Alejogalim/sentinel`), `Makefile`: `make dev` starts Tradequote, Perimeter, Nucleus and Vantage (`wails dev`) together; `make build` builds all three binaries.
- [x] `internal/store`: SQLite with `modernc.org/sqlite` (no cgo), migrations; tables `apps`, `findings`, `sessions`, `events`, `canaries`, `witness`, `licenses`.
- [x] `internal/ai`: OpenAI-compatible client (`Provider`, `Client.Chat`, JSON-schema output, image inputs), presets (Sentinel Cloud = CommandCode key from env, BYO, Ollama at `localhost:11434/v1`), `Redact`.
- [x] `internal/events`: event types from WORKFLOW contracts + in-process pub/sub.
- [x] Vantage core HTTP API on `localhost:7710`: `/api/*` JSON + `/api/events` SSE, also serving the built UI, so the same screens work inside Wails and in a Chromium tab (Linux WebKitGTK fallback, smooth demo recording).
- [x] `cmd/sentinel-perimeter`: `httputil.ReverseProxy` `:8000 → :8080`, admin server on `:7701` with `/healthz` and an empty `/events` SSE stream.
- [x] `cmd/sentinel-nucleus`: `:7700` with `/healthz` (license and Nightscope come later).
- [x] Commit `.env.example` (`SENTINEL_AI_BASE_URL`, `SENTINEL_AI_KEY`, `SENTINEL_AI_MODEL`, `SENTINEL_AI_VISION_MODEL`).

## Pass test
`make dev` → Vantage opens, Tradequote quote flow works through `localhost:8000`, `curl localhost:7701/healthz` and `localhost:7700/healthz` return 200, a one-line Go test calls `ai.Client.Chat` against P1's model and gets text back.

## Notes
- Preflight (Dec 5, branch `lead/preflight`): P4 pass (FreeTSA granted, Rekor reachable). P3 pass with caveat: Arch ships only webkit2gtk-4.1, so Wails needs `-tags webkit2_41` (Makefile sets `WAILS_TAGS`); `wails doctor` still reports libwebkit missing, ignore it. P7 skeleton committed: `go build ./...`, `make build`, `make dev` (healthz 200 on :7700/:7701, Vantage window opens).
- Toolchain: Go 1.27 (garble v0.18 requires it; go.mod says 1.26 because wails v2.17.1 requires it). Installed via mise; `go install` wails v2.17.1 + garble; `npm i -g javascript-obfuscator`.
- P1 pass: `POST /chat/completions` on `https://api.commandcode.ai/provider/v1` with `deepseek/deepseek-v4.1-flash` → HTTP 200 in 1.95s, reply "Sentinel P1 ok" (38 prompt / 25 completion tokens, 19 of them reasoning). Key lives in the gitignored `.env` (copy `.env.example`), never in `.env.example`. P2 candidates on CommandCode: `deepseek/deepseek-v4-flash-vision-exp`, `google/gemini-3.x-flash`, `nvidia/nemotron-3.5-super-vl`.
- P2 pass (n=1 each, 480×160 PNG with the text "SKU QX-4417-R", OpenAI `image_url` data URI): `deepseek/deepseek-v4-flash-vision-exp` 1.59s ✓, `google/gemini-3.8-flash` 3.62s ✓, `nvidia/nemotron-3.5-super-vl` 0.64s ✓, `deepseek/deepseek-v4.1-flash` 3.06s ✓ (reads images too), `google/gemini-3.5-flash-lite` 403 `MODEL_NOT_IN_PLAN`. Default vision model: `deepseek/deepseek-v4.1-flash` — same model as text, covered by the CommandCode boosted-usage deal; no Gemini (burns account usage). Re-test on real UI screenshots in L3 before locking it in.
- P5 pass (n=1): browser-use 1.0.9 (uv venv, Python 3.13) + `deepseek/deepseek-v4.1-flash` + system Chromium 158 headless, against a 2-page static site on `localhost:5199`. Task "find the price of Steel beam BM-200" → `'$1,240.00'`, done + judged success, 7 steps, 25s. Server log: `GET /`, `GET /catalog.html`, `GET /favicon.ico`. For Perimeter (L1): the agent jumped straight to `catalog.html` by URL instead of clicking the link — no asset loads between page hits. browser-use 1.0 API: `Browser("chromium", executable_path="/usr/bin/chromium", headless=True)`, `ChatOpenAI(model, base_url, api_key)`; the agent runs Python cells, `history.urls()` is gone. Set `ANONYMIZED_TELEMETRY=false`.
- L0 (Dec 5, branch `lead/core`): all steps done. Pass test: `make dev` → Vantage window opens and shows "core online"; `:7700/healthz` and `:7701/healthz` 200; `make test` runs `TestChatLive` against `deepseek/deepseek-v4.1-flash` → PASS (2.2s). **Tradequote through :8000 still pending T0** (proxy is up, returns 502 until Tradequote listens on :8080).
- Core API (127.0.0.1:7710 only): `GET /api/health`, `GET|POST /api/apps`, `GET /api/events` (SSE), UI + SPA fallback at `/`. Guards: Host must be `127.0.0.1|localhost:7710` (DNS rebinding → 403), CORS only for Wails/dev origins, POST needs `Content-Type: application/json` (form CSRF → 415). Frontend helpers in `cmd/sentinel-vantage/frontend/src/api.ts` (`getJSON`, `postJSON`, `subscribeEvents`). DB: `$SENTINEL_DB` or `~/.local/share/sentinel/sentinel.db` (WAL).
- `make dev` loads `.env`; Ctrl+C stops everything. Fixed a P7 bug: `trap 'kill 0'` re-triggered itself and segfaulted bash on shutdown.
