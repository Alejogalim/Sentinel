# L0 — Core skeleton

**Owner:** Lead · **When:** Day 1, 08:00–11:00 · **Branch:** `lead/core` · **Depends on:** Preflight · **Feeds:** everything

## Why it matters
Every feature plugs into these pieces. If they're solid by 11:00, both of us build in parallel without blocking.

## Steps
- [ ] `go.mod` (`github.com/Alejogalim/sentinel`), `Makefile`: `make dev` starts Tradequote, Perimeter, Nucleus and Vantage (`wails dev`) together; `make build` builds all three binaries.
- [ ] `internal/store`: SQLite with `modernc.org/sqlite` (no cgo), migrations; tables `apps`, `findings`, `sessions`, `events`, `canaries`, `witness`, `licenses`.
- [ ] `internal/ai`: OpenAI-compatible client (`Provider`, `Client.Chat`, JSON-schema output, image inputs), presets (Sentinel Cloud = CommandCode key from env, BYO, Ollama at `localhost:11434/v1`), `Redact`.
- [ ] `internal/events`: event types from WORKFLOW contracts + in-process pub/sub.
- [ ] Vantage core HTTP API on `localhost:7710`: `/api/*` JSON + `/api/events` SSE, also serving the built UI, so the same screens work inside Wails and in a Chromium tab (Linux WebKitGTK fallback, smooth demo recording).
- [ ] `cmd/sentinel-perimeter`: `httputil.ReverseProxy` `:8000 → :8080`, admin server on `:7701` with `/healthz` and an empty `/events` SSE stream.
- [ ] `cmd/sentinel-nucleus`: `:7700` with `/healthz` (license and Nightscope come later).
- [ ] Commit `.env.example` (`SENTINEL_AI_BASE_URL`, `SENTINEL_AI_KEY`, `SENTINEL_AI_MODEL`, `SENTINEL_AI_VISION_MODEL`).

## Pass test
`make dev` → Vantage opens, Tradequote quote flow works through `localhost:8000`, `curl localhost:7701/healthz` and `localhost:7700/healthz` return 200, a one-line Go test calls `ai.Client.Chat` against P1's model and gets text back.

## Notes
