# T0 — Demo apps + Vantage shell

**Owner:** Teammate · **When:** Day 1, 08:00–11:00 · **Branch:** `teammate/apps-shell` · **Depends on:** Preflight · **Feeds:** everything

## Why it matters
Every feature is shown on these apps. If they look real, the whole demo looks real.

## Steps
- [ ] **Vantage shell** (`cmd/sentinel-vantage`, `wails init -t react-ts`, add Tailwind + shadcn/ui + Motion):
  - Tailwind theme from the design doc's "Visual identity" tokens (`void`, `basalt`, `raised`, `seam`, `gold`, `gold-bright`, `gold-deep`, `ivory`, `ash`, `ember`, `verdigris`); fonts Unbounded, Geist Sans, Geist Mono;
  - the UI calls the Go core through `fetch('/api/...')` and `EventSource('/api/events')`, so it also runs in Chromium at `localhost:7710`;
  - sidebar: Apps, Dragnet, Perimeter, Tripwire, Witness, Lineup, Nightscope, Settings;
  - Simple/Advanced toggle in the header;
  - "Add app" dialog: paste a URL or pick a folder;
  - gold only for primary actions, focus and the live state; real copy, no lorem ipsum.
- [ ] **Tradequote** (`demo/tradequote`):
  - screens: New quote, Materials, Quotes, Settings;
  - API (Go, `:8080`): `GET /api/materials?q=&page=`, `GET /api/materials/{sku}`, `POST /api/quotes`, `GET /api/quotes`, `GET /api/regions`;
  - pricing engine on the server **and copied into the frontend bundle** (on purpose — Dragnet must find it);
  - `seed/materials.json`: ~2,000 materials from a generator script — real-looking brands, SKUs, units, prices, 3 regions.
- [ ] **StudyForge** (`demo/studyforge`): build it with an AI coding agent in one session. Keep its mistakes: API key in `src/config.ts`, spaced-repetition scheduler in the client, `vite build --sourcemap`, system prompt inline. Serve `dist/` on `:5174`.

## Pass test
Vantage opens with both apps listed; a full quote can be created in Tradequote through `localhost:8000`; StudyForge loads on `:5174`.

## Hints
- Ask Lead to review the Tradequote API shape before 09:30; Perimeter depends on it.
- Use the shadcn `Sidebar`, `Dialog`, `Card`, `Table` components; don't style from scratch.

## Notes

### Preflight — Dec 5, macOS 14.8.3 (arm64)

Run with `./scripts/preflight.sh` (P1–P6, platform-aware, exits non-zero on FAIL). Machine is **macOS**, not Linux/Hyprland; P3's Hyprland wording does not apply here and the script reports the macOS half instead.

- **P1 / P2 / P5** — **PASS**, key now in `~/.config/sentinel/env` (outside the repo, mode 600).
  - Provider: CommandCode Provider API, base URL `https://api.commandcode.ai/provider/v1` (OpenAI-shaped `/chat/completions`; `/v1/models` on the bare host is 404 — the `/provider` segment matters).
  - Text model: `deepseek/deepseek-v4.1-flash`. Vision model: `deepseek/deepseek-v4-flash-vision-exp`.
  - These are the exact values `.env`/`.env.example` should carry: `SENTINEL_AI_BASE_URL`, `SENTINEL_AI_KEY`, `SENTINEL_AI_MODEL`, `SENTINEL_AI_VISION_MODEL`.
  - **Gotcha for every caller in `internal/ai`:** v4.1-flash is a reasoning model. With `max_tokens: 16` the whole budget went to `reasoning_content` and `content` came back empty with `finish_reason: "length"`. Give it ≥256 tokens (P1 uses 256, P2 uses 512) or a short reply silently returns "".
  - P5 live run: `browser-use` 1.0.2 with `Browser("chromium")` and `deepseek/deepseek-v4.1-flash` opened a localhost page, clicked a button, and returned the SKU in 8 steps / 15s. It needs `browser=Browser('chromium')` — the default `Browser()` is Cloud and demands `BROWSER_USE_API_KEY`, which we don't have and don't need.
  - P5 harness notes for `demo/attacker`: browser-use 1.0 removed `AgentHistoryList.history`; use `result.number_of_steps()` and `result.final_result()`.
- **P3** — `wails doctor` green (v2.17.1); `wails init -t react-ts` + `wails build` succeed; the built template app launches. Window + animation smoothness still needs a human look.
- **P4** — confirmed by hand and by the script: FreeTSA returns an RFC 3161 token with `Status: Granted` (sha256, serial `0x0B1739CE`); Rekor `/api/v1/log` → 200. Witness can rely on both.
- **P5** — `browser-use` 1.0.2 present (`uv tool`); completed a real localhost task with the P1 model (see above).
- **P6** — go 1.27.4, node 26.14.0, garble v0.18.0, javascript-obfuscator 5.11.0, Chromium (Playwright build 1255, "Google Chrome for Testing").

Toolchain notes for whoever repeats this:
- Homebrew has **no bottles for Go on macOS 14** any more (it tried to build from source). Go came from the official tarball into `~/sdk/go`; `~/sdk/go/bin` and `~/go/bin` are on `PATH` via `~/.zshrc`.
- `brew install --cask chromium` is **disabled** (Gatekeeper, since 2026-09-01). Chromium comes from `npx playwright install chromium`; it also serves the attacker/`browser-use` side.
- Node's global bin (`$(npm prefix -g)/bin`) is not on `PATH` by default on this machine — added to `~/.zshrc`, otherwise `javascript-obfuscator` installs but is unreachable.

### Blockers

- **T0 cannot start yet**: `origin/main` is still at `5b47f63` (docs only) — no `go.mod`, `Makefile`, `cmd/`, `internal/`. Waiting on the lead's `lead/core` skeleton (L0).
- Branch naming: this work is on `Teammate-00`, but the plan asks for `teammate/apps-shell`. Will rename/fork when T0 actually starts unless told otherwise.
