# T0 — Demo apps + Vantage shell

**Owner:** Teammate · **When:** Day 1, 08:00–11:00 · **Branch:** `teammate/apps-shell` · **Depends on:** Preflight · **Feeds:** everything

## Why it matters
Every feature is shown on these apps. If they look real, the whole demo looks real.

## Steps
- [x] **Vantage shell** (`cmd/sentinel-vantage`, `wails init -t react-ts`, add Tailwind + shadcn/ui + Motion):
  - Tailwind theme from the design doc's "Visual identity" tokens (`void`, `basalt`, `raised`, `seam`, `gold`, `gold-bright`, `gold-deep`, `ivory`, `ash`, `ember`, `verdigris`); fonts Unbounded, Geist Sans, Geist Mono;
  - the UI calls the Go core through `fetch('/api/...')` and `EventSource('/api/events')`, so it also runs in Chromium at `localhost:7710`;
  - sidebar: Apps, Dragnet, Perimeter, Tripwire, Witness, Lineup, Nightscope, Settings;
  - Simple/Advanced toggle in the header;
  - "Add app" dialog: paste a URL or pick a folder;
  - gold only for primary actions, focus and the live state; real copy, no lorem ipsum.
- [x] **Tradequote** (`demo/tradequote`):
  - screens: New quote, Materials, Quotes, Settings;
  - API (Go, `:8080`): `GET /api/materials?q=&page=`, `GET /api/materials/{sku}`, `POST /api/quotes`, `GET /api/quotes`, `GET /api/regions`;
  - pricing engine on the server **and copied into the frontend bundle** (on purpose — Dragnet must find it);
  - `seed/materials.json`: ~2,000 materials from a generator script — real-looking brands, SKUs, units, prices, 3 regions.
- [x] **StudyForge** (`demo/studyforge`): build it with an AI coding agent in one session. Keep its mistakes: API key in `src/config.ts`, spaced-repetition scheduler in the client, `vite build --sourcemap`, system prompt inline. Serve `dist/` on `:5174`.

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

- ~~T0 cannot start yet~~ — the lead pushed the P7 skeleton on Dec 5 (`84a632a` … `fbabfb5`), merged into this branch.
- `internal/*` stubs are gone: L0 landed as `e310db6` (`internal/ai`, `store`, `events`, Vantage core API) plus macOS+Linux build fixes in `faeba5c`. Merged to main as `130720f`. `internal/ai` is ready for T1.
- ~~Branch naming~~ — branch renamed to `teammate/apps-shell`.

### T0 progress — Dec 5

**Tradequote** (`5ee80b2`) — done, pass test reached through Perimeter.
- `api/main.go` on `:8080`: `/api/materials?q=&page=`, `/api/materials/{sku}`, `/api/quotes` (GET/POST), `/api/quotes/{id}`, `/api/regions`, `/api/categories`, `/api/healthz`; serves `web/dist` with SPA fallback.
- `seed/gen`: deterministic generator, 2,000 materials, 18 categories, 18 invented brands, 3 regions. First version had ~2,160 possible names for a 2,000-item target and spun forever on duplicates — it now samples a prebuilt pool of combinations.
- Pricing engine lives in `api/main.go` **and** `web/src/lib/pricing.ts` on purpose (Dragnet must find it). Confirmed `.07/.04/.015`, `/api/quotes` and `api/materials` survive in the built bundle.
- Bug found and fixed: an empty quote was charged freight + tax ($157.69 for nothing). Freight now requires at least one line, in both engines.
- Verified end to end in a real browser (Playwright): search → add → qty 120 → totals → saved `Q-2612-0001`; list and materials screens render; route through `:8000` creates `Q-2612-0002`.

**Vantage shell** (`df66bb6`) — done.
- Tailwind v4 theme from the design tokens, Unbounded wordmark / Geist / Geist Mono, metallic gradient only on the mark.
- Sidebar per T0; Simple mode = Apps, Dragnet, Perimeter; Advanced reveals Tripwire, Witness, Lineup, Nightscope.
- Add app dialog (Radix) with URL / folder tabs. **Folder picking is a text input for now** — the native picker needs a Wails binding in `app.go`, which belongs to the shell owner but depends on the core store. Being addressed on `lead/integration-fixes`.
- All data goes through `fetch('/api/...')`; nothing uses Wails bindings, so the same UI runs in Chromium at `:7710`.
- Verified in `wails dev`: simple nav 3 items, advanced 7, two apps added through the dialog. The only page error is Wails' injected `/wails/ipc.js`, which is a dev-server artifact and not ours.

**StudyForge** (`c6c3484`) — done. Built in one agent session, mistakes kept on purpose: hardcoded OpenAI-shaped key (`src/config.ts`, really used in `src/lib/ai.ts`), SM-2 scheduler client-side (`src/lib/scheduler.ts`), `sourcemap: true` with a "helps in production" comment, inline card-generator prompt, plus `console.log` of note data, an unused `any`, `TODO: move to backend` and localStorage as the database. Verified: build clean, `/` and the `.js.map` both 200 on `:5174`, key/prompt/ease table all present in the minified bundle. Seeded 3 notes / 7 cards / 39 reviews so Stats shows real numbers.

**T0 pass test — status**
- Tradequote through `:8000` ✔ (`Q-2612-0002`), full quote flow in a browser ✔.
- StudyForge on `:5174` ✔.
- “Vantage opens with both apps listed” ✔ — after merging L0 (`faeba5c`): the shell reads `/api/apps` from the core's SQLite store, both apps are listed, and Open on Tradequote opens `http://localhost:8000/` ("New quote"). The Core is badged online.
- App list is polled every 5s so apps added by the core appear without reloading the window.

**Integration notes after L0**
- Real core routes: `GET /api/health`, `GET|POST /api/apps` (`name`, `kind` = `web|desktop`, `root`, `url`), `GET /api/events`. The Vantage window serves the UI from its own asset server, so the client must call the absolute core origin `http://localhost:7710`, which the core's CORS guard allows for `wails://wails` and the dev origins.
- **No `DELETE /api/apps` yet.** Remove surfaces the core's 404 instead of hiding the card; a delete route belongs to L0. `DELETE` and `PATCH /api/apps/{id}` are being added on `lead/integration-fixes`.
- Open: `window.open` on http(s) origins, Wails `BrowserOpenURL` on `wails://`; the `wails dev` webview swallows `window.open`, so runtime is the fallback.

**P5, real run against our own app (not a throwaway page):** `browser-use` + `deepseek/deepseek-v4.1-flash` created a quote in Tradequote end to end — searched "seam tile", added the first result, set qty 50, pressed Create quote — and returned `Q-2612-0003` in 13 steps / 35 s. That is the attacker baseline for L1.

**macOS build notes for the lead (Linux unaffected):**
- Put the repo outside `~/Documents`. That folder is iCloud-synced; every Wails build inherits `com.apple.fileprovider.fpfs#P` and `codesign` refuses it with "resource fork, Finder information, or similar detritus not allowed". Wails v2 self-signs unconditionally on darwin with no opt-out flag. Moving to `~/Projects/Sentinel` fixed it.
- `make build`'s last line is broken on macOS: the binary is at `cmd/sentinel-vantage/build/bin/Sentinel Vantage.app/Contents/MacOS/sentinel-vantage`, not `build/bin/sentinel-vantage`, so the `cp` fails after a successful build. **Left unfixed deliberately** — the user asked me not to touch it.
- `make dev` / `make build` can wedge on a stale `build/bin/*.app`; `wails build -clean` recovers.

### Push protection — Dec 5

The first `git push` was rejected by GitHub: the invented key in StudyForge's `src/config.ts` matched the OpenAI push-protection rule. It is not a real key, but it was shaped exactly like one.

- Rewrote the branch with `git filter-branch` so the string never existed in any commit, then `git gc` to drop the blob, and pushed `teammate/apps-shell`.
- The value is now `sk-proj-studyforge-demo-key-4f8a2c9e` — still key-shaped for Dragnet, unmistakably fake to GitHub and to a reader.
- **The lead's `.githooks/pre-commit` did not catch it**: it only checks `SENTINEL_*KEY` assignments and values from `.env`. Worth widening to provider patterns (`sk-…`, `AKIA…`, `ghp_…`) so the next fake key is caught locally, not by GitHub.
