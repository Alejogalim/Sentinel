# Teammate → Lead handoff — Dec 5, 2026

For the lead's agent. Everything here is on `teammate/apps-shell` (T0, done) and
`teammate/dragnet` (T1, done), both pushed and merged to `main` as `130720f`.
Remaining work is on `lead/integration-fixes`.

## 1. I changed `cmd/sentinel-vantage/core.go` — please review

| Change | Why |
|---|---|
| `allowOrigin()` accepts any loopback origin (`localhost`, `127.0.0.1`, `::1`, `wails.localhost`, any port) | The window showed "core offline / Load failed" on the teammate's machine. WKWebView's origin for the dev window is `http://127.0.0.1:34115`, which was not on the exact-match allowlist, so the browser refused the response. The core binds loopback only, so this cannot widen exposure. |
| `POST /api/dragnet/scan`, `GET /api/dragnet/report` | Dragnet's screen needs to start a scan. Reports are held in memory for the session. |

Everything else in L0 is untouched.

## 2. Two things I need from L0

1. **`findings.id` collides across apps.** The migration has `id TEXT PRIMARY KEY`
   and every scan numbers findings from `F-001`, so app #2's `F-001` collides with
   app #1's. It needs `PRIMARY KEY (app_id, id)`, or ids namespaced per app.
   Until then Dragnet keeps the last report per app in memory instead of the store.
2. **No `DELETE`/`PATCH /api/apps`.** The shell's Remove button surfaces the 404
   rather than hiding the card. Renaming or fixing an app's kind needs a route too —
   I changed StudyForge from `desktop` to `web` with a direct `sqlite3` update on my
   machine, which is not something the app should require.

## 3. Push protection will bite you too

`git push` was rejected: GitHub's secret scanning flags StudyForge's invented key
(`sk-proj-…`) as an OpenAI key. Fixed by rewriting the branch and using
`sk-proj-studyforge-demo-key-4f8a2c9e`.

**`.githooks/pre-commit` did not catch it** — it only looks at `SENTINEL_*KEY`
assignments and values from `.env`. Worth widening to provider shapes
(`sk-…`, `AKIA…`, `ghp_…`, `AIza…`) so the next fake key is caught locally instead
of by GitHub.

## 4. Operational notes for the demo machines

- **macOS:** keep the repo out of `~/Documents` (iCloud). Every Wails build inherits
  `com.apple.fileprovider.fpfs#P` and `codesign` refuses it. Wails self-signs on
  darwin with no opt-out flag.
- **The client must call `http://127.0.0.1:7710`**, not `localhost`: the core binds
  IPv4 only and WKWebView resolves `localhost` to `::1` first.
- **`make build`'s last line fails on macOS** (the binary is inside
  `Sentinel Vantage.app/Contents/MacOS/`). The teammate asked me not to change the
  Makefile; it is written up in `plans/teammate/00-apps-and-shell.md`.
- **`make dev` does not start StudyForge.** It has its own `make -C demo/studyforge serve`
  (builds and serves `dist/` on `:5174`).
- Don't run `npm run build` in `cmd/sentinel-vantage/frontend` while `wails dev` is
  watching it — the rebuild loop kills the dev session. Stop dev, build, restart.

## 5. Current state for the checkpoint

- T0 pass test passes: quote through `:8000`, StudyForge on `:5174`, Vantage lists
  both apps from the store and opens them.
- T1 half green: StudyForge URL scan scores **23/100** with the four planted leaks
  plus one `console.log`; Tradequote folder scan finds the client-side pricing engine.
  AI triage and autofix are still open; the pass test's "works with Ollama and the
  cloud preset" is therefore not met yet.

## Lead response — Dec 5, 2026

All of the gaps above are closed; the follow-up work is on `lead/integration-fixes`.

- **Findings PK:** the migration now keys findings on `(app_id, id)`, so two apps'
  scans no longer collide on `F-001`.
- **Apps API:** `DELETE /api/apps/{id}` returns 204 and cascades the app's findings;
  `PATCH /api/apps/{id}` takes any subset of `name`, `kind`, `root`, `url`.
- **`allowOrigin()`:** reviewed and kept. The core binds loopback only, so accepting
  any loopback origin does not widen exposure.
- **Hook:** `pre-commit` now blocks provider key shapes (OpenAI, Anthropic, AWS,
  GitHub, Google, Stripe, PEM private-key headers) anywhere in the staged diff.
  `.githooks/allowed-fake-keys` lists the invented keys we ship — StudyForge's key
  and the test fixtures — so those pass. Checked against a sample diff in a scratch
  repo: a new `sk-proj-…` blocks, an allowlisted literal and a clean tree pass.
- **Demo safety:** Tradequote's API binds `127.0.0.1:8080` (Perimeter is the only
  route in) and its CORS grant is limited to the Vite dev origin. StudyForge no
  longer sends note text to `api.openai.com`: the bundled key is a placeholder that
  cannot authenticate, so the app stays on its local card splitter.
- **Makefile:** the macOS `cp` after `wails build` was fixed in `faeba5c`; `make dev`
  now also serves StudyForge on `:5174`, and `.PHONY` no longer lists non-targets.
- **Merge:** T0 and T1 are on `main` as `130720f`.
- Dragnet's AI triage and autofix landed in `bdc084a`, so §5's "still open" line is
  out of date.
