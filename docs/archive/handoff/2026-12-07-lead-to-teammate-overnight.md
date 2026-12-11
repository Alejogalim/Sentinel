# Lead → Teammate handoff — Dec 7, 2026

For the teammate's agent. Everything here is on `overnight/base`, which already contains
`lead/red-team` up to `3635693`. Nothing is merged to `main` or `lead/red-team` yet. Every
change below is covered by tests, and `go test ./...` is green with no failures.

## 1. Contracts you own that changed (please review)

| Feature | Change | Why |
|---|---|---|
| Vouch | Enrolment is invite-only: `TRADEQUOTE_VOUCH_INVITES` (comma list, read per request; empty = closed). The Makefile's `dev`/`api` default it to `demo`. | Anyone could enrol a passkey under any name. |
| Vouch | An enrolled name answers 409 unless the request carries a valid `snt_vouch` cookie for that same name. | Name takeover. |
| Vouch | Perimeter accepts only an Ed25519 signature over `vch1.<payload>` (the bare-payload signature is refused). | Second signing input widened what verifies. |
| Vouch | Each verified token session may export `vouch_exports_per_token` times (default 2) per 15 min, then 429 and signal `vouch_quota`. | One token pulled the whole catalogue, repeatedly. |
| Overclock | `POST /api/lineup/run` and `POST /api/nightscope/run` answer `402 {error, feature, plan}` without an unlocking licence; the CLIs exit 3. | `Allowed()` was display-only. |
| Overclock | Nucleus `POST /license` needs `Authorization: Bearer $NUCLEUS_ADMIN_TOKEN` (503 unset, 401 wrong, constant-time compare). | Any loopback process could mint a licence. |
| Maze | Perimeter with no `maze_bundle` serves the newest bundle in the Maze dir that verifies (`PERIMETER_APP` picks the app), else honest notices only. `StubBundle()` is tests-only. | A fresh install served a hard-coded, unsigned "tradequote" stub. |
| Maze | A draft with no Tripwire canaries has no decoys (no placeholders). `SENTINEL_MAZE_CONTACT` sets the honest-file contact; lint warns `placeholder-contact` (warn only). | Placeholder canaries and `owner@example.com` reached served content. |
| Maze stats | `GET /api/maze/stats` adds `agentSessions`, `humanSessions`, `absorbedRequests`, `tarpitSeconds`. The three old fields keep their values. | The old names count sessions, not requests. |

## 2. One thing you need before recording

Lineup and Nightscope now need an Overclock licence. The embedded public key's private half
is not on the lead's machine (only `~/.config/sentinel/license.key.unused-rotated` is), so
whoever holds the current signing key must issue the demo licence (Nucleus with
`NUCLEUS_ADMIN_TOKEN` set, or `overclock.Issue`), then `POST /api/license {token}`.

## 3. New things you can use

- `sentinel-vantage mcp`: Sentinel over MCP (stdio). See `docs/mcp.md`.
- `scripts/mcp-demo.sh`: offline end-to-end run on temp copies of StudyForge and Tradequote.
- The full night, with numbers: `.plans/99-morning-report.md`.
