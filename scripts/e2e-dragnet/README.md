# Dragnet + Apps end-to-end suite

Run from the repo root: `bash scripts/e2e-dragnet/run.sh [--api-only | --ui-only] [--keep]`.
Two passes (`api`, `ui`), each with fresh state in one mktemp dir. A fresh `sentinel-vantage` core runs on an ephemeral port with its own DB, vault, HOME and cache.
Fixtures are real git repos built at runtime; fixture web servers run on local ports; the fake terminal and the fake `claude` (`bin/claude`, driven by `agent-sim.mjs`) talk to the real MCP server.
Nothing touches `~/.local/share/sentinel`, the running stack, or `demo/`. The UI pass needs `SENTINEL_CHROMIUM` (or chromium on PATH) and `demo/attacker` `npm install`.
`--keep` leaves artifacts (core/servers/term logs, screenshots, agent argv) in the printed temp dir.
Shared helpers live in `lib.mjs`; the checks live in `api.mjs` and `ui.mjs`.
Agent stdout (summary table) goes to `<term.log>.out`.
