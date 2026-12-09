# Sentinel

Protect your web and desktop apps from being cloned by people and AI agents: find what you leak, catch agents mapping your app, mark every copy, prove you were first.

Two features in one app: **Sentinel** defends (Dragnet, Perimeter, Tripwire, Maze, Witness,
Lineup, Nightscope, Carbon) and **Vantage** attacks — an authorized attack simulation that maps
an app, proves what it finds, and patches what a source folder can take.

- Design: [`docs/superpowers/specs/2026-12-05-sentinel-design.md`](docs/superpowers/specs/2026-12-05-sentinel-design.md)
- Vantage: [`plans/lead/06-vantage.md`](plans/lead/06-vantage.md) · measured runs: [`docs/results/vantage/`](docs/results/vantage/)
- How we work: [`WORKFLOW.md`](WORKFLOW.md)
- Task files: [`plans/lead/`](plans/lead/), [`plans/teammate/`](plans/teammate/)

Built for BUILD 4 ALL (Dec 5–12, 2026).

## Setup

Both OS: Go ≥ 1.26 (1.27 if you'll use garble), Node ≥ 20, and the Wails CLI:
`go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1` — make sure `$(go env GOPATH)/bin` is on your `PATH`.
Then `cp .env.example .env` and put your own key in `.env` (never in `.env.example`).

macOS: `xcode-select --install`.

Linux: gtk3, webkit2gtk-4.1, gcc, pkg-config (Arch: `sudo pacman -S gtk3 webkit2gtk-4.1 base-devel`).
`wails doctor` may say libwebkit is missing on 4.1-only distros; the Makefile's `webkit2_41` tag handles it.

### Try the attack demo

```sh
make vantage-lab      # intentionally vulnerable target on :8091 (loopback only)
sentinel-vantage core # or the desktop app; then open Vantage → Attack simulation
```

Add `http://127.0.0.1:8091` with the folder `demo/vantage-lab` as one app, run **standard**,
then **Deep attack**, then **Controlled writes**. The lab is ours, disposable, and never
listens off this machine.

Commands: `make dev` (Tradequote + Perimeter :8000/:7701 + Nucleus :7700 + Vantage, Ctrl+C stops all),
`make build` (binaries in `bin/`; on macOS Vantage is `bin/Sentinel Vantage.app`), `make test`,
`make dist` (a zip with the app and its scheduler for an external user).

### Nightscope without environment variables

Nightscope is configured inside the app. Open **Nightscope → Where Nightscope looks**, add a
GitHub token or an optional Brave key in the source card, and start the 14-day trial. Tokens are
written to a `0600` file beside the SQLite store and are never returned by the API. The desktop app
starts its sibling `sentinel-nucleus` automatically and stops it on exit; only a headless `core`
deployment needs the old `SENTINEL_GITHUB_TOKEN` / `SENTINEL_BRAVE_KEY` environment fallback.
`SENTINEL_NUCLEUS_URL` points at a remote scheduler and disables the local autostart.
The `make dist` zip is ad-hoc signed, not notarized: on macOS, right-click → **Open** the first
time. A notarized installer is still a release task.

Headless: `sentinel-vantage core` serves the same API and UI on `:7710` with no
window (what `scripts/e2e.sh` talks to); `witness verify` and `maze verify` are
the other headless commands.
