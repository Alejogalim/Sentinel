# Sentinel

Protect your web and desktop apps from being cloned by people and AI agents: find what you leak, catch agents mapping your app, mark every copy, prove you were first.

- Design: [`docs/superpowers/specs/2026-12-05-sentinel-design.md`](docs/superpowers/specs/2026-12-05-sentinel-design.md)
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

Commands: `make dev` (Tradequote + Perimeter :8000/:7701 + Nucleus :7700 + Vantage, Ctrl+C stops all),
`make build` (binaries in `bin/`; on macOS Vantage is `bin/Sentinel Vantage.app`), `make test`.

Headless: `sentinel-vantage core` serves the same API and UI on `:7710` with no
window (what `scripts/e2e.sh` talks to); `witness verify` and `maze verify` are
the other headless commands.
