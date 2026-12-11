<p align="center">
  <img src="cmd/sentinel-vantage/build/appicon.png" width="120" alt="Sentinel logo">
</p>

<h1 align="center">Sentinel</h1>

<p align="center">
  Sentinel helps you protect your web and desktop apps from being copied by people and AI agents.
</p>

<p align="center">
  <a href="https://github.com/Alejogalim/Sentinel/releases/latest"><img src="https://img.shields.io/github/v/release/Alejogalim/Sentinel" alt="Latest release"></a>
  <a href="https://github.com/Alejogalim/Sentinel/actions/workflows/ci.yml"><img src="https://github.com/Alejogalim/Sentinel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://www.youtube.com/watch?v=bzo-Sjh0EWk">
    <img src="https://img.youtube.com/vi/bzo-Sjh0EWk/maxresdefault.jpg" width="720" alt="Watch the Sentinel demo on YouTube">
  </a>
</p>

Sentinel is one desktop app (with a headless mode) that does three jobs: it finds what your app leaks
before a copier does, it watches the app while it runs, and it gathers the evidence when a copy appears.
Its attack simulation, **Vantage**, lets you test your own app the way a copier would.

## How it works

### Fortify: find what leaks and make copies costly

| Feature | What it does | Needs | Honest limit |
|---|---|---|---|
| **Dragnet** | Scans a project folder or a live URL for secrets, personal data and exposed files, and gives each finding a fix. | A folder or URL. No server. | Weakest on encoded or split secrets: 25 of 54 in the synthetic benchmark. |
| **Tripwire** | Plants canary values in your source and on the wire, and watches for them. | Your app's source tree, and Perimeter for per-session marks. | Catches a copy only if it keeps a canary. |
| **Carbon** | Builds your Go or JS artifact and measures how much identifying exposure survives in it. | Go toolchain. For JS, esbuild and an AI key (`SENTINEL_AI_KEY`). | A measure of exposure, not proof that the code is protected. |

### Live: watch and mislead traffic while the app runs

| Feature | What it does | Needs | Honest limit |
|---|---|---|---|
| **Perimeter** | A gateway in front of your app that logs requests, scores clients, marks sessions and raises alerts. | A running app behind it, on a server or in Docker. | Aimed at bulk taking of your data, not a web application firewall. |
| **Maze** | Decides what an agent sees: your true files, or decoys built from your canaries. | Tripwire canaries. Contact address via `SENTINEL_MAZE_CONTACT`. | Without canaries there are no decoys; nothing is faked by default. |

### Copies: find copies and prove the original is yours

| Feature | What it does | Needs | Honest limit |
|---|---|---|---|
| **Nightscope** | Searches public sources (GitHub, Brave, iTunes) for copies of your app and scores how similar they are. | A GitHub token and/or Brave key, entered in the app, and network access. The app starts its scheduler. | Public sources only. A 14-day local trial starts in the app; after that an Overclock licence is needed. |
| **Lineup** | Compares your app with a suspected clone in a browser and builds an evidence pack. | Chromium or Chrome, and the suspect's URL. | An evidence pack for a person to review, not a legal finding. |
| **Witness** | Timestamps a fingerprint of your app's files or a page, with an RFC 3161 token and a Rekor log entry. | Network access to a timestamp authority (default `freetsa.org`) and to Rekor. | Proves that content existed at a time, not who wrote it. Only hashes leave your machine. |

**Vantage** attacks your own app. Register a URL you control, run an authorised attack simulation, and
get findings with proof, exported as HTML, SARIF or a baseline. It only targets what you point it at.

## Screenshots

![Dragnet: exposure score and the fixes it found](docs/media/dragnet.webp)

![Live: Perimeter in front of a running app](docs/media/live-perimeter.webp)

![Copies: Lineup evidence for a suspected clone](docs/media/copies-lineup.webp)

![Copies: Witness proof for a recorded version](docs/media/copies-witness.webp)

## Install

Download from the [latest release](https://github.com/Alejogalim/Sentinel/releases/latest).
Verify your download with `SHA256SUMS.txt`:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing     # Linux
shasum -a 256 -c SHA256SUMS.txt --ignore-missing  # macOS
```

The builds are **not code-signed or notarised**, so your OS will warn you the first time you open them.
That is expected; the steps below get past the warning.

### Linux (x86-64)

Install the runtime libraries first:

- Debian and Ubuntu: `sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0`
- Arch: `sudo pacman -S gtk3 webkit2gtk-4.1`
- Fedora: `sudo dnf install gtk3 webkit2gtk4.1`

Then:

```sh
tar xzf Sentinel-linux-amd64.tar.gz
cd Sentinel-linux-amd64   # or the folder the archive creates
./sentinel-vantage
```

The archive contains `sentinel-vantage`, the `sentinel-nucleus` scheduler, and `INSTALL.txt`. Nightscope works out of the box.

### macOS (Apple silicon and Intel)

Unzip `Sentinel-macos-universal.zip` and move `Sentinel Vantage.app` to Applications. The first time:

- Right-click the app → **Open** → **Open**, or
- run `xattr -dr com.apple.quarantine "Sentinel Vantage.app"` in Terminal, then open it normally.

On recent macOS versions, if the right-click menu does not offer **Open**, press **Open Anyway** under
System Settings → Privacy & Security.

### Windows (x86-64)

- **Installer:** run `Sentinel-windows-amd64-installer.exe`. SmartScreen shows "Windows protected your PC":
  click **More info** → **Run anyway**.
- **Portable:** unzip `Sentinel-windows-amd64.zip` and run `sentinel-vantage.exe`. The same SmartScreen step applies.

The app uses the Microsoft Edge WebView2 runtime, which is already installed on most Windows 10 and 11 machines.

### Perimeter on a server

Perimeter is a single static binary with no CGO, for Linux x86-64 (`sentinel-perimeter-linux-amd64`)
and arm64 (`sentinel-perimeter-linux-arm64`).

```sh
chmod +x sentinel-perimeter-linux-amd64
./sentinel-perimeter-linux-amd64 serve -config perimeter.yaml
```

A minimal `perimeter.yaml`:

```yaml
listen: ":8000"                  # what clients connect to
upstream: "http://localhost:8080" # your app
```

The same settings can come from `PERIMETER_LISTEN` and `PERIMETER_UPSTREAM`. The admin API listens on
`127.0.0.1:7701` by default. If you move it off loopback, set `admin_token` and `admin_tls`.

For Docker, Live → Perimeter in the desktop app generates a bundle (Dockerfile, compose file, config and
admin certificate). Or run `sentinel-perimeter package -out ./perimeter-bundle -admin-host <host>` and then
`docker compose up -d` inside that folder.

## Build from source

You need Go 1.27 (see `go.mod`), Node 20 or newer, and the Wails CLI matching `go.mod` (v2.17.1):

```sh
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
```

Make sure `$(go env GOPATH)/bin` is on your `PATH`.

**Linux.** Install the build dependencies, then build with the `webkit2_41` tag (the Makefile sets it):

- Debian and Ubuntu: `sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev`
- Arch: `sudo pacman -S base-devel gtk3 webkit2gtk-4.1`
- Fedora: `sudo dnf install gcc pkgconf gtk3-devel webkit2gtk4.1-devel`

```sh
make build        # bin/sentinel-vantage, plus sentinel-nucleus and sentinel-perimeter
```

**macOS.** Install the command line tools with `xcode-select --install`, then run `make build`. The app
is written to `bin/Sentinel Vantage.app`.

**Windows.** The Makefile is Unix-only, so use PowerShell:

```powershell
cd cmd\sentinel-vantage
wails build              # build\bin\sentinel-vantage.exe
wails build -nsis        # optional installer; needs NSIS (makensis) on PATH
cd ..\..
$env:CGO_ENABLED = "0"
go build -o bin\ .\cmd\sentinel-nucleus .\cmd\sentinel-perimeter
```

Any platform: `make test` runs the Go test suite. `cp .env.example .env` is optional; the app runs without it.

## Quick start

1. **Add your app.** Press **+** in the app bar and give it a live URL, a source folder, or both.
2. **Scan it.** Open **Fortify → Dragnet** and press **Scan again**. Read the exposure score and the findings.
3. **Fix with your agent.** Press **Fix N with agent** and choose `claude`, `codex` or `opencode`. Nothing is
   written until you confirm. Agents can also use the MCP server (`sentinel-vantage mcp`, see [docs/mcp.md](docs/mcp.md)).
4. **Plant tripwires.** Open **Fortify → Tripwire** to plant canaries. Put Perimeter in front of the app
   (**Live**), so that a copy which takes marked data is recorded.
5. **Record a proof.** Open **Copies → Witness** and press **Record this version**. Only the hashes and the
   resulting proof leave your machine.

## Optional tools

Sentinel runs with none of these. Each one unlocks a specific feature.

| Tool | Used for |
|---|---|
| Git | Repository-aware checks in Dragnet, Maze and Nightscope (branches, ignore rules, cloning). |
| Go toolchain | Carbon builds of Go artifacts; Tripwire canary builds. |
| Node 20+ and `npx` | Dragnet verification; Carbon JS builds (with esbuild). |
| Chromium or Chrome | Lineup browser capture, Vantage browser checks, Carbon smoke tests. Set `SENTINEL_CHROMIUM` to pick one. |
| bubblewrap (`bwrap`), Linux | Sandboxed test runs in Carbon and Dragnet verification. |
| `claude`, `codex`, `opencode` | **Fix with agent** and agent handoff. Sentinel starts the agent in a terminal (`SENTINEL_TERMINAL` picks yours). |
| Docker | Running the Perimeter bundle. Sentinel does not call Docker itself. |
| AI model key (`SENTINEL_AI_KEY` in `.env`) | AI triage and Carbon JS. Off by default. |
| Network access | Witness (timestamp authority and Rekor) and Nightscope (GitHub, Brave, iTunes). |

## Results

These are the measured numbers in this repository. Each links to the file it comes from.

- **Dragnet recall, synthetic leak set** (seed 1, 2026-12-08; [`docs/results/dragnet/README.md`](docs/results/dragnet/README.md),
  [`latest.json`](docs/results/dragnet/latest.json)). 302 planted leaks across 31 providers and 88 rules, and 248 look-alike
  twins. Realistic tier: 248 of 248 found (recall 1.000), 0 false positives on the twins. Evasion tier: 25 of 54
  (0.463); reported without a floor. The 29 known misses are listed in `internal/leakbench/testdata/known_gaps.json`.
- **Vantage on its own lab** ([`docs/results/benchmark/README.md`](docs/results/benchmark/README.md), committed 2026-12-07).
  Recall 17 of 17 and precision 100% against a hand-written answer sheet for the deliberately vulnerable
  `demo/vantage-lab` target. The lab was built to be found, so this does not show performance on an unknown app.

## Documentation

- [Design](docs/design.md): intent, threat model and architecture.
- [Dragnet rules](docs/dragnet-rules.md): categories, severities and fixes.
- [Witness](docs/witness.md): what a proof does and does not show.
- [MCP](docs/mcp.md): letting agents read results and apply fixes.
- [Accessibility](docs/accessibility.md): the contrast, keyboard and motion pass.
- [Results](docs/results/): raw run output and the READMEs that explain it.
- [Archive](docs/archive/): planning and hackathon-era notes. Historical; not maintained.

## Credits and licence

Built for BUILD 4 ALL, December 2026, by @Alejogalim (lead) and @tablitogostoso (teammate).

All rights reserved. The source is visible for review; no licence to use, copy, modify or redistribute it is granted.
