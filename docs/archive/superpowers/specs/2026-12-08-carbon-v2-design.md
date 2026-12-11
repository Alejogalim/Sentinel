# Carbon v2 — scan, plan, harden with your agent, prove it

Status: **proposal, awaiting user approval** (2026-12-08). Branch `lead/carbon-fix`.
Research with sources: `2026-12-08-carbon-research.md` (same folder).

## Why

Carbon today measures only Sentinel's own binaries (`./cmd/sentinel-perimeter`
with garble, Tradequote's `computeQuote` with javascript-obfuscator). It ignores
the selected app, offers two jargon buttons ("Measure JS bundle", "Run Go
measurement"), and shows a methodology table (plain / hardened / change / n)
that a normal user cannot read. Hardening a real project is never proposed or
applied.

The research changes what Carbon should promise:

- Anything shipped to a client is readable. LLMs undo single JS transforms with
  93% execution correctness (JsDeObsBench, CCS'25). webcrack/synchrony undo every
  javascript-obfuscator option, GoStringUngarbler reverses `garble -literals`, and
  asar/V8 bytecode/Node SEA/Hermes are packaging, not protection.
- The only durable control is **not shipping it**: keep logic, secrets and data
  on the server, and put auth and shape limits on the API. Obfuscation buys
  time and is honest only when its cost is measured next to it.
- Transformed programs break silently (DIFFER: 71% of debloated variants). A
  passing build proves almost nothing, so verification is the product.

So Carbon v2 answers one question for the selected app: **"What does a copier
get from what you ship, and what is the cheapest safe change that takes it
away?"**

## The flow

```mermaid
flowchart LR
  A[Scan] --> B[Exposure before]
  B --> C[Hardening plan]
  C --> D[Implement with your agent]
  D --> E[Verify: build, tests, smoke]
  E -->|pass| F[Exposure after + cost]
  E -->|fail| G[Revert that change, mark not verified]
```

1. **Scan** (one button). Sentinel's cloud agent (the configured AI provider,
   Sentinel Cloud by default, behind the same consent gate as Dragnet, Lineup
   and Tripwire) reads the app's folder. It builds a stack profile and a
   baseline, and writes a per-project plan using **only** techniques from the
   catalog below.
2. **Exposure before.** Sentinel builds the app on a throwaway copy and measures
   the shipped artifact. All of these numbers are deterministic, so no model is
   involved.
3. **Plan.** Ranked items, each showing what it protects, what it costs, what
   it can break, and how Sentinel will check it.
4. **Implement with your agent.** The existing handoff (Claude Code / Codex /
   opencode in a terminal plus the Sentinel MCP server) runs with a Carbon
   prompt. The agent works on a branch, makes one commit per item, and calls
   `verify_fix` after each.
5. **Verify** runs gates A–C (below). A failed item's commit is reverted and
   the item is reported as "not verified". Nothing earns a badge without a pass.
6. **Exposure after** comes from the same measurement on the hardened artifact
   and is shown next to its cost (size, build time).

## Technique catalog (`internal/carbon/catalog.go`)

The planner model may **select and tailor** these. It may not invent new ones.
Ids are shared by HTTP, MCP and the agent prompt, and follow the Fortify
convention (`C-` prefix). Strength is against an AI agent with a fixed budget,
taken from the research.

| Id | Technique | Stacks | Strength | Main breakage risk |
|---|---|---|---|---|
| `C-server-logic` | Move crown-jewel logic (pricing, scoring, licensing, gating) behind an API / server action | web, Electron, Tauri | High | latency, offline, new endpoint needs auth |
| `C-secrets` | Remove secrets and privileged keys from shipped code, then rotate them | all | High | env plumbing at build/runtime |
| `C-api-authz` | Object-level auth plus short-lived tokens on the endpoints the logic moved to | web, desktop | High vs replay | auth regressions |
| `C-api-shape` | Field selection, pagination caps, no bulk export endpoints | web | Med-High | feature loss |
| `C-rate-limit` | Per-account/per-IP business-flow limits (Perimeter can enforce) | web | Med-High vs bulk extraction | false positives |
| `C-sourcemaps` | No public source maps (off, or hidden and uploaded privately) | web, Electron | Med (high ROI) | worse stack traces |
| `C-js-strings` | Safe-profile javascript-obfuscator on **app chunks only** (stringArray, rotate/shuffle, base64, mangled names, `browser-no-eval`; no selfDefending/debugProtection/renameGlobals/renameProperties) | web, Electron renderer | Low-Med (buys time) | size +20–60%, startup +5–20% |
| `C-js-isolate` | Aggressive profile on one isolated crown-jewel module (own entry; RC4 strings, CFF, dead code) | web | Med | perf, hard to debug |
| `C-wasm` | Compile a crown-jewel algorithm to WASM (Rust), strip the name section | web | Med | toolchain, async init, size |
| `C-go-garble` | `garble -literals -tiny` release builds | Go | Low-Med | no plugins, no panic traces, AV flags |
| `C-rust-strip` | `strip`, LTO, `panic=abort` | Rust / Tauri | Low (hygiene) | no backtraces |
| `C-tauri-core` | Move IP from the Tauri frontend into Rust commands | Tauri | Med | IPC permissions |
| `C-electron-fuses` | Fuses plus ASAR integrity, signed builds; anti-tamper, not anti-read | Electron | Low (none on Linux) | launch/update failures |
| `C-dotnet-aot` | NativeAOT / trimming | .NET | Med-High | reflection, DI, serializers |
| `C-jvm-r8` | R8/ProGuard with keep rules | Java/Kotlin | Low | reflection, Jackson |
| `C-flutter-obf` | `--obfuscate --split-debug-info` (names only) | Flutter | Low | `runtimeType.toString` |
| `C-py-pyarmor` | PyArmor RFT (BCC only where supported) | Python | Low-Med | async/generators/introspection |

**Never recommended. Shown under "Why not X", one plain sentence each:**
minify-only, code splitting, CSS "protection", license headers, `debugProtection`,
`domainLock`, devtools/right-click blocking, base64/XOR "encryption" with the
key in the bundle, asar / V8 bytecode / Node SEA / Hermes as protection, and
client-side license checks.

Planner rules, all enforced in code and not only in the prompt:

- Every item cites evidence (`file:line` of the logic, the build script, the
  config). Items without evidence are dropped.
- Build and test commands come from the manifests (`package.json` scripts,
  Makefile, CI files). The model never invents them.
- At most 6 items, ordered by protection per unit of breakage. Server-side
  items come first when there is client-side crown-jewel logic.
- An item whose stack the profile does not have is dropped.

## Scan agent (`internal/carbon/scan.go`)

`ai.Client` has no tool calling, so the agent is a bounded JSON-schema loop.
Each turn the model answers `{action:"list"|"read"|"grep"|"plan", ...}`. Sentinel
executes the action read-only inside the app folder and sends back the redacted
result (`ai.Redact`, plus Dragnet's secret masking).

Bounds: at most 12 turns, 200 KB sent in total, 32 KB per file, skip
directories as in `protect.walkFiles`, and no files outside the folder. Every
file sent is recorded in the plan as `read[]`, and the UI shows "The agent read
these 14 files".

The loop starts from a deterministic context pack:

- `protect.Detect`, extended to cover go.mod, Cargo.toml, pyproject, *.csproj,
  pubspec, tauri.conf, and electron-builder config;
- the manifest build/test scripts;
- the file tree, depth 4;
- heuristic crown-jewel candidates: client code with pricing, license, score,
  plan or quote terms, money math, or long pure functions.

No provider, or a model that fails, gives the **template plan**: the catalog
filtered by the profile and by deterministic findings. The plan is marked
`origin:"template"` and the reason is given. The route never fails because of
the model.

## Measurement (`internal/carbon/measure.go`)

Both sides come from the **same commit**, built by the project's own build
command on a throwaway copy. Do not import Tripwire's helper (another agent
owns `internal/tripwire`). Instead, factor a small `internal/buildcopy` package
modelled on `tripwire/check.go`'s copy-and-build, and leave Tripwire's code
untouched.

- **Ground truth from the repo:**
  - sensitive identifiers, meaning names in the crown-jewel files the scan
    marked, at least 6 characters long;
  - business strings, meaning endpoints, error and plan texts, and SQL, at
    least 6 characters long;
  - anything a dependencies-only build already contains is subtracted, which
    is the existing Carbon method.
- **Exposure components (0–100, lower is better):**
  - *Names readable*: share of sensitive identifiers found in the artifact
    (bundle text, or `go tool nm` plus a strings scan for Go).
  - *Text readable*: share of business strings found.
  - *Logic shipped*: share of crown-jewel functions whose body ships in the
    client artifact. 0 when the logic moved server-side.
  - *Blueprint leaks*: public source maps, secrets in the artifact (Dragnet
    rules), and debug artifacts. Each is a yes/no with the file named.
- **Headline:** `exposure = round5(0.4·logic + 0.3·names + 0.3·text)`, shown as a
  band (Low <25, Moderate 25–60, High 60–85, Very high >85). Any blueprint leak
  forces a High floor. It is displayed as "A copier can read **X%** of your
  sensitive code", never as "% protected".
- **Deep test (optional, consent, Pro):** the existing reconstruction harness,
  generalised. For each pure crown-jewel JS/TS function, a model is given only
  the shipped artifact and must reproduce the function. Vectors come from
  running the original function in goja on generated inputs, and the existing
  sandbox (child process, RLIMIT_AS, hard kill) runs the answer. It is shown as
  "AI rebuilt it: 5/5 → 1/5 runs". When no function is pure, the test is
  skipped with the reason.
- **Cost:** artifact size delta and build-time delta, measured.

## Verification gates (`internal/carbon/verify.go`)

| Gate | What | Pass |
|---|---|---|
| A build | the project's build command on the hardened commit (copy) | exit 0, and no `.map` reachable in the output when `C-sourcemaps` is planned |
| B tests | the detected test command, run before and after | every baseline-passing test still passes (no tests: "no tests found", never "passed") |
| C smoke | Web: serve both builds and drive each in headless Chromium (chromedp, already a dependency) through the routes the scan found. Go server: start the binary, hit its health route and the routes found | zero new console errors / page errors / failed requests; same visible text per route after normalisation |
| D package | desktop packaging launch check | Electron/Tauri only; v1 marks it "not checked" with the reason |

`verify_fix` with a `C-*` id runs gates A–C for that item and stores the
verdict: `closed` | `still_open` | `broke_app` | `cannot_verify`. The agent prompt
tells it to revert the item's commit on `broke_app` and move on.

## HTTP (additive; shared contract, the teammate must be told)

```
POST /api/carbon/scan { appId, consent? }      -> plan            (409 no folder; cloud needs consent like Dragnet)
GET  /api/carbon/plan?appId=                  -> plan            (404 before the first scan)
POST /api/carbon/measure { appId }            -> measurement     (builds current HEAD on a copy; 409 no folder / no build command)
GET  /api/carbon/measurements?appId=          -> [ measurement ] oldest first
POST /api/carbon/verify { appId, ids? }       -> { items:[{id,verdict,gates[]}], measurement }
POST /api/dragnet/agent/launch                -> new exclusive scope hardeningIds: string[] (like protectionIds)

plan = { appId, profile, items:[{id,title,why,protects,strength,risk,evidence[{file,line}],
         files[],commands{build,test},status:"planned|applied|verified|broke_app|skipped"}],
         rejected:[{id,title,reason}], read[], origin:"ai"|"template", model?, aiError?, created }
measurement = { appId, commit, built:{command,seconds,bytes}, exposure, band,
                components:{names,text,logic}, leaks:[{kind,file}], deep?, created }
```

`GET /api/carbon/results` and `POST /api/carbon/run` (the lab benchmark on
Sentinel's own code) stay unchanged for the CLI and contract. The screen moves
them into a collapsed "Lab benchmark" disclosure.

Store: migration `carbon_plans(app_id PK, json, created)` and
`carbon_measurements(id, app_id, commit, json, created)`. Take the **next free
number at merge time**, because the Tripwire agent may add `0028` concurrently.

MCP: `get_fix_plan` gains an additive `hardening` array, `verify_fix` accepts
`C-*` ids, and no new tool is added. Agent prompt: `handoff.BuildHardeningPrompt`
in a **new file** `internal/handoff/hardening.go` (avoids colliding with
Tripwire's edits in `prompt.go`). It includes the profile, items with evidence
and catalog guidance, and these rules: branch `sentinel/carbon-<UTC>`, one
commit per item, never weaken auth/CSP, no `debugProtection`/`selfDefending`
in the safe profile, `verify_fix` after each item (at most 3 tries), and revert
on `broke_app`.

## UI (`screens/Carbon.tsx` rewritten; parts in `components/carbon/`)

The look is premium black and gold, built only from existing tokens. Ember is
reserved for attacks, so exposure uses gold intensity, not red. The screen
follows the app selector.

1. **Empty state:** "See what a copier gets from <app>." with one gold
   **Scan** button. A subline states what is sent and to whom (provider +
   model). The consent dialog is reused.
2. **Scanning:** live steps over SSE (`carbon.scan` events): stack detected →
   files read (count) → building → measuring → plan written. Real progress,
   no fake percentages.
3. **Plan:**
   - The headline gauge reads "A copier can read **72%** of your sensitive
     code — High", with three component bars (Logic shipped, Names, Text) and
     leak chips.
   - Below it, ranked item cards (title, plain why, "Stops: AI agents reading
     your bundle", strength pill, risk pill, evidence file links, expandable
     "What changes").
   - Each card has a checkbox.
   - A collapsed "Why not obfuscate everything?" lists the rejected techniques.
   - The footer holds **Implement with your agent** (agent picker,
     `sentinel.agentChoice`). For apps without a folder, "Copy plan".
4. **After:**
   - A before→after headline ("72% → 18%"), per-component deltas, and cost
     chips (+0.4 MB, +3 s build).
   - A **Verified** row: "Build ✓ · 48/48 tests · 6/6 routes, 0 new errors".
   - A "What this doesn't cover" note (server code, a determined human, a
     source leak) and a history sparkline.
5. **Lab benchmark** (collapsed): today's tables, unchanged data, plain
   captions.

## Non-goals (v1)

- Sentinel does not write hardening patches itself. The agent implements, and
  Sentinel plans, verifies and measures. A deterministic autofix for
  `C-sourcemaps` (Vite/Next config) can follow.
- No commercial obfuscators (Jscrambler, obfuscator.io Pro), because source
  would leave the machine.
- Gate D (packaged desktop launch) is reported as "not checked".
- No Vantage changes.
