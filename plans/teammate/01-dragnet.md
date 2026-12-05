# T1 — Dragnet (exposure scan)

**Owner:** Teammate · **When:** Day 1, 11:00–16:00 · **Branch:** `teammate/dragnet` · **Depends on:** L0 (`internal/ai`), T0 · **Feeds:** Witness (auto-snapshot after scan)

## Why it matters
The first thing a user sees, and useful on its own: it fixes real leaks today, before any copier shows up.

## Steps
- [x] **URL mode:** fetch HTML, collect JS/CSS assets, fetch `*.map` files when referenced or guessable.
- [x] **Folder mode:** walk the repo (respect `.gitignore`), detect the stack (`package.json` / `go.mod`).
- [x] **Rule scanners (no AI):** secret patterns + entropy, source maps present, debug leftovers, endpoint list from bundles (`fetch(`/axios URLs).
- [ ] **AI triage:** split the bundle by function; ask the model (output = the Finding contract in WORKFLOW) to flag business logic and prompts shipped to the client and suggest fixes. Run `ai.Redact` first; in cloud mode show the consent preview with the exact redacted chunks.
- [ ] **Fixes:** patch for autofixable items (remove sourcemap flag, move key to env + server stub, move a function behind an API route). Advanced = diff view; simple = "Apply on new branch" (folder mode).
- [x] **Screen:** "copyability" score 0–100, findings grouped by severity, each with *why* and *fix*.

## Pass test
StudyForge URL scan finds the 4 planted leaks (key, scheduler, sourcemap, prompt) and invents nothing; Tradequote folder scan finds the client-side pricing engine. Works with Ollama and with the cloud preset.

## Demo moment
Simple mode: paste StudyForge's link → score drops to 23/100 → "API key exposed in config.ts — move it to the server" → one click.

## Hints
- Rule scanners first: they're fast and reliable, so the screen works before the AI part.
- Keep each AI request small (one function per chunk); large chunks make the model invent findings.

## Notes

## Notes

### Dec 5 — rules, API and screen (pass test half-green)

Built and verified tonight, in the order the hints suggest (rules first, so the screen works before AI):

- `internal/dragnet`: `ScanURL` (page → same-host scripts → sourcemap referenced or guessed and confirmed by fetching it) and `ScanFolder` (walks the tree, honours `.gitignore`, skips `.git`, `node_modules`, `vendor`, detects the stack from `go.mod`/`package.json`).
- Rules: credential patterns (OpenAI/AWS/GitHub/Google/Stripe/private key/generic credential assignment), embedded prompts, sourcemap pointers, debug leftovers, endpoint maps, and the structural "this belongs on the server" signals (pricing maths, SM-2 scheduling).
- Evidence goes through `ai.Redact`, so it is safe to render and safe to send to a model later.
- Score: 100 − (critical 26, high 16, medium 8, low 3). Repeated classes collapse, so five copies of one pricing engine read as one finding.
- **Measured:** StudyForge URL = **23/100**, 5 findings (secret, scheduler, prompt, sourcemap, console.log) — matches the demo's "drops to 23/100". Tradequote folder finds the client-side pricing engine.
- `POST /api/dragnet/scan` + `GET /api/dragnet/report` in the core, and the Dragnet screen (app picker, copyability, one card per finding with why/fix). Verified through the UI, not just tests.
- Tests in `internal/dragnet/scan_test.go` skip when the demo apps are down.

### Open

- **AI triage not built yet.** The pass test's "works with Ollama and with the cloud preset" is still unmet; today's detection is rule-only. That is also what will catch logic the heuristics miss.
- **Fixes/autofix not built.** The demo moment ("one click") needs it.
- **Findings are in memory, not the store.** `findings.id` is the primary key globally and every scan numbers from `F-001`, so two apps collide. Needs `(app_id, id)`; the lead owns the migration.
