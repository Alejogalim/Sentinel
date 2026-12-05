# T1 — Dragnet (exposure scan)

**Owner:** Teammate · **When:** Day 1, 11:00–16:00 · **Branch:** `teammate/dragnet` · **Depends on:** L0 (`internal/ai`), T0 · **Feeds:** Witness (auto-snapshot after scan)

## Why it matters
The first thing a user sees, and useful on its own: it fixes real leaks today, before any copier shows up.

## Steps
- [ ] **URL mode:** fetch HTML, collect JS/CSS assets, fetch `*.map` files when referenced or guessable.
- [ ] **Folder mode:** walk the repo (respect `.gitignore`), detect the stack (`package.json` / `go.mod`).
- [ ] **Rule scanners (no AI):** secret patterns + entropy, source maps present, debug leftovers, endpoint list from bundles (`fetch(`/axios URLs).
- [ ] **AI triage:** split the bundle by function; ask the model (output = the Finding contract in WORKFLOW) to flag business logic and prompts shipped to the client and suggest fixes. Run `ai.Redact` first; in cloud mode show the consent preview with the exact redacted chunks.
- [ ] **Fixes:** patch for autofixable items (remove sourcemap flag, move key to env + server stub, move a function behind an API route). Advanced = diff view; simple = "Apply on new branch" (folder mode).
- [ ] **Screen:** "copyability" score 0–100, findings grouped by severity, each with *why* and *fix*.

## Pass test
StudyForge URL scan finds the 4 planted leaks (key, scheduler, sourcemap, prompt) and invents nothing; Tradequote folder scan finds the client-side pricing engine. Works with Ollama and with the cloud preset.

## Demo moment
Simple mode: paste StudyForge's link → score drops to 23/100 → "API key exposed in config.ts — move it to the server" → one click.

## Hints
- Rule scanners first: they're fast and reliable, so the screen works before the AI part.
- Keep each AI request small (one function per chunk); large chunks make the model invent findings.

## Notes
