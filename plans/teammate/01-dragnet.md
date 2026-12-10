# T1 — Dragnet (exposure scan)

**Owner:** Teammate · **When:** Day 1, 11:00–16:00 · **Branch:** `teammate/dragnet` · **Depends on:** L0 (`internal/ai`), T0 · **Feeds:** Witness (auto-snapshot after scan)

## Why it matters
The first thing a user sees, and useful on its own: it fixes real leaks today, before any copier shows up.

## Steps
- [x] **URL mode:** fetch HTML, collect JS/CSS assets, fetch `*.map` files when referenced or guessable.
- [x] **Folder mode:** walk the repo (respect `.gitignore`), detect the stack (`package.json` / `go.mod`).
- [x] **Rule scanners (no AI):** secret patterns + entropy, source maps present, debug leftovers, endpoint list from bundles (`fetch(`/axios URLs).
- [x] **AI triage:** split the bundle by function; ask the model (output = the Finding contract in WORKFLOW) to flag business logic and prompts shipped to the client and suggest fixes. Run `ai.Redact` first; in cloud mode show the consent preview with the exact redacted chunks.
- [x] **Fixes:** patch for autofixable items (remove sourcemap flag, move key to env + server stub, move a function behind an API route). Advanced = diff view; simple = "Apply on new branch" (folder mode).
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

### Dec 5, late — T1 pass test complete

**StudyForge URL scan: 23/100**, finds the secret, the client-side scheduler, the leaked prompt and the sourcemap, plus one honest `console.log`. Nothing invented.

**Tradequote folder scan**: finds the client-side pricing engine and its endpoint map.

**Both providers verified end to end**, not just unit-tested:
- **Cloud (CommandCode / deepseek-v4.1-flash):** 18 s for a folder scan with triage. One extra finding beyond the rules: a second prompt fragment in `src/lib/prompts.ts`, quoted verbatim.
- **Ollama (qwen2.5:3b, CPU):** ~100 s for the same scan. Its one extra finding was real code (`resetEverything()` in `db.ts`), so the "invented nothing" rule held.

**Autofix verified on the real app, not just in tests:** the key fix rewrote `src/config.ts` to `process.env.OPENAI_API_KEY`, created `.env.example` with an empty value, and a re-scan dropped that finding. The source was then restored with `git checkout` so the demo's leak stays. Build output (`dist/`) and URL scans never advertise autofix — the next build would restore the leak.

**Ollama setup for whoever repeats this:** `Ollama.app` from ollama.com, `ollama serve`, `ollama pull qwen2.5:3b` (1.9 GB), then start the core with `SENTINEL_AI_PROVIDER=ollama SENTINEL_AI_MODEL=qwen2.5:3b`. Cloud needs `SENTINEL_AI_KEY` in the environment and `{"ai":true,"consent":true}` on the scan request.

### Honest limits

- Triage skips **minified** assets: a bundle is one enormous line, which makes a bad model prompt. On URL scans only the page HTML is triaged today, so an AI finding from StudyForge's URL scan is unlikely; the folder scan is where triage earns its keep. Splitting a minified bundle by statement is the next improvement.
- The `sourcemap` autofix flips the Vite flag only. The committed `dist/*.js.map` and its `sourceMappingURL` comment are build output, so the finding clears on the next build rather than on apply.
- Findings are still in memory (see T0 notes): `findings.id` needs to become `(app_id, id)` before they can be stored.

### Dec 5, final — every step exercised, two deliberate cuts

Everything below was run against the demo apps, not just unit-tested.

- **URL scan** collects the page, same-host scripts, source maps and stylesheets (one level of `@import`). URL findings offer **Copy fix**, because a link has no files to patch.
- **Folder scan** is source-only: `dist/`, `build/`, `out/`, `.next/`, `coverage/` are skipped. Counting build output duplicated every finding, scored 0/100, and offered fixes the next build would undo. Source view: **17/100, 7 findings**.
- **Entropy** is live and quiet: candidate literals 20–120 chars, ≥2 character classes, ≥4.2 bits/char, admitted only with a credential anchor or digits+symbols, with URL/path/hash/UUID/base64/identifier/colour suppressions. Proven zero hits in StudyForge's 246 KB bundle and Tradequote's dist + lockfile.
- **AI triage** now splits a minified bundle on statement boundaries, so URL scans triage the bundle too (capped at 4 chunks). Cloud URL scan: **23/100, 5 findings, "4 chunk(s), 1 value(s) redacted"** — unchanged from rules-only.
- **Consent** shows the exact redacted chunks over `POST /api/dragnet/consent`, with no model call. The secret's own file is included so the preview shows a real `[API_KEY_1]` instead of claiming redaction works. Local (Ollama) skips the dialog: verified in the UI — no dialog, status "Scanning … with AI triage".
- **Fixes** cover sourcemap flag, credential → env, whole-line `console.log`, with unified diffs. **Apply on a new branch** (`sentinel/fix-<kind>-<time>`) is verified end to end through the UI: 17/100 → apply → branch reported → **re-scan 43/100**. The branch is deleted again if the patch fails, and a dirty tree is refused.
- **Screen**: score in Unbounded, findings grouped under CRITICAL / HIGH / MEDIUM / LOW headers with counts, evidence, why, fix, and the fix actions.

**Cuts, deliberately:**
1. **"Move a function behind an API route"** is not implemented. It rewrites a user's architecture (new endpoint, client call, error handling, tests) and a wrong patch breaks a working app silently. My recommendation is to keep the instruction as guidance instead of an automatic edit.
2. **Findings persistence** is still blocked on `findings.id` being global (`F-001` collides across apps). Reports are in memory per app until the lead changes the key to `(app_id, id)`.

### Dec 6 — integration: the folder scan had regressed to counting `dist/`

The merge that brought T2–T6 onto `lead/integrate` lost two pieces of the folder
scan while resolving `internal/dragnet/scan.go`: `shouldSkipDir` no longer skipped
`dist/`, `build/`, `out/`, `coverage/`, `.next/`, `.nuxt/`, `.output`, and the walk
no longer called `configFindings`. StudyForge's source scan went from **17/100, 7
findings** to **0/100, 10 findings** — the same secret, prompt and `console.log`
counted once in `src/` and again in `dist/`, which is exactly the double-count this
note says was removed. Restored: source scans are source-only again, and the
`vite.config.ts` `sourcemap: true` finding is back as the fix target.

Measured after the fix, same tree, on all three heads:

| Scan | `lead/integrate` | `main` | `origin/teammate/vouch` |
|---|---|---|---|
| StudyForge URL (`:5174`) | 23/100, 5 findings | 23/100, 5 | 23/100, 5 |
| StudyForge folder | 17/100, 7 findings | 33/100, 6 (no dist skip, no config rule) | 17/100, 7 |
| Tradequote folder | 60/100, 4 findings | 60/100, 4 | 60/100, 4 |

The URL scan — the number the demo moment shows — is 23/100 on every head, so the
"drops to 23/100" line stands. No extra findings were real new detections: the 10
were per-build-output duplicates, and the fix is dedupe at the walk, not hiding.

## Notes

### Dec 10 — open/close motion and action-row alignment

- Finding evidence rows, the structural group and the dismissed list use the
  shared `Collapse`, so they glide both ways instead of snapping shut.
- The finding actions menu and `NextStep`'s agent picker mount through
  `AnimatePresence` (fade/rise/scale, ~120–140 ms, reduced-motion fade only).
- `FixDialog`, `AgentFixDialog` and `DismissFindingDialog` are keyed by finding
  and cleared on close, so React remounted them before `Dialog`'s 280 ms exit.
  They now take `open`/`onClosed`; the finding is cleared after the exit.
- The apply row in `ProtectionsPanel` aligns its buttons from the top: the
  AgentLaunch column includes the "Show the prompt" link, so `items-center`
  dropped the neighbouring button by about 10 px. Tripwire's step-3 row had the
  same fix. Measured: both buttons top at the same pixel, 40 px tall.

### Dec 10 — selection checkboxes

`accent-gold` on a native checkbox let WebKit paint its own grey rounded square
and clamp the gold to olive with a white tick (1.9:1). `components/ui/checkbox.tsx`
now paints the box on the real input: 16px, 2px radius, a 1px `--color-seam-lit`
(#75694E, 3.52:1) boundary, and when checked a gold border, 12% gold wash and a
gold tick (7.2:1). Hover brightens an unchecked border to ash-dim; focus keeps
the gold ring; disabled is 40% opacity. Used in ProtectionsPanel (items and the
branch option), Carbon's PlanItemCard and Lineup's "Also ask the AI judge".
The other native checkboxes are unchanged for now.

Also removed Nightscope's `ok` run badge: the Last sweep header only shows a
badge for `never`, `error`, `partial` or another non-ok status.
Follow-up: `peer-disabled:opacity-40` on the tick overrode its base `opacity-0`,
so a disabled *unchecked* box still showed a faint check (the AI judge with no
provider). The disabled rule now dims the tick's colour instead, and the box is
empty until checked.
