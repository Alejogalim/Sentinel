# L11 — Carbon v2 (scan → plan → harden with your agent → verify → measure)

**Owner:** Lead · **Branch:** `lead/carbon-fix` (worktree `../Sentinel-carbon`) · **Spec:** [`2026-12-08-carbon-v2-design.md`](../../docs/superpowers/specs/2026-12-08-carbon-v2-design.md) · **Research:** [`2026-12-08-carbon-research.md`](../../docs/superpowers/specs/2026-12-08-carbon-research.md)

Tripwire is being reworked in parallel by another agent. Do not edit `internal/tripwire/*`, `demo/tradequote/*`, or `internal/handoff/prompt.go`. Add new files instead.

## Steps

The slices are ordered by dependency. Slices 1–3 are backend and can run in parallel once slice 0 lands.

- [ ] **0 Contract**: catalog ids and the `plan` and `measurement` types in `internal/carbon/types.go` + `catalog.go`; the store migration (next free number) + `store` accessors; the WORKFLOW.md routes (tell the teammate).
- [ ] **1 Detect + scan agent**:
  - extend `protect.Detect` (or a `carbon.Profile` wrapper) to cover Go, Rust, Python, .NET, Flutter, Electron and Tauri, plus build and test commands from the manifests;
  - context pack + crown-jewel heuristics;
  - bounded JSON-schema loop (list/read/grep/plan, 12 turns, 200 KB, redaction);
  - catalog validation (evidence required, profile match, at most 6 items);
  - template fallback;
  - `POST /api/carbon/scan`, `GET /api/carbon/plan`, `carbon.scan` SSE steps.
- [ ] **2 Measure**:
  - `internal/buildcopy` (copy + project build + timeout);
  - ground truth (crown-jewel identifiers and strings minus the deps baseline);
  - artifact scan (JS bundle text; Go `nm` + strings);
  - leaks (maps, Dragnet secrets);
  - exposure + band;
  - `POST /api/carbon/measure`, `GET /api/carbon/measurements`.
- [ ] **3 Verify**:
  - gates A (build), B (baseline-vs-after tests) and C (chromedp smoke for web, run + routes for a Go server);
  - `verify_fix` for `C-*`;
  - `POST /api/carbon/verify`.
- [ ] **4 Agent handoff**:
  - `handoff.BuildHardeningPrompt` (new file `hardening.go`);
  - the `hardeningIds` scope on `/api/dragnet/agent/launch`;
  - `get_fix_plan.hardening`;
  - a dryRun prompt test.
- [ ] **5 UI**:
  - Carbon screen rewrite (empty → scanning → plan → after, lab benchmark collapsed);
  - `lib/api.ts` types and calls;
  - premium pass with the frontend skills;
  - keyboard and contrast check in the real app.
- [ ] **6 Deep test (optional, Pro)**: generalise `jsharness` to pure crown-jewel functions found by the scan (goja vectors from the original function).
- [ ] **7 Dogfood**: run the full loop on Tradequote and StudyForge, record real numbers in `docs/results/carbon/`, update `docs/results.md`.

## Pass test

1. On **Tradequote** (folder app), Scan produces an AI plan whose first item is `C-server-logic` for the client-side pricing and which cites `file:line` evidence.
2. Exposure before is measured from a real build.
3. Implement with your agent (Claude Code) applies at least 3 items on a `sentinel/carbon-*` branch.
4. Verify passes gates A–C with the Tradequote quote flow working.
5. Exposure after is lower, with the cost shown.
6. On **StudyForge** the same loop flags its leaks: source maps and secrets.
7. A deliberately breaking change (selfDefending + re-minify) is caught as `broke_app` and reverted.
8. Every number on screen comes from a stored run. `go test ./internal/carbon/... ./internal/handoff/... ./cmd/sentinel-vantage/...` is green, and `tsc` is clean.

## Notes

### Dec 8 — planning
- Four DeepSeek research passes are saved in the research file. The key outcome: Carbon stops selling obfuscation as protection. The headline is "what a copier can read from what you ship", the strongest items are server-side ones, and verification gates every item.
- Waiting for user approval of the spec's open decisions before any code.

### Dec 8 — wire
- `internal/carbon/job.go`: one in-memory job per app (`Start`/`Get`, `ErrJobRunning`); a second start while one runs is a 409 carrying the running job, and the newest job stays readable after it finishes.
- `cmd/sentinel-vantage/carbon_v2.go`: the scan, measure and verify routes start jobs and answer 202, the four GETs poll them, and the plan follows the verdicts (`closed→verified`, `broke_app→broke_app`, `still_open→still_open`, `cannot_verify` keeps its status). Provider and consent are Tripwire's predicate; without consent the scan runs on templates with `aiError` set.
- `internal/handoff/hardening.go` (`BuildHardeningPrompt`) and the fifth exclusive launch scope `hardeningIds`: 409 with no stored plan, 404 for an id that is not in it, dryRun answers the prompt. WORKFLOW's Carbon block and launch line carry the routes.
- MCP: `get_fix_plan` gains an additive `hardening` array (Carbon's plan items, `[]` before the first scan) and `verify_fix` accepts `C-*` ids, mapping `broke_app` to `still_open` with a `BROKE THE APP:` detail so the prompt's revert rule fires.
- Scan/Measure/Verify are coded against the contract signatures; their owners' files are still landing, so the package tests wait for `scan.go`, `measure.go`, `verify.go` and `persist.go`.
