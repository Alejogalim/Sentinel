# Dragnet: exposure model, coverage and closure (research synthesis)

Four read-only research passes (score model, threat model of copying, coverage/ground truth, remediation),
2026-12-08. Nothing here was run; figures marked [INFERENCE] are unverified. The goal is a number that means
something true and that, once every closable issue is fixed, falls to (almost) zero, while staying honest
about what can never be hidden. AGENTS.md rules apply: no "uncloneable", every UI number from a real run.

## Findings

1. **The score is a count of rule hits, not exposure.** `Score` (finding.go) is `100 - sum(penalty)`.
   `Score([]) = 100` becomes copyability 0 and the UI says "Locked down" (score.ts, ScoreHero.tsx). A single
   critical secret reads "Hard to copy". Tradequote HEAD (pricing logic) reads copyability 19, "Locked down".
2. **Permanent floor.** A client API layer must name its routes, so `endpoint_map` can never be closed.
3. **Dismissal deletes findings and raises the score** (anyone can dismiss to a clean number). Five copies of
   the formula exist (scan.go finish, dismiss.go, store/history.go, core.go, posture) with different weights.
4. **"Closed" is not "fixed".** Verification is fingerprint absence on a source rescan. The scan skips
   dist/build/out, so a source-only fix verifies `closed` while the built bundle still carries the key, prompt
   and a .map. Secrets are never "closed" without rotation; history keeps them. The generated LLM proxy is open
   (no auth, no rate limit). `suggestSecretEnv` can write `process.env.X` into client code (undefined in Vite).
5. **No false-negative measurement.** Only precision is tested. Rule gaps: desktop apps (Go/Rust/main-process
   classed as "server"), asar/Tauri artifacts, embedded datasets, lazy chunks and wasm in URL scans, prompt
   variants, client entitlement checks, discovery probes, logic domains beyond two hard-coded ones.

## Decisions proposed

**A. Two ledgers, one honest number.** `Exposure` (closable, scored, lower is better, can reach 0) and
`Structural` (routes the client needs, UI, observable behaviour; shown, never scored).
`w = Gain x Severity x Confidence x Shipped`, combined by noisy-OR with per-class ceilings
(hygiene 0.05 replaces debugPenaltyCap). Properties as unit tests: no findings = 0, monotone,
order-independent, one critical + ten lows barely above the critical. Weights published in docs/dragnet-rules.md.

**B. Coverage, never "safe".** `Report.Coverage {rules, files, bytes, skipped[], truncated, fetchFailed}`.
Nothing readable = "not measured" (nil), not 100. Zero findings reads "Nothing found by N rules across M files".
Verdict word comes from the worst open finding, not the number. Wording: "Exposure", never "Locked down".

**C. Typed, non-destructive dismissals.** false_positive (w=0, feeds precision), structural (moves to the
Structural ledger), accepted_risk (still counted, shown as accepted, expiry + reason).

**D. Verify the build.** Atoms (secret value hashes, longest prompt lines, logic constants, .map files, route
strings) recorded at scan time and searched in a built copy (allowlisted build command, throwaway copy,
no npm install, scrubbed env, explicit consent). Verdicts: closed / closed_source_only / cannot_verify /
closed_pending_rotation (secrets). Fingerprint on value hash so renames do not fake a close; a guard against
closing by suppression (ignore comments, .sentinelignore, dismissals).

**E. Harden what the fixers produce.** Proxy with allowlisted paths, auth hook, rate limit, no Stripe
passthrough; gate suggestSecretEnv on client/server; agent prompt block (rotation, no suppression, no
VITE_/NEXT_PUBLIC_ for keys, escalate to needs_human when it needs the user).

**F. Detection gaps, in order:** desktop-aware classification; prompt/LLM config variants; discovery probes;
packaged-artifact scan (asar first); embedded datasets; lazy chunks + wasm in URL scans; source-map
recoverability; client entitlement checks (Medium, "bypassable by editing the client"). Data scraping stays
Perimeter's job; Dragnet only reports "N records readable without a session".

**G. Ground truth.** `internal/leakbench` + `sentinel-vantage dragnet-bench`: ~480 planted leaks in 8 realistic
variants with negative twins, pre-registered variants, hold-out, known_gaps ratchet in `go test`, results under
docs/results/dragnet/ (UI numbers cite these files). Closure test: fix everything closable on each fixture,
assert planted markers are gone from shipped files and the residual equals the declared irreducible set.
Opt-in real corpus (10 MIT/Apache repos, pooled recall) later.

## Build order (value / cost)

1. Assess() + Coverage + nil-when-unmeasured + zero-state copy; remove the 5 formula copies (migration 0019 keeps
   old history rows as model 1; compare by scannedAt, no delta across models).
2. leakbench core (secrets x variants + negative twins + ratchet) and the closure/value-survival test.
3. Typed dismissals; rule id on findings; Classify (gain, confidence).
4. VerifyBuild + atoms + new verdicts; suppression guard; secret rotation state.
5. Proxy hardening, suggestSecretEnv gate, agent prompt block.
6. Detection gaps F, one at a time, each with leakbench cases.
7. UI: Exposure + Structural + Coverage, next-action line.

## Risks

Weights are policy, not data: publish them and ship new rules in shadow mode. Changing the number's meaning
changes polarity in posture and breaks tests (core_test, dragnet_dismiss_test, dragnet_history_test,
mcp_verify_rescan_test, scan_test, store/history_test, posture_test) and Vantage `Risk: 100-Score`; rename
posture's Exposure. A build runs project code: consent, allowlist, scrubbed env. Synthetic ground truth is an
upper bound and invites Goodhart: hold-out and pre-registered variants. Sentinel never calls a provider with a
leaked key and never scans third-party apps.
