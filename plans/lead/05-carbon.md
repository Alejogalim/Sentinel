# L5 — Carbon (hardening + measurement)

**Owner:** Lead · **When:** Day 2, 17:00–21:00 · **Branch:** `lead/carbon` · **Depends on:** L0 · **Feeds:** Overclock dogfooding (T4)

## Why it matters
Hardening only earns its place if we can show what it buys. Carbon always ships with a measured before/after, so users know it's a cost for attackers, not magic.

## Steps
- [x] Go: wrap `garble -literals -tiny build`; metric = symbols/strings recovered with `go tool nm` / GoReSym before vs after.
- [x] JS: `javascript-obfuscator` on Tradequote's pricing module; metric harness asks the model to reconstruct `computeQuote` from the bundle, runs its output against 50 test vectors (goja), records success, tokens, time — plain vs obfuscated, 5 runs each.
- [x] Save every run log to `docs/results/carbon/`.
- [x] Vantage (advanced mode): Carbon tab with the before/after table and a plain note that this raises cost, it doesn't make code unreadable forever.
- [x] Build Sentinel's own release through Carbon (for T4 dogfooding).

## Pass test
The table in Vantage is generated from the stored run logs; rerunning the harness reproduces numbers within noise.

## Notes

### Dec 6 — built, reviewed, pass test met

**Pass test.** The Carbon tab (advanced mode) and `sentinel-vantage carbon summary` are both generated from the 24 stored v2 logs in `docs/results/carbon/`, and their text matches line for line. Two independent seeded 5+5 JS batches, run concurrently on byte-identical artifacts (plain `bundle=dfd014e6a20a`, hardened `bundle=ec805e38c6bb`), agree within the run-level spread:

| batch | plain success | hardened success | hardened tokens out (mean) | hardened secs (mean) |
|---|---|---|---|---|
| A | 5/5 | 3/5 | ≥28,333 | 199.7 |
| B | 5/5 | 4/5 | ≥26,165 | 194.8 |

Pooled (n=10+10, deepseek-v4.1-flash, 32k budget): reconstruction 100% → 70%, vectors 50 → 35 /50, tokens in 627 → 5,069, tokens out 2,255 → ≥27,249 (3 of 10 hardened runs hit the cap), rebuild 22.9 → 197.2 s.

Go (plain = release build `-trimpath -ldflags="-s -w"`, hardened = `garble -literals -tiny`; names/strings already present in a deps-only baseline build are excluded): nucleus names 35.7 → 19.6 %, strings 39.1 → 4.4 %; perimeter names 44.4 → 10.0 %, strings 43.1 → 3.6 %. Hardened binaries are larger (≈27 MB vs 12 MB) because `-literals` adds decoder code.

**Dogfooding.** `make release-carbon` builds Perimeter, Nucleus and Vantage (`wails build -obfuscated -garbleargs "-literals -tiny"`); all three hardened binaries start and answer their health routes. Unblocks T4's dogfooding step (teammate's file, not edited here).

**Review (Sonnet, 15 findings) — all fixed:** budget-exhausted runs logged 0 tokens (now usage carried by `ai.TruncatedError`, tokens out is a marked lower bound); nil cleanup panic with `--out`; freight branch barely covered (vectors now force small carts, the 500 boundary and an empty cart); substring false positives in Go recovery (baseline subtraction, names ≥ 6); stripped-vs-unstripped symbols comparison (plain is now a release build, symbols row dropped); consent gate weaker than Lineup's (same predicate now); model JS scored in-process (now a child process with RLIMIT_AS and a hard kill — `new Array(4294967295).fill(0)` is contained); partial batches discarded; rows mixing models/tool versions; `pkg` flag injection; runs uncapped; ember on errors; no run mutex (409); temp paths in logs.

**Gotcha.** javascript-obfuscator's `--seed` is only deterministic with a numeric value; a string seed still varied per process. The first two hardened batches (1/5, then 5/5) measured different artifacts and were deleted.
