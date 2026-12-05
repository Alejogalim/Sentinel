# L5 — Carbon (hardening + measurement)

**Owner:** Lead · **When:** Day 2, 17:00–21:00 · **Branch:** `lead/carbon` · **Depends on:** L0 · **Feeds:** Overclock dogfooding (T4)

## Why it matters
Hardening only earns its place if we can show what it buys. Carbon always ships with a measured before/after, so users know it's a cost for attackers, not magic.

## Steps
- [ ] Go: wrap `garble -literals -tiny build`; metric = symbols/strings recovered with `go tool nm` / GoReSym before vs after.
- [ ] JS: `javascript-obfuscator` on Tradequote's pricing module; metric harness asks the model to reconstruct `computeQuote` from the bundle, runs its output against 50 test vectors (goja), records success, tokens, time — plain vs obfuscated, 5 runs each.
- [ ] Save every run log to `docs/results/carbon/`.
- [ ] Vantage (advanced mode): Carbon tab with the before/after table and a plain note that this raises cost, it doesn't make code unreadable forever.
- [ ] Build Sentinel's own release through Carbon (for T4 dogfooding).

## Pass test
The table in Vantage is generated from the stored run logs; rerunning the harness reproduces numbers within noise.

## Notes
