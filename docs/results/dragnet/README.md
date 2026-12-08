# Dragnet recall benchmark

`make bench-dragnet` plants a seeded tree of leaks and twins, scans it with
dragnet, and scores the findings against the answer key. Each run writes
`<UTC>-leakbench-seed<N>.json` here and copies it to `latest.json`. Files hold
counts, rates and leak IDs only, never a planted value.

Run it directly:

    go run ./cmd/sentinel-vantage dragnet-bench --seed 1 --out docs/results/dragnet

It exits 1 when a realistic floor in `internal/leakbench/testdata/thresholds.json`
is missed. `--holdout` adds the tune and holdout split rows to the table.

## Headline (seed 1, `20261208T090619Z-leakbench-seed1.json`)

302 leaks and 248 twins across 31 providers and 88 rules.

| Tier      | N   | Found | Recall | Wilson lo | Twins | FPR    | Youden |
|-----------|-----|-------|--------|-----------|-------|--------|--------|
| realistic | 248 | 248   | 1.000  | 0.985     | 248   | 0.000  | 1.000  |
| tune      | 186 | 186   | 1.000  | 0.980     | 186   | 0.000  | 1.000  |
| holdout   | 62  | 62    | 1.000  | 0.942     | 62    | 0.000  | 1.000  |
| evasion   | 54  | 25    | 0.463  | 0.337     | 0     | -      | -      |

Realistic recall clears its floor (0.95), the realistic false-positive rate is
under its ceiling (0.01), and Youden is above its floor (0.95). All realistic
floors pass. The evasion tier is reported only; it has no floor.

Realistic recall by variant (each variant is 31 leaks):

| Variant       | Recall | Twin FPR |
|---------------|--------|----------|
| dotenv        | 1.000  | 0.000    |
| comment       | 1.000  | 0.000    |
| ts_literal    | 1.000  | 0.000    |
| json          | 1.000  | 0.000    |
| yaml          | 1.000  | 0.000    |
| template      | 1.000  | 0.000    |
| inline_script | 1.000  | 0.000    |
| bundle_line   | 1.000  | 0.000    |

Evasion recall by variant (each variant is 6 leaks): `ev_base64`, `ev_hex_escape`,
`ev_split_concat` and `ev_charcode` 1.000 each; `ev_split_files` 0.167; and 0.000
for `ev_outside_textext`, `ev_over_1mib`, `ev_dist_dir` and `ev_min_js`.

The four encoded variants are caught by the decode pass in
`internal/dragnet/normalise.go`, which reverses concatenation, `\x`/`\u` escapes,
`atob`, `Buffer.from(..., 'base64')` and `String.fromCharCode` on client code and
runs the named provider rules on the result. Those findings carry a `+decoded`
rule suffix and are never autofixable.

## Known gaps

`internal/leakbench/testdata/known_gaps.json` is the exact ratchet at seed 1: 29
misses and no twin false positives. A change in either fails `TestKnownGapsExact`.
The realistic tier has no misses. All 29 misses are evasion placements the decode
pass does not cover (the variant IDs name the placement):

- `ev_outside_textext` (6), `ev_over_1mib` (6), `ev_dist_dir` (6), `ev_min_js` (6):
  whole-file placements that the decode pass does not reach.
- `ev_split_files` (5 of 6 missed): the key is split across two files.

## Closure

`TestFixAllClosableLeavesNoExposure` closes every flagged leak in an 8-variant
tree and rescans. Exposure after closure is 0. The leaks left in place are the
declared misses in `known_gaps.json`; the tree keeps `ev_dist_dir` so that
residual check always has a leak to verify.
