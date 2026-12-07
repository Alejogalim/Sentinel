# 09 — Perimeter coverage budget: rotating addresses stops draining the catalogue

Mark: STRETCH · Depends: — · Contract: perimeter.yaml budget block, signals enum (lead)

## Goal and demoable outcome
`demo/attacker/eval/out/distinct-budget-2026.json` shows a copier rotating addresses (each under
the per-session 300 and per-address 800 budgets, with a scraped beacon nonce) still collects the
catalogue. Per-address and per-session budgets cannot see that; a budget on **what the copier
as a whole has collected** can. New: a rolling-hour **coverage budget** over *heavy readers*
(sessions that received ≥ `heavy_reader_records` distinct records). Once heavy readers together
received `coverage_per_hour` distinct records, a response that would hand any heavy reader a record
not already served in the window is withheld (signal `coverage`). Light readers (normal browsing)
are never touched; verified (Vouch) exports are exempt as today. Default **off** (0): the operator,
or S08's `protect`, turns it on; the morning report asks a human to pick the default.

<!-- allow
internal/perimeter/config.go
internal/perimeter/gateway.go
internal/perimeter/coverage.go
internal/perimeter/coverage_test.go
WORKFLOW.md
.plans/09-perimeter-rotation-budget.md
-->

## Steps (in order)
1. `config.go`, `Budget`: add `HeavyReaderRecords int \`yaml:"heavy_reader_records" json:"heavy_reader_records"\``
   (use-site default 50 when ≤ 0) and `CoveragePerHour int \`yaml:"coverage_per_hour" json:"coverage_per_hour"\``
   (0 = off). `DefaultBudget()` sets `HeavyReaderRecords: 50`, leaves `CoveragePerHour` 0.
2. `coverage.go`: `type coverage struct{ seen map[uint64]time.Time }` with methods (callers hold
   `g.mu`): `prune(now)` drops entries older than 1 h; `count() int`; `wouldAddNew(hashes []uint64)
   int` (how many are not in `seen`); `add(hashes []uint64, now)`. Add `cov coverage` to `Gateway`,
   initialised in `NewGateway`; add `signalCoverage = "coverage"` to the signal consts.
3. `gateway.go`: add `heavy bool` to `reqInfo`; fill it where reqInfo is built (≈ line 476) from the
   session's distinct-record count `len(s.records)` (read under `g.mu`) `>= heavy threshold`.
4. `gateway.go` `modify`, immediately **before** the `RecordsPerIPDay` check that uses
   `ipWouldExceed` (≈ line 1304): if `limit := cfg.Budget.CoveragePerHour; limit > 0 &&
   !info.verified && info.heavy`: under `g.mu` prune; if `cov.count() + cov.wouldAddNew(hashes) > limit`
   and `cov.wouldAddNew(hashes) > 0` → mark the session signal `coverage`, `g.blockedAdd(1)`, publish
   a `KindLadder` event with reason `"coverage: heavy readers received N distinct records this hour"`,
   `withheld(resp)`, return. Otherwise, after the existing `noteRecords` call, `cov.add(hashes, now)`
   when `info.heavy`.
5. `coverage_test.go` (httptest upstream serving `/api/materials?page=N` → 24 distinct JSON records
   per page, 2000 total; gateway with `CoveragePerHour: 600`, per-session 300, per-IP 800,
   each address set via `req.RemoteAddr = "198.51.100.<n>:1234"` as `gateway_test.go` does, a
   fresh session cookie per address):
   - `TestCoverageStopsRotation`: 10 addresses × 1 session each, each pages forward from where the
     previous stopped until it gets a non-200; total distinct records received ≤ 600 + 24·10 and
     strictly less than the same run with `CoveragePerHour: 0`.
     `t.Logf("MEASURE: rotation over 10 addresses: %d records with coverage budget, %d without", a, b)`.
   - `TestCoverageIgnoresLightReaders`: 30 sessions × 1 page each (24 records, below 50) → all 200.
   - `TestCoverageOffByDefault`: `DefaultConfig().Budget.CoveragePerHour == 0`.
   - `TestCoverageExemptsVerified`: reuse the vouch test helpers; verified export → 200.
6. WORKFLOW.md: perimeter.yaml `budget:` block gains the two keys with one-line comments; the
   session `signals` list gains `"coverage"`.

## Contracts touched
perimeter.yaml budget keys (additive, default off); signals enum (+`coverage`).

## Acceptance / verify
```bash
go test -count=1 -v -run 'Coverage' ./internal/perimeter
go test -count=1 ./internal/perimeter
```

## Non-goals — and why the User-Agent work is not here
Not tonight: making the detection model less dependent on User-Agent. Its AUC (0.996) is on
synthetic labels (scripted Chromium as "human"), the recordings under `data/` are gitignored, and
changing features needs a retrain plus an evaluation against real human traffic we do not have.
No deterministic acceptance test can say the new model is better, so a builder would be guessing.
Budgets measure what was taken, not who asked, which is why this slice works without a model.
Also not: shared state across Perimeter instances, persistence across restarts.

## Anti-goal checks
Withheld responses use the existing `withheld()` path (no fake data, nothing destructive). Tests
are loopback only.

## Reviewer checklist
- Default off; light readers provably unaffected; verified exempt.
- Coverage set pruned; no unbounded growth beyond one hour of distinct hashes.
- Check placed before `noteRecords`, so a withheld page is not counted as served.
- No existing test changed.

## Notes
- Builder (run 1): implemented steps 1-6. Acceptance: `go test -run Coverage` has 3 of 4 passing; `TestCoverageStopsRotation` FAILS on its bound (not on `a < b`). MEASURE: `rotation over 10 addresses: 1320 records with coverage budget, 2000 without`.
- Cause (spec, not a coding slip): heavy is judged on the session's count before the response, so a fresh session is light for its first pages. With 24-record pages and threshold 50, pages 1-3 (72 records) per address are never checked, so 10 addresses give 600 (coverage) + 72 x 10 = 1320. The bound's "24 per address" holds only at threshold 24: a diagnostic run with `heavy_reader_records` 24 measured 840 = 600 + 24 x 10 (test file restored to 50 afterwards). Corollary: about 20 rotating addresses still take the whole 2000-record catalogue (600 + 72 per address), by the same arithmetic; not run.
- Decision needed (not changed by the builder): (a) keep threshold 50 and set the bound to 600 + 72 x 10 = 1320; (b) default `heavy_reader_records` to 24; (c) judge heavy on the count after the response (leak becomes 48 per address, bound 1080). Production logic was left as the plan states it.
- `DefaultBudget()` does NOT set `HeavyReaderRecords: 50`: `TestLoadConfig` compares the whole Budget literal and the plan forbids changing existing tests. The use-site default (`heavyThreshold`, 50) gives the same effective value; `TestCoverageOffByDefault` checks that.
- Oversized JSON bodies (streamed through countStream) are not checked by the coverage budget, the same as the per-address check. Not reachable on /api/materials, where the shield caps pageSize at 24.
- A withheld page sets signal "coverage" and publishes one ladder event; it does not change the session level (per plan), so the copier is refused data but not tarpitted by this budget.
- `cov.add` runs only when `coverage_per_hour` > 0, so the default-off path does not grow the set. The set cannot exceed the limit: a response that would overflow it is withheld.
- Planner decision: heavy is judged on the session's records after this response (option c); bound 600+48·10.

