# 12 — protect turns the coverage budget on

Mark: STRETCH · Depends: 09, 08 · Contract: perimeter.yaml budget block (`budget.coverage_per_hour`, `budget.heavy_reader_records`), WORKFLOW.md MCP block (protect)

## Goal
The coverage budget from 09 (`budget.coverage_per_hour`) is off in `DefaultConfig`, which is right
for a bare install. Plan 09 said "the operator, or `protect`, turns it on". This slice makes
`protect` do that: the `sentinel/perimeter.yaml` it writes caps what heavy readers take per hour, so
a copier that rotates addresses cannot collect the catalogue. Bare installs stay at 0.

## Decision (implemented as written)
1. `internal/perimeter/genconfig.go`: `GenOpts` gains `CoveragePerHour int` (0 = protect default).
   New exported `ProtectCoveragePerHour = 600`. `GenerateConfig` sets `Budget.CoveragePerHour` to
   the option when positive, else 600, and sets `Budget.HeavyReaderRecords = 50` explicitly. The
   header keeps its first line and gets one more comment line documenting `budget.coverage_per_hour`.
2. `DefaultConfig()` is unchanged: coverage is 0.
3. Tests: round trip of the generated file (600, 50); explicit `CoveragePerHour: 900` is honoured;
   `DefaultConfig().Budget.CoveragePerHour == 0`; a gateway loaded from the generated YAML runs the
   10-address rotation and receives fewer than 2000 records.
4. `WORKFLOW.md` MCP block and `docs/mcp.md` protect line say what protect turns on.

## Files
- `internal/perimeter/genconfig.go`
- `internal/perimeter/genconfig_test.go`
- `internal/perimeter/protect_coverage_test.go` (new)
- `WORKFLOW.md` (one line in the protect entry)
- `docs/mcp.md` (protect line)
- `cmd/sentinel-vantage/mcp_protect_test.go`: not changed (its assertions do not pin the new keys)

## Acceptance
- `go test -count=1 -v -run 'GenerateConfig|Coverage|Protect' ./internal/perimeter` passes, and logs
  `MEASURE: protect-generated config, 10-address rotation: 1080 of 2000 records`.
- `go test -count=1 ./internal/perimeter ./cmd/sentinel-vantage` passes.
- `go build ./... && go vet ./...` pass.
- `bash scripts/mcp-demo.sh` exits 0.
- `DefaultConfig().Budget.CoveragePerHour` stays 0.

## Non-goals
- No change to the coverage algorithm, `DefaultConfig`, or the light-reader path.
- No new protect arguments: the value is fixed at 600 for protect, and `GenOpts` callers can pass another.

## Notes
- Builder: genconfig.go, tests, WORKFLOW.md, docs/mcp.md updated as planned.
- The measured rotation with the protect-generated config is 1080 of 2000 records, the same as the hand-built budget in TestCoverageStopsRotation.
