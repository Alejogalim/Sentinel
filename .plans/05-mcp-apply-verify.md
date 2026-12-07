# 05 — MCP apply + verify: the agent applies a reviewed patch, Sentinel proves it closed

Mark: MUST · Depends: 04 · Contract: MCP section (lead), store migration 0015

## Goal and demoable outcome
Claude Code calls `preview_fix` (diff + `diffHash` + a self-check Sentinel ran on a scratch copy),
then `apply_fix` with that hash (dry-run unless `dryRun:false`, on a new git branch by default),
then `verify_fix` (fresh re-scan, or a live re-probe for Red Team items). The server refuses a stale
hash, a second apply of the same diff, writes outside `--write` dirs, and any item that failed
verification twice (`needs_human`). Every call is audited.

<!-- allow
internal/dragnet/selfcheck.go
internal/dragnet/selfcheck_test.go
internal/store/migrations/0015_mcp_ledger.sql
internal/store/mcp_ledger.go
internal/store/mcp_ledger_test.go
cmd/sentinel-vantage/mcp_write.go
cmd/sentinel-vantage/mcp_write_test.go
cmd/sentinel-vantage/mcp_tools.go
cmd/sentinel-vantage/mcp.go
WORKFLOW.md
.plans/05-mcp-apply-verify.md
-->

## Steps (in order)
1. `internal/dragnet/selfcheck.go`:
   `type SelfCheckResult struct { Closed bool \`json:"closed"\`; Before int \`json:"findingsBefore"\`; After int \`json:"findingsAfter"\` }`
   `func SelfCheck(ctx context.Context, root string, fx Fix, target Finding) (SelfCheckResult, error)`:
   copy `root` into `os.MkdirTemp("", "sentinel-selfcheck-*")` skipping dirs `.git node_modules
   dist build .next coverage`; error `"too large for a self-check"` past 5000 files or 50 MiB;
   `ScanFolder` the copy (Before), `Apply(copy, fx)`, `ScanFolder` again (After); `Closed` = no
   finding in the second scan has `Fingerprint == Fingerprint(target)`. Always `os.RemoveAll` the copy.
2. Migration `0015_mcp_ledger.sql` (0014 is `0014_red_team.sql`, landed on this branch; if `0015_*`
   already exists when you start, stop and write that in Notes: the runner treats it as red). Header
   comment in the style of 0012:
   ```sql
   CREATE TABLE mcp_fix_ledger (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
     item_id TEXT NOT NULL, diff_hash TEXT NOT NULL DEFAULT '', branch TEXT NOT NULL DEFAULT '',
     applied_at TEXT NOT NULL, verdict TEXT NOT NULL DEFAULT '', verify_count INTEGER NOT NULL DEFAULT 0,
     UNIQUE (app_id, item_id, diff_hash));
   ```
3. `internal/store/mcp_ledger.go`: `type LedgerRow struct{ AppID int64; ItemID, DiffHash, Branch,
   Verdict string; AppliedAt time.Time; VerifyCount int }` (json camelCase);
   `var ErrAlreadyApplied = errors.New("store: this fix was already applied")`;
   `RecordApply(ctx, appID, itemID, diffHash, branch) error` (UNIQUE violation → ErrAlreadyApplied);
   `LedgerFor(ctx, appID, itemID) ([]LedgerRow, error)` (oldest first);
   `RecordVerdict(ctx, appID, itemID, verdict string) (LedgerRow, error)`: updates the newest row
   (`verify_count = verify_count + 1`, `verdict = ?`); no row → inserts one with `diff_hash ''`,
   `verify_count 1`. Tests: apply twice → ErrAlreadyApplied; verdict increments; cascade on app delete.
4. `cmd/sentinel-vantage/mcp_write.go` (methods on `mcpEnv` from S04):
   - `func (e *mcpEnv) writable(root string) bool`: `filepath.EvalSymlinks` + `filepath.Abs` both;
     true when `filepath.Rel(writeRoot, root)` does not start with `..` for some write root.
   - `func (e *mcpEnv) audit(tool string, appID int64, itemID, diffHash string, dryRun, ok bool, errCode string)`:
     append one JSON line `{ts,tool,appId,itemId,diffHash,dryRun,ok,error}` to `$SENTINEL_MCP_AUDIT`
     or `~/.local/share/sentinel/mcp-audit.jsonl` (dir 0700, file 0600). Never diffs, never values.
   - `func (e *mcpEnv) dragnetFix(ctx, app, itemID) (dragnet.Finding, dragnet.Fix, error)`: item must
     start `D-`; finding = the one in `LoadReport` whose `"D-"+Fingerprint` equals itemID
     (`not_found`); fix = Suggest result with that `FindingID` (`no_autofix`).
   - `state(ctx, appID, itemID) string`: from `LedgerFor`: `needs_human` when the newest row has
     `verdict=="still_open" && verifyCount>=2` or ≥2 distinct non-empty diff hashes; `verified` when
     newest verdict is `closed`; `applied` when a row with a diff hash exists; else `open`.
5. Tools (append to `tools()`; all `ToolError` codes are lowercase snake):
   - `preview_fix {appId,itemId}` → `{itemId, kind, diff, files, diffHash: tripwire.DiffHash(diff),
     selfCheck}`; `selfCheck` = SelfCheck result or `{"error": msg}`. Read-only.
   - `apply_fix {appId,itemId,diffHash,dryRun?=true,branch?=true}` (Write). Checks in this order:
     app exists (`not_found`); `app.Root != ""` (`no_folder`); `writable` (`read_only`, message
     names the `--write` flag); `state == needs_human` (`needs_human`); rebuilt diff's hash ==
     `diffHash` (`stale_diff`); no ledger row with that hash (`already_applied`, message "call
     verify_fix"). `dryRun` → `{applied:false, dryRun:true, diffHash, files}`. Else
     `branch` ? `dragnet.ApplyOnBranch` : `dragnet.Apply`; `RecordApply`; return
     `{applied:true, branch?, from?, files, next:"verify_fix"}`. Audit every outcome.
   - `verify_fix {appId,itemId}`: `D-` → `POST /api/dragnet/scan {appId, ai:false}` then reload the
     report; `closed` when no finding has that fingerprint. `R-` → app needs a URL (`no_url`); find the
     full fingerprint among `ListVantageFindings(..., "")` by prefix; `POST /api/vantage/verify
     {appId, fingerprints:[fp]}`; take that verdict. Then `RecordVerdict`; return `{verdict, detail,
     verifyCount, status: state(...)}`.
   - `get_fix_plan` (from S04): set each item's `Status` from `state(...)`.
6. `cmd/sentinel-vantage/mcp_write_test.go` — fixture is a **temp git repo** (`git init`,
   `git -c user.email=t@t -c user.name=t commit -qam init` with `GIT_CONFIG_GLOBAL=/dev/null`), holding
   `package.json` (`{"name":"fx","devDependencies":{"vite":"5"}}`) and `vite.config.ts` with
   `build: { sourcemap: true }`. Store `:memory:`; env with `writeRoots: [repo]`;
   `SENTINEL_MCP_AUDIT` → temp file. Cases: preview → `selfCheck.closed == true`; apply without
   `dryRun` → file unchanged; wrong hash → `stale_diff`; env without write roots → `read_only`;
   real apply → current branch starts `sentinel/fix-`, config has `sourcemap: false`; same call
   again → `already_applied`; verify → `closed`, status `verified`; two `RecordVerdict(still_open)`
   on another item → apply answers `needs_human`; audit file has ≥5 lines and contains no `@@`.
   `t.Logf("MEASURE: mcp loop on fixture: preview self-check closed=%v, verify=%s", c, v)`.
7. WORKFLOW.md, MCP block from S04: add the three tools, the error codes (`not_found no_folder
   read_only needs_human stale_diff already_applied no_autofix no_url budget_spent`), the ledger
   rule, the audit path, and migration 0015 in one line.

## Contracts touched
MCP section; new table `mcp_fix_ledger` (migration 0015). No core route changes.

## Acceptance / verify
```bash
go test -count=1 -v -run 'SelfCheck' ./internal/dragnet
go test -count=1 -v -run 'Ledger' ./internal/store
go test -count=1 -v -run 'MCP' ./cmd/sentinel-vantage
git status --porcelain | grep -v '^??' | grep -v -e internal/ -e cmd/ -e WORKFLOW.md -e .plans/ && exit 1 || true
```

## Non-goals
No Red Team batch apply through MCP (agent edits, Sentinel re-probes). No new fix kinds (S06/S07).
No core route change. No HTTP transport.

## Anti-goal checks
Fixtures only under `t.TempDir()`; never `git` in this repo's tree (assert `repo != repoRoot`).
Audit holds no canary value and no secret. Dry-run is the default.

## Reviewer checklist
- Order of refusal checks exactly as listed; dry-run default; hash recomputed server-side.
- `writable` resists `..` and symlinks; empty write roots = read-only.
- Ledger UNIQUE enforced in SQL, not only in Go.
- SelfCheck always removes its temp dir; never touches the real root.
- No test runs `git` outside a temp dir.

## Notes

Builder status: all steps done; not committed. Acceptance and `go build/vet` pass. The only failing
tests in the three packages are the known `TestVerifyClosesWhatTheFixRemoved`. `internal/witness`
`TestStampAndVerifyLive` also fails here, but it calls the live freetsa.org timestamp service, which
rejected the request. Nothing in this slice touches that code.

Deviations from the plan, and why:
- **Migration 0015 was free.** No store test pins a migration count (`wantVersion` is computed), so
  no store test changed.
- **The known-limitation note is wrong.** `configFindings` is called from `readFolder`
  (`internal/dragnet/preview.go`), so `sourcemap: true` alone in a vite config IS flagged
  (high, `sourcemap`, autofix, `vite.config.ts:N`), and `Suggest` offers the whole-line fix. The
  fixture needed no change. `dist/` is skipped by folder scans, so a `dist/assets/app.js` fixture
  would not have produced a finding. Dragnet scan code is untouched.
- **`ApplyOnBranch` returns the folder to the branch it started on** (by design, `branch.go`). The
  plan's "current branch starts `sentinel/fix-`" cannot hold. The test checks that the fix branch
  exists and its `vite.config.ts` has `sourcemap: false`, and that the folder stays on its original
  branch. Consequence: `verify_fix` says `still_open` until the fix branch is checked out or merged.
  That is honest, and `apply_fix` returns a `note` saying so. The test checks the branch out before
  verifying.
- **Write tools are not in `tools()`.** `tools()` stays the four read tools, and
  `writeTools()` adds the three fix tools. `allTools()` is what the server serves. Reason:
  `TestMCPToolsAreTheFourReadTools` (in `mcp_test.go`, not in this slice's allow list) pins four
  tools. Once `mcp_test.go` is allowed, merge the two lists.
- **`SelfCheck` `Closed` also needs the target in the first scan.** A fix cannot "close" a finding
  the scan never saw. Otherwise a stale report would read as closed.
- **Extra refusals, all using existing or listed codes.** `no_autofix` for R- items and for
  findings Suggest does not patch. `not_found` for `verify_fix` on a D- item that was never
  scanned and never applied, since "closed" would be a lie. Apply and branch failures from
  dragnet are `conflict`.
- **`writable`** ignores an empty `--write` value (it would resolve to the working directory). It
  refuses `..` only as a path segment, so a folder named `..foo` still counts.
- **Audit:** item ids and hashes are written only in the shape Sentinel issues. Anything else is
  logged as empty, so a mistyped value cannot leak. A failed audit write goes to stderr and does not
  fail the call.
- **Open question, not built:** `apply_fix` does not require the preview's self-check to have
  closed. The plan's refusal order does not list it. Suggest a follow-up: refuse apply when the
  last preview did not close.
- **WORKFLOW.md** MCP block: three tools, the new error codes, the ledger rule, the audit path,
  and the 0015 table. It is a shared contract, so the teammate should know.

- Fix pass: verify_fix answers pending_checkout (no verdict recorded) while the fix branch is not in HEAD.
