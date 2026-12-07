# 10 — Browser-only logic is never moved behind a server

Dragnet's move_to_server offered to move StudyForge's `src/lib/db.ts` (a localStorage layer) behind a Node endpoint. Node has no localStorage, so the scaffold could not run; the move is now refused and the finding stays in the report for a human.

## Decision
1. `fix_logic.go`: `browserOnlyAPIs(text) []string` returns the distinct browser globals the module uses in code: `localStorage`, `sessionStorage`, `indexedDB`, `document.`, `window.`, `navigator.`, `location.` (bare global only), `alert(`, `XMLHttpRequest`. Names are reported without the trailing `.`/`(`. `//` line comments are ignored (a `//` inside a string literal is not a comment).
2. `suggestMoveLogic`, after the existing refusals and before generating anything: any browser-only use returns `errNoFix` with `<rel> uses browser-only APIs (<list>); a server cannot run it, so moving it is a design change, not a patch`.
3. Any use refuses the move (conservative, no rule-bearing check).

## Files changed
- `internal/dragnet/fix_logic.go`: `browserOnly`, `browserOnlyAPIs`, `stripLineComments`, the guard in `suggestMoveLogic`.
- `internal/dragnet/fix_logic_test.go`: added `TestMoveLogicRefusesStudyForgeDB` (StudyForge copy; no move for db.ts; MEASURE line), `TestMoveLogicRefusesBrowserCallBesideARule` (with a control), `TestMoveLogicIgnoresBrowserNamesInComments`, `TestBrowserOnlyAPIs`. No existing assertion changed.
- `docs/mcp.md`: "A real run" block replaced with the real output of `scripts/mcp-demo.sh`.
- `WORKFLOW.md`: one line under the Dragnet fix kinds.

## Acceptance
```
export GOPROXY=off
go test -count=1 ./internal/dragnet
go test -count=1 ./cmd/sentinel-vantage
go build ./... && go vet ./...
bash scripts/mcp-demo.sh          # exit 0
git status --porcelain demo/      # empty
```
Only `TestStampAndVerifyLive` (internal/witness, FreeTSA outage) may fail in a full run.

## Notes
- Existing StudyForge move_to_server count assertions: none found in internal/dragnet or cmd/sentinel-vantage. Both packages pass unchanged.
- `movableLogicModule` (the preview ordering hint in `preview.go`) still marks db.ts as movable. It only orders logic findings; left as is to keep the change to the planned guard. Follow-up if the ordering matters.
- Block comments (`/* ... */`) are not stripped, so a browser name inside one still refuses. Conservative; the decision said `//` only.
- Template literals spanning lines are not tracked by the comment stripper.
- Demo: the autofix plan went from 6 to 5 items; the move_to_server item for db.ts is gone from StudyForge, TradeQuote's pricing move is unchanged.
