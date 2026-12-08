# Fixed — `fixFile` refused every symlinked root (four dragnet tests red)

Found and fixed by the evidence branch, 2026-12-08. Your package, so here is the
short version and the exact diff.

## What was wrong

`internal/dragnet/fix.go:251` compared a **resolved** file path against an
**unresolved** root:

```go
if real, err := filepath.EvalSymlinks(full); err == nil {
    if back, err := filepath.Rel(root, real); err != nil || strings.HasPrefix(back, "..") {
        return "", fmt.Errorf("fix: refusing %q: it resolves outside the scanned root", rel)
    }
}
```

On macOS `/var` is a symlink to `/private/var`, so every `t.TempDir()` root
(`/var/folders/…`) resolved its files to `/private/var/folders/…` and the
containment check refused the whole tree.

## What it broke

Four tests, all for the same reason:

| Test | Symptom |
|---|---|
| `TestSourcemapFixWebpackDevtool` | `suggestConfigSourcemap: refusing "webpack.config.js": it resolves outside the scanned root` |
| `TestMoveLogicTradequotePricing` | `pricing.ts reachable = false` |
| `TestMoveLogicRefusesWhatItCannotCarry` | refusal error instead of `errNoFix` |
| `TestMoveLogicNeverWritesAStaleServer` | same |

The reachability one is the nastiest: `jsImports` returned the refusal as a read
error, and `Reachable` treats any error as "no imports"
(`internal/dragnet/imports.go:278-280`) — so correctly imported code was reported
unreachable instead of failing loudly.

Production was never affected: `Suggest`, `Apply` and `ApplyOnBranch` resolve the
root through `fixRoot` first. Only callers that reach `fixFile` directly (the
helpers, and tests that call the helpers) hit it. That is why the failure looked
like a test-only problem and why it reproduces on your checkout too.

## The fix (`5497c4f`)

```go
resolvedRoot := root
if r, err := filepath.EvalSymlinks(root); err == nil {
    resolvedRoot = r
}
if real, err := filepath.EvalSymlinks(full); err == nil {
    if back, err := filepath.Rel(resolvedRoot, real); err != nil || back == ".." || strings.HasPrefix(back, ".."+string(filepath.Separator)) {
        return "", fmt.Errorf("fix: refusing %q: it resolves outside the scanned root", rel)
    }
}
```

Both sides are resolved, so the escape check still holds — a symlink inside the
tree that points outside is refused. Two regression tests:
`TestFixFileWorksThroughASymlinkedRoot` and
`TestFixFileStillRefusesASymlinkEscapingTheRoot`.

## Verification

```
go test ./internal/dragnet/     ok   10.7s
```

All four previously failing tests pass, nothing else in the package moved.

## How to take it

The commit is `5497c4f` on `lead/evidence`, on top of your
`origin/lead/dragnet-overhaul` merge. Cherry-pick just this one:

```sh
git cherry-pick 5497c4f
```

## Also on `lead/evidence` (yours to review, not blocking)

- `internal/perimeter` — sessions persist, a stable cookie secret, reputation
  across restarts, 30-day address retention, keyed `ip_hash` in the ledger.
- `internal/tripwire` — `ReadLedger`/`VerifyChain`, app-named planted files (no
  more "Sentinel Tripwire decoy" comments), `web/`-layout entry discovery, mux
  variable detection, directive-safe imports.
- `internal/maze` + Perimeter — decoy routes and the two honest files carry a
  per-session mark; `DiscoverBundle` refuses another app's bundle; apps gained
  `license`/`contact` (migration 0025, renumbered on merge); a terms editor on the Maze screen.
- `internal/evidence` — the signed, timestamped evidence pack and its routes.
- The task notes: `plans/lead/07-evidence.md`.

`WORKFLOW.md` has the contract additions. The one to read first is the ledger:
lines now carry `ip_hash` instead of the raw address, plus `prev` (a hash chain),
and a new `served` line type.
