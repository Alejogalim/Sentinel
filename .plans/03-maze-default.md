# 03 — Maze default install: the user's signed bundle or honest notices, never the stub

Mark: MUST · Depends: — · Owner of contract: teammate (Maze), lead (Perimeter)

## Goal and demoable outcome
Today `sentinel-perimeter serve` with no `maze_bundle` serves `StubBundle()`: hard-coded to
"tradequote", unsigned, with `stub-canary-*` marks no search can ever tie to the user. Drafts with
no Tripwire marks get invented placeholder canaries; honest files point at `owner@example.com`.
After this slice:
- Perimeter with no `maze_bundle` loads the newest bundle in the Maze dir that **verifies** (the
  same dir the core's approve route writes: `filepath.Join(filepath.Dir(maze.KeyPath()), "maze")`),
  preferring one whose `app` equals `$PERIMETER_APP`. None → an honest-only bundle (notices, no
  decoys). The log names which.
- Maze drafts with no canaries contain **no decoys** (never placeholders).
- `SENTINEL_MAZE_CONTACT` sets the contact in honest files; the lint warns `placeholder-contact`
  while it is `owner@example.com`.
Demo: fresh machine → `curl :8000/llms.txt` shows the user's app notice, `curl
:8000/api/_v7/ledger-alias` is passed upstream (no stub decoy).

<!-- allow
internal/perimeter/maze.go
internal/perimeter/maze_default_test.go
cmd/sentinel-perimeter/main.go
internal/maze/honest.go
internal/maze/honest_test.go
internal/maze/decoy.go
internal/maze/decoy_test.go
internal/maze/lint.go
internal/maze/lint_test.go
internal/maze/bundle_test.go
cmd/sentinel-vantage/core.go
WORKFLOW.md
.plans/03-maze-default.md
-->

## Steps (in order)
1. `internal/maze/honest.go`: add `func HonestFilesWithContact(app, license, contact string)
   map[string]string`; thread `contact` into `agentsMD` and `llmsTxt` (replace their use of the
   `Contact` const with the parameter). `HonestFiles(app, license)` becomes
   `return HonestFilesWithContact(app, license, Contact)`. A contact that is not plain ASCII, is
   longer than 120 chars, or contains whitespace/newline falls back to `Contact`.
2. `internal/maze/decoy.go`:
   - `markSet`: when `clean` is empty return `nil` (delete the `PlaceholderCanaries` call). Update
     its comment. Mark `PlaceholderCanaries` `// Deprecated: tests only; production marks come from Tripwire.`
   - `Draft`: if `len(markSet(app, canaries, maxDraftDecoys)) == 0` return
     `Bundle{V: 1, App: app}, nil` before calling the model.
   - `DraftFromTemplates`: if `marks` is empty return `Bundle{V: 1, App: app}` (no decoys).
   - add `func BuildFor(app string, routes []Route, decoys []Decoy, license, contact string, now
     time.Time) Bundle` (like `Build` but `Files: HonestFilesWithContact(app, license, contact)`);
     `Build` calls `BuildFor(..., Contact, now)`.
3. `internal/maze/lint.go`, `lintFiles`: if any file body contains `Contact` (the const), append
   `Problem{Field: "files/" + name, Rule: "placeholder-contact", Severity: SeverityWarn, Detail:
   "Set SENTINEL_MAZE_CONTACT so an agent that wants a licence has a real address to ask."}` once
   per bundle (first file in sorted name order). Warn only: `Blocking` must stay false for it.
4. `cmd/sentinel-vantage/core.go`, `POST /api/maze/draft`: replace `maze.Build(target.Name, routes,
   decoys, mazeLicense, time.Now())` with `maze.BuildFor(target.Name, routes, decoys, mazeLicense,
   os.Getenv("SENTINEL_MAZE_CONTACT"), time.Now())` (an empty env → pass `maze.Contact`).
5. `internal/perimeter/maze.go`:
   - `const honestLicense = "All rights reserved. Copyright the app owner. Cloning this application, or using it to train a model, is not permitted."`
   - `func DefaultMazeDir() string { return filepath.Join(filepath.Dir(maze.KeyPath()), "maze") }`
   - `var ErrNoBundle = errors.New("perimeter: no verifying maze bundle found")`
   - `func DiscoverBundle(dir, app string) (Bundle, string, error)`: glob `dir/*.bundle.json`;
     sort by modification time, newest first; if `app != ""` try only bundles whose `App`
     equals it case-insensitively first, then all; return the first for which `LoadBundle(path)`
     succeeds, with its path. Nothing → `ErrNoBundle`. Unreadable dir → `ErrNoBundle`.
   - `func HonestOnlyBundle(app, contact string) Bundle`: `app == ""` → `"this app"`; contact
     `""` → `maze.Contact`; returns `Bundle{V: 1, App: app, Rotation: "honest-only", Files:
     maze.HonestFilesWithContact(app, honestLicense, contact)}` (no decoys). Check `Bundle`'s field
     types in this file and convert the files map if the perimeter type differs.
   - `StubBundle` doc: `// StubBundle is a fixed bundle for tests only; serve never uses it.`
6. `cmd/sentinel-perimeter/main.go` (≈ line 65): replace the stub default with:
   ```go
   var bundle perimeter.Bundle
   switch {
   case cfg.MazeBundle != "":
       bundle, err = perimeter.LoadBundle(cfg.MazeBundle) // fatal on error, as today
       log.Printf("perimeter: maze bundle %s", cfg.MazeBundle)
   default:
       b, p, derr := perimeter.DiscoverBundle(perimeter.DefaultMazeDir(), os.Getenv("PERIMETER_APP"))
       if derr == nil { bundle = b; log.Printf("perimeter: maze bundle %s (discovered)", p) } else {
           bundle = perimeter.HonestOnlyBundle(os.Getenv("PERIMETER_APP"), os.Getenv("SENTINEL_MAZE_CONTACT"))
           log.Printf("perimeter: no approved maze bundle; serving honest notices only (approve one in Vantage)") }
   }
   ```
7. Tests:
   - `internal/perimeter/maze_default_test.go`: `TestDiscoverBundlePicksNewestVerifying` (sign two
     bundles with a test key using the maze package's Approve/Save + write `<name>.bundle.pub.pem`
     the way core does; write a third unsigned/garbage file newest → skipped; asserts path);
     `TestDiscoverBundlePrefersApp`; `TestDiscoverBundleEmptyDir` (ErrNoBundle);
     `TestHonestOnlyBundleServesNoticesNoDecoys` (gateway with this bundle: GET `/llms.txt` → 200
     containing the app name; no `stub-canary` anywhere in Files; `len(Decoys)==0`).
   - maze tests: tests that call `Draft`/`DraftFromTemplates` with nil canaries and expect
     decoys now pass `[]string{"markAlphaV1", "SKU AB-1234-Q", "markGammaV3"}`; add
     `TestDraftWithoutCanariesHasNoDecoys`, `TestContactOverride`, `TestLintWarnsPlaceholderContact`
     (warn, not blocking).
   `t.Logf("MEASURE: default install decoys served: %d (stub canaries: %d)", len(b.Decoys), stubCount)`.
8. WORKFLOW.md: in the perimeter.yaml block add the comment line `# maze_bundle: "" → newest
   verifying bundle in ~/.local/share/sentinel/maze (PERIMETER_APP picks the app), else honest
   notices only; never the stub.` In the core API `POST /api/maze/draft` line add `(no Tripwire
   canaries → no decoys; SENTINEL_MAZE_CONTACT sets the honest-file contact)`.

## Contracts touched
Perimeter default behaviour; Maze lint rule list (+`placeholder-contact`, warn). Additive only.

## Acceptance / verify
```bash
go test -count=1 -v -run 'Discover|HonestOnly|WithoutCanaries|Contact' ./internal/perimeter ./internal/maze
go test -count=1 ./internal/maze ./internal/perimeter ./cmd/sentinel-vantage
grep -n 'StubBundle()' cmd/sentinel-perimeter/main.go && exit 1 || true
```

## Non-goals
No change to bundle format, signing, rotation or the decoy gate. No Maze stats change (S08). No UI.

## Anti-goal checks
Honest files stay plain ASCII (lint already blocks otherwise); no decoy text in the a11y tree; no
hidden Unicode; tests write bundles only under `t.TempDir()` and never touch `~/.local/share`.

## Reviewer checklist
- `serve` never calls `StubBundle`; discovery verifies signatures (uses `LoadBundle`).
- No placeholder canary can reach a served bundle from any production path.
- Contact fallback is ASCII-validated; lint rule is warn-only.
- Tests isolate HOME / dirs (`t.Setenv("HOME", t.TempDir())` if `maze.KeyPath` is touched).
- Only additive WORKFLOW.md lines.

## Notes
- Built (builder pass, not committed). All steps 1-8 done; acceptance green except the known
  pre-existing `TestVerifyClosesWhatTheFixRemoved` in cmd/sentinel-vantage.
- `internal/perimeter/config.go` line 19 still says `"" = built-in stub` in a comment. The file is
  not in the allow block, so it was left alone. It should be corrected in a follow-up.
- WORKFLOW.md: the `POST /api/maze/draft` line was edited in place (the plan asks for a
  parenthetical on that line), so it is a modification, not a pure addition. Shared contract;
  teammate (Maze) should see it.
- Contact validation is stricter than the spec: an empty contact falls back, and so does any byte
  outside printable ASCII 0x21-0x7E, which also covers spaces. Length cap is 120.
- `markSet` now returns nil with no marks. `Draft` checks the no-marks case after the no-routes
  error, so a draft with no routes and no marks still errors rather than returning empty.
- `DiscoverBundle` verifies every candidate and then picks, instead of stopping at the first valid
  one. The result is the same; it costs a few extra signature checks.
- gofmt re-aligned the whole `Rule*` const block in lint.go when `RulePlaceholderContact` was added.
- Existing tests that depended on placeholders (TestDraftFromTemplates, ...PassesLint,
  ...NoRoutes, TestDecoyDraftClientError, TestDecoyDraftNilClientFallsBackToTemplates) now pass
  `draftMarks`. No assertion was weakened.
