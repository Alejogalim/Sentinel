# 02 — Overclock enforced: the licence gates, Nucleus stops minting for anyone

Mark: MUST · Depends: — · Owner of contract: teammate (tell them)

## Goal and demoable outcome
Today `overclock.Allowed` is only called by `Describe` (display), no route checks entitlement, and
Nucleus `POST /license` signs a licence for any loopback caller. After this slice:
- `POST /api/lineup/run` and `POST /api/nightscope/run` answer `402 {"error","feature","plan"}`
  unless the stored licence unlocks `lineup` / `nightscope`; the `lineup run` and `nightscope run`
  CLIs exit 3 with the same message.
- Nucleus `POST /license` requires `Authorization: Bearer $NUCLEUS_ADMIN_TOKEN` (503 when the env
  var is unset, 401 when wrong; compare with `crypto/subtle.ConstantTimeCompare`).
Demo: fresh store → lineup run 402; activate a licence → 200.

<!-- allow
cmd/sentinel-vantage/entitlement.go
cmd/sentinel-vantage/entitlement_test.go
cmd/sentinel-vantage/core.go
cmd/sentinel-vantage/lineup_cli.go
cmd/sentinel-vantage/nightscope_cli.go
cmd/sentinel-vantage/main_test.go
cmd/sentinel-nucleus/main.go
cmd/sentinel-nucleus/license_test.go
WORKFLOW.md
.plans/02-overclock-enforce.md
-->

## Steps (in order)
1. Create `cmd/sentinel-vantage/entitlement.go`:
   ```go
   // licenseKey verifies stored licences; tests swap it for a key they hold.
   var licenseKey = overclock.PublicKey
   func licenseStatusFor(ctx context.Context, st *store.Store, now time.Time) (overclock.Status, error)
   type errLocked struct{ Feature overclock.Feature; Plan string }
   func (e errLocked) Error() string // "<feature> needs an Overclock licence (current plan: <plan>)"
   // entitlementCheck is the gate; a package var so the package's TestMain can open it for
   // tests that are not about licensing. Production never reassigns it.
   var entitlementCheck = requireFeature
   func requireFeature(ctx context.Context, st *store.Store, f overclock.Feature) error
   func writeLocked(w http.ResponseWriter, err error) bool // errLocked → 402 JSON {error,feature,plan}; returns true if written
   ```
   `licenseStatusFor` is the body of today's `licenseStatus` closure in `core.go` (≈ lines
   293–316), moved verbatim, with `overclock.PublicKey` replaced by `licenseKey`.
   `requireFeature` returns nil when `f` is in `Status.Unlocked`, else `errLocked`.
2. `core.go`: make the `licenseStatus` closure call `licenseStatusFor(ctx, st, now)`. In
   `POST /api/license` (≈ line 342) replace `overclock.PublicKey` with `licenseKey`.
3. `core.go`: first lines of the `POST /api/lineup/run` handler (≈ 1453) and of
   `POST /api/nightscope/run` (≈ 1714):
   `if err := entitlementCheck(r.Context(), st, overclock.FeatureLineup); err != nil { if !writeLocked(w, err) { writeError(w, 500, err) }; return }`
   (FeatureNightscope for the second).
4. `lineup_cli.go` and `nightscope_cli.go`: right after `store.Open` succeeds, call
   `entitlementCheck(ctx-or-Background, st, <feature>)`; on error print `lineup: <err>` /
   `nightscope: <err>` to stderr and return 3.
5. Create `cmd/sentinel-vantage/main_test.go` with `TestMain` that sets
   `entitlementCheck = func(context.Context, *store.Store, overclock.Feature) error { return nil }`
   then `os.Exit(m.Run())`. (No TestMain exists in this package today.)
6. Create `cmd/sentinel-vantage/entitlement_test.go`:
   - helper `useRealGate(t)`: sets `entitlementCheck = requireFeature`, restores in `t.Cleanup`.
   - helper `testLicense(t, plan string, exp time.Time) string`: `ed25519.GenerateKey`, swap
     `licenseKey` to the public half (restore in Cleanup), `overclock.Issue` with the private half.
   - `TestLineupLockedOnFree`: `useRealGate`, `startTestCore`, POST `/api/lineup/run` with any body
     → 402, JSON has `feature:"lineup"`, `plan:"free"`.
   - `TestNightscopeLockedOnFree`: same for `/api/nightscope/run`, `feature:"nightscope"`.
   - `TestLineupUnlockedWithLicence`: activate via `POST /api/license {token}` (plan overclock,
     exp +1h) → then `/api/lineup/run` with `{}` is **not** 402 (any 4xx/5xx other than 402 is fine:
     the body is invalid on purpose).
   - `TestExpiredLicenceLocks`: token exp −1h → POST /api/license answers 422 and lineup stays 402.
   `t.Logf("MEASURE: gated routes answering 402 on a free install: %d of 2", n)`.
7. `cmd/sentinel-nucleus/main.go`, `issueLicense`, before reading the body:
   `want := os.Getenv("NUCLEUS_ADMIN_TOKEN")`; empty → 503 `"licence issuing is disabled: set
   NUCLEUS_ADMIN_TOKEN"`; header must be exactly `"Bearer " + want` compared with
   `subtle.ConstantTimeCompare` → else 401 `"admin token required"`.
8. `cmd/sentinel-nucleus/license_test.go`: `postLicense` gains `t.Setenv("NUCLEUS_ADMIN_TOKEN",
   "test-admin")` and the header `Authorization: Bearer test-admin`. Add `TestLicenseNeedsAdminToken`
   (no env → 503; env set, no header → 401; wrong token → 401; right token → 200).
9. WORKFLOW.md, Overclock lines of the core API block only: add after `DELETE /api/license`:
   `// Gated: POST /api/lineup/run (lineup), POST /api/nightscope/run (nightscope) → 402 { error,
   feature, plan } without an unlocking licence; the CLIs exit 3.` and one line saying Nucleus
   `POST /license` needs `Authorization: Bearer $NUCLEUS_ADMIN_TOKEN`.

## Contracts touched
Core API: new 402 on two routes. Nucleus `/license` auth. Both teammate-visible.

## Acceptance / verify
```bash
go test -count=1 -v -run 'Locked|Unlocked|Expired|AdminToken' ./cmd/sentinel-vantage ./cmd/sentinel-nucleus
go test -count=1 ./cmd/sentinel-vantage ./cmd/sentinel-nucleus ./internal/overclock
grep -n 'overclock.PublicKey' cmd/sentinel-vantage/core.go && exit 1 || true
```

## Non-goals
No payment, no online check, no change to `internal/overclock` token format, no gating of Dragnet,
Tripwire, Witness or Maze (free tier per design §3), no `cloud_ai`/`hosted_perimeter` gate tonight
(no route exists to gate), no UI.

## Anti-goal checks
No network in tests; no private key written to disk except under `t.TempDir()`; the real signing
key at `~/.config/sentinel/license.key` is never read by new tests.

## Reviewer checklist
- `entitlementCheck` reassigned only in `_test.go` files.
- Gate runs before body parsing in both handlers; 402 JSON has all three fields.
- Constant-time compare; 503 when env missing (never "open when unset").
- `licenseKey` used in both verify sites; no other behaviour of `/api/license` changed.
- No existing test deleted; the nucleus helper change is the only edit to old tests.

## Notes
- Builder: all nine steps done. `gofmt`, `go build ./...`, `go vet ./...` clean.
- The plan's `-run 'Locked|Unlocked|Expired|AdminToken'` pattern does not match the MEASURE test, so
  I put the MEASURE log in its own test `TestGatedRoutesMeasure` (run with `-run GatedRoutesMeasure`).
  Output: `MEASURE: gated routes answering 402 on a free install: 2 of 2`.
- `lineup run` and `nightscope run` on a free install print a doubled prefix:
  `lineup: lineup needs an Overclock licence (current plan: free)`. It follows from the plan's
  `lineup: <err>` format plus the error text in step 1. Left as specified; cosmetic fix would be
  to drop the prefix in the CLI or the feature name in `errLocked.Error()`.
- Full `go test -count=1 ./cmd/...`: only `TestVerifyClosesWhatTheFixRemoved` fails, same as before.
