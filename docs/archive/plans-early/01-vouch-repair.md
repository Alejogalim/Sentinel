# 01 — Vouch repair: a stranger can neither enrol nor farm the export

Mark: MUST · Depends: — · Owner of contract: teammate (tell them)

## Goal and demoable outcome
Today anyone can enrol a passkey under any name (even an existing one), Perimeter accepts a
signature over the bare payload, and one valid token pulls the 2000-row catalogue as often as it
likes. After this slice: enrolment is invite-only, an enrolled name cannot be re-enrolled by
someone else, Perimeter's verifier accepts only the `vch1.<payload>` signing input, and each token
session may export at most `vouch_exports_per_token` times (default 2), then 429.

<!-- allow
internal/perimeter/vouch.go
internal/perimeter/vouch_test.go
internal/perimeter/gateway.go
internal/perimeter/config.go
demo/tradequote/api/vouch.go
demo/tradequote/api/vouch_test.go
demo/tradequote/Makefile
WORKFLOW.md
.plans/01-vouch-repair.md
-->

## Steps (in order)
1. `internal/perimeter/vouch.go`, `VerifyVouchToken`: delete the `&& !ed25519.Verify(pub, []byte(parts[1]), sig)`
   clause so only `vch1.<payload>` is accepted. Update the doc comment at the top of the file
   (remove "the payload segment alone is also accepted").
2. Same file: add `func vouchSession(token string) string` that base64url-decodes `parts[1]` and
   returns the JSON `"session"` string ("" on any error). Call it only after verification succeeded.
3. Same file: add method `func (g *vouchGate) session(r *http.Request) string` returning
   `vouchSession(cookie)` when `g.verified(r)` is true, else "".
4. `internal/perimeter/config.go`: add to `Config`
   `VouchExportsPerToken int \`yaml:"vouch_exports_per_token" json:"vouch_exports_per_token"\``;
   `DefaultConfig()` sets 2. Tests build `Config` literals, so the *use site* treats ≤ 0 as 2.
5. `internal/perimeter/gateway.go`: add `signalVouchQuota = "vouch_quota"` to the signal const
   block (≈ line 70). On `Gateway` add `vouchExports map[string]vouchUse` guarded by `g.mu`
   (`type vouchUse struct{ n int; first time.Time }`; initialise in `NewGateway`). In `ServeHTTP`,
   immediately after `verified := …` (≈ line 323): if `verified && r.Method == http.MethodGet`,
   key = `g.vouch.session(r)`; if key == "" use the hex SHA-256 of the cookie value. Under `g.mu`,
   delete entries whose `first` is older than 15 min. `limit := g.config().VouchExportsPerToken;
   if limit <= 0 { limit = 2 }`. If `n >= limit` → `g.mark(id, func(s *session){
   s.addSignal(signalVouchQuota) })`, `g.publish(...)` an event of kind `attack` with reason
   `"vouch_quota: export quota spent for this verified session"` (copy how the shield publishes
   its `attack` events), answer `429 {"error":"export quota for this verified session is spent"}`
   and return. Else `n++` (set `first` on creation).
6. `demo/tradequote/api/vouch.go`, `handleVouchRegisterBegin`, after the name length check:
   - invites = comma-split, trimmed `os.Getenv("TRADEQUOTE_VOUCH_INVITES")` (read per request).
     Name not in invites → `403 {"error":"enrolment is by invitation"}`.
   - Add `func (v *vouchService) enrolled(name string) bool` (locked read: user exists and has ≥1
     credential). If enrolled and the request does not carry a valid `snt_vouch` cookie whose
     claims `User == name` (use `v.verifyCookie`) → `409 {"error":"this name already has a passkey"}`.
7. `demo/tradequote/Makefile`: in `dev` and `api`, prefix `go run ./api` with
   `TRADEQUOTE_VOUCH_INVITES=$${TRADEQUOTE_VOUCH_INVITES:-demo}`.
8. Tests (add, never delete existing assertions; adjust only ones that asserted the old behaviour):
   - `internal/perimeter/vouch_test.go`: `TestVouchBarePayloadSignatureRejected` (sign `parts[1]`
     only → 403 on VouchPath); `TestVouchExportQuota` (gateway with upstream httptest returning a
     JSON array of 50 records; same valid token: export 1 → 200, 2 → 200, 3 → 429; the session's
     signals contain `vouch_quota`; a second token with a different `session` claim → 200).
     `t.Logf("MEASURE: vouch export quota: 2 allowed, 3rd answered %d", code)`.
   - `demo/tradequote/api/vouch_test.go`: `TestRegisterNeedsInvite` (no env → 403; `t.Setenv(
     "TRADEQUOTE_VOUCH_INVITES","alice")` → alice 200, bob 403). `TestRegisterBeginReturnsBrowserOptions`
     and `TestRegisterBeginValidation` get `t.Setenv` with the names they use.
     `TestRegisterRefusesEnrolledName`: seed `v.users["alice"]` with one fake `webauthn.Credential`
     → 409 without cookie; with a valid alice cookie (sign with the service key, as the export tests
     do) → 200.
9. WORKFLOW.md (Perimeter admin API + perimeter.yaml blocks only): add `"vouch_quota"` to the
   `signals` list; add the `vouch_exports_per_token: 2` line under `vouch_pub` with a one-line
   comment; change the T6 comment to "Ed25519 over `vch1.<payload>` only".
10. Write anything surprising under `## Notes`.

## Contracts touched
Perimeter signals enum (+`vouch_quota`), perimeter.yaml (+`vouch_exports_per_token`), export may
answer 429. Tradequote enrolment needs `TRADEQUOTE_VOUCH_INVITES` (demo app, teammate-owned).

## Acceptance / verify
```bash
go test -count=1 -v -run 'Vouch|Register' ./internal/perimeter ./demo/tradequote/api
go test -count=1 ./internal/vouch ./internal/perimeter ./demo/tradequote/api
grep -n 'parts\[1\]), sig)' internal/perimeter/vouch.go && exit 1 || true   # bare-payload path gone
```

## Non-goals
No change to `internal/vouch` (already strict). No IP binding of the token, no session table, no
WebAuthn changes, no UI. Do not touch the record budgets for non-verified traffic.

## Anti-goal checks
No Maze content, no canaries, no network. Tests use httptest only.

## Reviewer checklist
- Bare-payload clause removed; signing input is exactly `vch1.<payload>`.
- Quota keyed per token session; expiry pruning exists; no unbounded map growth path.
- 429 happens before the upstream is called (assert upstream hit count in the test).
- Invite list read per request; empty env = closed; existing-name takeover refused.
- No existing test deleted; adjusted tests only add env setup.
- WORKFLOW.md edits only in the two named blocks.

## Notes
- Builder: all 10 steps done. Targeted tests pass, including `TestVouchExportQuota` printing
  `MEASURE: vouch export quota: 2 allowed, 3rd answered 429`. `go build ./...` and `go vet ./...`
  are clean. Full `go test ./...` fails only on the known `TestVerifyClosesWhatTheFixRemoved`.
- The Acceptance grep line is a false positive. `grep 'parts\[1\]), sig)'` also matches the
  legitimate `[]byte(vouchScheme+"."+parts[1]), sig)` (vouch.go:184), so the `&& exit 1` fires.
  The bare-payload path is gone. A tighter check, `grep -c 'Verify(pub, \[\]byte(parts\[1\])'`,
  returns 0.
- The 429 attack event is published at Level 3 to match the cookie-less flood refusal. The plan
  did not specify a level.
- The quota is a fixed 15-minute window that starts at a session's first export. Expired entries
  are pruned on every verified export, so the map cannot grow without bound.
- gofmt realigned the neighbouring fields in the `Config` and `Gateway` structs.
- Tradequote enrolment now refuses every name unless `TRADEQUOTE_VOUCH_INVITES` is set. The Makefile
  defaults it to `demo`, so a direct `go run` of the API will refuse enrolment until it is set.
