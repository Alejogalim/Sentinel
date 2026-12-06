# T6 — Vouch (verified client tier)

**Owner:** Teammate · **When:** Day 2, 17:00–21:00 · **Branch:** `teammate/vouch` · **Depends on:** L1 · **First to cut if behind**

## Why it matters
Gives app owners a tier that AI agents can't enter: trusted users verify once with a passkey, and the most valuable endpoints require it. Opt-in, plainly explained, basic access always works without it.

## Steps
- [x] WebAuthn passkey enrolment (`github.com/go-webauthn/webauthn`) on Tradequote, with a plain-language "what this does / doesn't do" screen.
- [x] Perimeter rule: one Tradequote endpoint (bulk materials export) requires a verified session.
- [ ] Optional desktop slice: a Go check inside a sample desktop app (debugger attached, injected modules, binary self-hash) → signed verdict sent to Perimeter. No process lists, screens or keystrokes leave the device.

## Pass test
The protected endpoint returns 403 without a verified passkey session and 200 with one; every other page works the same either way.

## Notes

## Notes

### Dec 6 — pass test passes; desktop slice not built

**Pass test (verified live, twice):**
- `GET :8080/api/materials/export` without a verified session → **403** `{"error":"verified client tier required"}`.
- After a real WebAuthn ceremony (Chromium virtual authenticator): cookie present, `GET /api/vouch/status` → `verified:true`, export → **200 with 2000 materials**.
- Through Perimeter `:8000`: **403** without the cookie, **200** with it; a double-slash variant is refused by the gateway itself (403) where the app answers 307, proving the rule is Perimeter's.
- Every other endpoint is untouched (`/api/materials` → 200 in both states).

**Design:** `vch1.<payload>.<sig>` Ed25519 tokens; the key lives at `~/.local/share/sentinel/vouch.key` (0600) with the public half beside it, so Perimeter verifies without a shared session store. The gate loads the key lazily and retries every 10 s — a missing key disables the gate with a log line, so it cannot lock users out. Token TTL 15 minutes; logout clears the cookie only, so a copied token stays valid until `exp` — the screen must not claim "signed out everywhere".

**Not built:** the optional desktop slice (Go check for debugger/injected modules/self-hash → signed verdict). It needs a sample desktop app and remote-attestation caveats that do not fit this build; the plan calls it optional.

**Environment notes:** Tradequote keeps credentials **in memory**, so an API restart forgets enrolments (expected for the demo). Credentials are never logged.
