# T6 — Vouch (verified client tier)

**Owner:** Teammate · **When:** Day 2, 17:00–21:00 · **Branch:** `teammate/vouch` · **Depends on:** L1 · **First to cut if behind**

## Why it matters
Gives app owners a tier that AI agents can't enter: trusted users verify once with a passkey, and the most valuable endpoints require it. Opt-in, plainly explained, basic access always works without it.

## Steps
- [ ] WebAuthn passkey enrolment (`github.com/go-webauthn/webauthn`) on Tradequote, with a plain-language "what this does / doesn't do" screen.
- [ ] Perimeter rule: one Tradequote endpoint (bulk materials export) requires a verified session.
- [ ] Optional desktop slice: a Go check inside a sample desktop app (debugger attached, injected modules, binary self-hash) → signed verdict sent to Perimeter. No process lists, screens or keystrokes leave the device.

## Pass test
The protected endpoint returns 403 without a verified passkey session and 200 with one; every other page works the same either way.

## Notes
