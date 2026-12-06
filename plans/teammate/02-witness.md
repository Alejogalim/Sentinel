# T2 — Witness (timestamped proof)

**Owner:** Teammate · **When:** Day 1, 16:00–20:00 · **Branch:** `teammate/witness` · **Depends on:** T1 · **Uses:** canary list from L2 (`tripwire.List`, empty until it lands) · **Feeds:** Lineup evidence pack

## Why it matters
Proves what the app looked like and when, signed by outside timestamp services, without uploading any code.

## Steps
- [x] Build the subject: file hashes (folder) or URL + screenshots via chromedp, plus the canary list → RFC 8785 canonical JSON → SHA-256 digest.
- [x] RFC 3161 timestamp from FreeTSA (`github.com/digitorus/timestamp`); store the token.
- [x] Rekor entry (`sigstore-go`, hashedrekord) signed with a Vantage-generated Ed25519 key; store the inclusion proof.
- [x] Verify: recompute digest, check the TSA token against FreeTSA's certificate, check Rekor inclusion. Available as a button and as `sentinel-vantage witness verify <file>`.
- [x] Auto-snapshot after every Dragnet scan; timeline view per app.

## Pass test
Snapshot of Tradequote verifies with networking off (TSA check) and on (Rekor check); changing one byte in one file makes verify fail and name that file.

## Demo moment
Green "Verified · Dec 6 2026 14:02 UTC · FreeTSA + Rekor #12345678" badge next to the clone's later date.

## Hints
- Test the FreeTSA request with `openssl ts` first (Preflight P4) so you know what a good token looks like.
- Canonical JSON matters: the same content must always give the same digest.

## Notes

## Notes

### Dec 6 — pass test passed, with the limits named

**What a bundle contains:** file hashes (relative paths), the canary list, a
canonical digest, a FreeTSA RFC 3161 token and a Rekor entry. No source, no file
contents, no absolute paths.

**FreeTSA verification works offline, for real.** The root and leaf certificates
are embedded as PEM; `VerifyTSA` makes no HTTP call (a test replaces the default
transport with a tripwire that fails on any request). That is the only way the
"verifies with networking off" half of the pass test can be honest.

**Rekor, two things worth remembering:**
- Plain `hashedrekord` + Ed25519 is rejected by Rekor: it loads Ed25519 keys as
  Ed25519ph and refuses `sha256` with a 400 before logging. The entry therefore
  uses `sha512(digest)` and an Ed25519ph signature, still binding the bundle's 32
  digest bytes. Do not "simplify" this back.
- Republishing an identical digest with the same key is a 409; the existing UUID
  is adopted. That is what makes auto-snapshot after every scan safe to repeat.

**Measured (demo/tradequote, 19 files, 1.5 s per snapshot):**
- verify untampered: `ok, digest ok, tsa ok, rekor ok`.
- flip `0.07` → `0.08` in `web/src/lib/pricing.ts`: digest false, tsa/rekor still
  true (they attest the original), `changed: ["web/src/lib/pricing.ts"]`, CLI exit 1.
- `--offline`: content ok, freetsa ok, rekor skipped, VERIFIED.
- UI: two snapshots in the timeline, "FreeTSA signed" + "Rekor logged", Verify
  shows "Verified · FreeTSA + Rekor"; Take snapshot 2 → 3 rows.
- Auto-snapshot after a Dragnet scan: scan → one new bundle with both halves.

### Cuts and dependencies

- **No screenshots** in URL subjects. chromedp would add a browser automation
  tree to the app and a runtime failure would leave a bundle claiming an image it
  never took. URL subjects hash the page HTML. This is the one step item not
  implemented.
- **Canaries are empty** until L2 (Tripwire) lands `tripwire.List`; the field is
  in the contract and the digest covers it, so wiring is one line later.
- **Revocation and the Rekor checkpoint signature are not checked.** Offline
  revocation is not possible; the checkpoint signature needs Rekor's pinned log
  key. What we claim is: chain + timestamping EKU + imprint, plus inclusion.
- `go.mod` is now `go 1.27` because `digitorus/timestamp` requires it.
  `GOTOOLCHAIN=auto` (the default) fetches it; the lead should know before
  wondering why a build suddenly downloads a toolchain.
