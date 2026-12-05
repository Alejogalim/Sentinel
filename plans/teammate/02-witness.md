# T2 — Witness (timestamped proof)

**Owner:** Teammate · **When:** Day 1, 16:00–20:00 · **Branch:** `teammate/witness` · **Depends on:** T1 · **Uses:** canary list from L2 (`tripwire.List`, empty until it lands) · **Feeds:** Lineup evidence pack

## Why it matters
Proves what the app looked like and when, signed by outside timestamp services, without uploading any code.

## Steps
- [ ] Build the subject: file hashes (folder) or URL + screenshots via chromedp, plus the canary list → RFC 8785 canonical JSON → SHA-256 digest.
- [ ] RFC 3161 timestamp from FreeTSA (`github.com/digitorus/timestamp`); store the token.
- [ ] Rekor entry (`sigstore-go`, hashedrekord) signed with a Vantage-generated Ed25519 key; store the inclusion proof.
- [ ] Verify: recompute digest, check the TSA token against FreeTSA's certificate, check Rekor inclusion. Available as a button and as `sentinel-vantage witness verify <file>`.
- [ ] Auto-snapshot after every Dragnet scan; timeline view per app.

## Pass test
Snapshot of Tradequote verifies with networking off (TSA check) and on (Rekor check); changing one byte in one file makes verify fail and name that file.

## Demo moment
Green "Verified · Dec 6 2026 14:02 UTC · FreeTSA + Rekor #12345678" badge next to the clone's later date.

## Hints
- Test the FreeTSA request with `openssl ts` first (Preflight P4) so you know what a good token looks like.
- Canonical JSON matters: the same content must always give the same digest.

## Notes
