# 11 — Witness timestamps fall back to public authorities

FreeTSA rejected every request on 2026-12-07 ("Error during serial number generation"), so Witness could not stamp a bundle at all and `TestStampAndVerifyLive` failed.

## Goal
Witness stamps with the first RFC 3161 authority that grants a token, and a bundle stamped by a public authority still verifies offline.

## Decision
1. `internal/witness/tsa.go`
   - `const TSAURL` (FreeTSA) stays. `var TSAURLs = {TSAURL, http://timestamp.digicert.com, http://timestamp.sectigo.com}`.
   - `tsaURLs()`: the comma-split, trimmed `SENTINEL_TSA_URLS` if it names at least one URL, else `TSAURLs`.
   - `Stamp` tries each URL in order and returns the first granted token. If all fail, the error lists every URL with its error, joined with "; ".
   - `stampAt(ctx, endpoint, b)` is one attempt against one authority, with a 20 s timeout. The old 3-attempt retry is dropped: moving to the next authority is the retry. The imprint check is kept.
   - `VerifyTSA`: a FreeTSA URL or an empty URL (old bundles) uses `verifyFreeTSA`, unchanged. Any other URL uses `verifyPublicTSA`: the token must carry a certificate, and its chain must verify against `x509.SystemCertPool()` at the stamp time with the timeStamping EKU. No network.
2. `internal/witness/tsa_test.go`
   - `TestStampFallsBackInOrder`: three httptest servers (500, 200 with garbage, 503). Each is hit exactly once, in order, and the error names all three.
   - `TestVerifyPublicTSAFixture`: verifies `testdata/digicert-tsr.der` offline for `publicFixtureDigest`, and rejects an edited digest with "different digest".
   - `TestStampAndVerifyLive`: skips only if none of FreeTSA, DigiCert, or Sectigo is reachable. Asserts `stamped.URL` is one of `TSAURLs`. Logs `MEASURE: live stamp granted by <url>`.
   - `requireNetwork` now takes several addresses and skips unless one dials.
3. `internal/witness/testdata/digicert-tsr.der` (new): a DigiCert RFC 3161 reply, Granted, SHA-256, captured 2026-12-07 for digest `fixture-digest-for-public-tsa`. Public token over a fixed test string; no secret.
4. `WORKFLOW.md`: Witness bundle block notes the three authorities, the first-grant rule, `SENTINEL_TSA_URLS`, and offline verification against the OS trust store for non-FreeTSA tokens.

## Files
- `internal/witness/tsa.go`
- `internal/witness/tsa_test.go`
- `internal/witness/testdata/digicert-tsr.der` (new)
- `WORKFLOW.md`
- `.plans/11-witness-tsa-fallback.md`

## Acceptance
```
export GOPROXY=off
go test -count=1 -v -run 'TSA|Stamp' ./internal/witness   # TestStampAndVerifyLive passes via fallback; MEASURE line printed
go test -count=1 ./internal/witness
go build ./... && go vet ./...
go test -count=1 ./cmd/sentinel-vantage
```
Network is allowed only for the live test and for capturing the fixture.

## Notes
- 2026-12-07: fixture captured from timestamp.digicert.com. `openssl ts -reply` reports Status Granted, Hash Algorithm sha256, policy 2.16.840.1.114412.7.1.
- Live run: `MEASURE: live stamp granted by http://timestamp.digicert.com`. FreeTSA, first in order, did not grant in this run.
- Full witness, build, vet, and vantage test runs pass.
- A bundle stamped by a `SENTINEL_TSA_URLS` override that is not FreeTSA is verified against the OS trust store. A private or local authority will therefore fail verification unless its CA is in that store. This is the intended trade-off.
- Not changed: the P4 line in WORKFLOW.md ("FreeTSA returns an RFC 3161 token") is now out of date. Left for the user, since it sits outside the allowed block.
