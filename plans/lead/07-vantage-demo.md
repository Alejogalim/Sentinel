# Vantage — demo script (≈30 s inside the 2:50 video)

Everything below runs on this machine. The lab is ours, disposable, loopback only.

## Before recording

```sh
make vantage-lab                       # :8091, intentionally vulnerable
./bin/sentinel-vantage core            # or the desktop app
```

One app, both sides: **Add app → Both** → URL `http://127.0.0.1:8091`, folder `demo/vantage-lab`,
name `Vantage Lab`. No other app is needed for this segment.

## The three beats

| Beat | Action | What the viewer sees | Real numbers |
|---|---|---|---|
| 1 · what it volunteers | **standard** | 5 findings: cookie without HttpOnly/Secure/SameSite, missing hardening headers, version banner, endpoint map, no rate limit | 37 requests, 52/100 |
| 2 · what an attacker proves | tick **Deep attack** → run | the transcript gains `EXPLOIT`; findings jump to 14: guessable JWT secret, `/admin` reachable, `/api/users` open, IDOR, SSRF callback, boolean SQLi, GraphQL, Host header, CSRF | 93 requests, 0/100 |
| 3 · what a copier can do | also tick **Controlled writes** → run | mass assignment (critical) and stored XSS (high) are proved with marked records, then the transcript ends `Restored every test record` | 107 requests, 17 findings, seed note intact |

Close on the fix: **Fix all 1** → the diff for the header middleware → apply → re-run shows the
header finding gone.

## The line to say

> "It does not guess. Every row here is a response that proves it — and the writes it made to
> prove the last two were deleted again before the run finished."

## Safety, if asked

- Loopback and private targets only; a public address needs `SENTINEL_VANTAGE_ALLOW_REMOTE=1`
  **and** the consent box.
- Deep is read-only. Intrusive writes only where a DELETE route was proven first, and the seed
  record is untouched.
- A fixed checklist of checks with CWE ids, not "all vulnerabilities" — and no login, so
  authenticated IDOR is out of scope on purpose.
