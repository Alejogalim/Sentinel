# Vantage results

Every number here came from a real run on this machine, on targets in this repo.

## Modes, measured on `demo/vantage-lab`

`make vantage-lab` (`:8091`), app added with both its live URL and its source folder.

| Mode | What it does | Requests | Findings | Score |
|---|---|---|---|---|
| Recon (`standard`) | reads the surface: headers, cookies, banners, exposed files, input probes | 37 | 5 | 60/100 |
| Exploit (`deep`) | adds forced browsing, IDOR, SSRF callback, blind SQL, host header, JWT, GraphQL, CSRF | 93 | 14 | 0/100 |
| Breach (`intrusive`) | adds mass assignment, stored XSS, login rate limit — writes one marked record and deletes it | 107 | 17 | 0/100 |

The seeded note survives every Breach run: that is the proof the writes are controlled, not
destructive.

## Finding lifetime

`vantage run` remembers. Repeated runs of the same target, measured:

| Run | Diff |
|---|---|
| Recon #1 | 5 new |
| Exploit #2 | 9 new, 5 still open |
| Recon #3 | 0 new, 0 fixed — a shallow run cannot close what it never tested |
| Breach #4 | 3 new, 14 still open |

A finding a run could not have observed stays open instead of becoming "fixed": the store records
the surface (live URL or source file) and the depth (0/1/2) that can produce it.

## CI mode

```
sentinel-vantage vantage run --app lab --fail-on high --baseline vantage-baseline.json --sarif out.sarif
```

| Command | Exit | Why |
|---|---|---|
| `--fail-on none` | 0 | informational: the exit code does not judge |
| `--fail-on high` on the lab | 1 | one high finding (the cookie) |
| `--fail-on high --baseline …` after recording it | 0 | accepted, with the count said out loud |
| `--fail-on high` with a medium-only finding | 0 | below the threshold |
| `--fail-on medium` with the same finding | 1 | at the threshold |
| unknown app, bad `--fail-on` value | 1 / 2 | runtime failure vs usage failure |

`baseline-example.json` and `sarif-example.json` are real output from the lab, not hand-written.
The baseline is keyed on the finding's fingerprint, so a rerun on another port, or after an edit that
moved a line, is still recognized as the same weakness.
