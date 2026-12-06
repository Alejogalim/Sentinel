# Vantage — measured runs

Every number here came from a real run against `demo/vantage-lab` (intentionally vulnerable,
loopback only) on 2026-12-06, branch `lead/vantage`, core `:7710` with a fresh SQLite store.
Reproduce with `make vantage-lab` in one shell and `sentinel-vantage core` in another.

| Run | Mode | Requests | Findings | Score | What it proves |
|---|---|---|---|---|---|
| standard | read the surface | 37 | 5 | 60/100 | cookie flags, missing headers, banner, endpoint map, no rate limit |
| deep | + active exploitation | 93 | 14 | 0/100 | adds guessable JWT, forced-browsable `/admin`, open `/api/users`, IDOR, SSRF, boolean SQLi, GraphQL, Host header, CSRF |
| intrusive | + controlled writes | 107 | 17 | 0/100 | adds mass assignment and stored XSS; **the seeded note survives**, both marked records deleted |

Counts are post-`dedupe` (two forms with one missing CSRF token is one row, "and 1 more like it").
Before dedupe the same runs reported 6 / 16 / 19. A finding that carries a patch is never folded:
two debug leftovers in two files are two fixes, so they stay two rows.

The lab seeds exactly one note. After every intrusive run `GET /api/notes` returns only that
seed, which is the check that "controlled writes" leaves the app as it found it.

Scores of 0/100 are correct arithmetic (`100 − 30·critical − 18·high …`, floored at 0), not a
display bug: one critical plus four highs is already past 100 points of penalty.

Two identical weaknesses on two pages collapse into one row that says how many more there were
(`… (and 1 more like it)`), so the finding count is the number of distinct weaknesses.

## Witness follows the folder

`POST /api/witness/snapshot` on the lab app (URL + folder) reports `kind: "folder"`,
`fileCount: 3`, `subjectName: "vantage-lab"`: a claim of authorship is about the code, so the
folder is the subject when the app has one. A URL-only app is still snapshotted from its live
bundle.
