# Benchmark

A findings count proves nothing. This measures the two numbers that can be checked:
**recall** (of the weaknesses the target is known to have, how many Vantage found) and
**precision** (of everything it claimed, how much the answer sheet accounts for).

The answer sheet is written **before** the run. A manifest adjusted after seeing the output
measures the author's memory, not the tool.

## How to reproduce

```bash
make vantage-lab                       # the deliberately vulnerable loopback target, :8091
go run ./cmd/sentinel-vantage benchmark --manifest demo/vantage-lab/manifest.json
```

```
target: Vantage Lab (http://127.0.0.1:8091)
mode       requests  findings    score recall
standard         37         5       60 5/5
deep             93        14        0 14/14
intrusive       107        17        0 17/17

recall    100% (17 of 17 known weaknesses)
precision 100% (17 proved, 0 claim(s) not in the answer sheet)
```

Every finding the engine produced is named in `demo/vantage-lab/manifest.json`, which is why the
precision is 100% and not merely asserted: the report prints the claims the answer sheet does not
explain, so the number is falsifiable.

## Proof that the number is not decoration

Remove one entry from the manifest and run again:

```
precision 94% (16 proved, 1 claim(s) not in the answer sheet)
not in the answer sheet (1):
  ? disclosure: Server banner discloses software versions @ http://127.0.0.1:8091
```

The engine's claim is not hidden and precision drops by exactly one claim. That is the behaviour a
benchmark needs: it must be able to embarrass the tool.

## What each mode adds

| Mode | Requests | Findings | What it proves that the previous one could not |
|---|---|---|---|
| Recon (`standard`) | 37 | 5 | headers, cookie flags, banner, rate limit, endpoint map |
| Exploit (`deep`) | 93 | 14 | admin page, IDOR, open user table, SSRF, blind SQLi, host header, GraphQL, JWT, CSRF |
| Breach (`intrusive`) | 107 | 17 | mass assignment, stored XSS, login rate limit — each write carries a marker and is deleted again |

## Honest limits

- **The target is our own lab.** It was built to be found, so 100% on it says the engine works on a
  target it was designed against. It does not say 100% on an unfamiliar app. When Docker is available
  (it needs sudo on this machine), the same runner scores OWASP Juice Shop by pointing a manifest at
  `127.0.0.1:3000`; the runner and the scorer are already target-agnostic.
- **Precision is measured against a hand-written sheet**, not against ground truth from a human
  auditor. A finding the manifest forgot is scored as a claim, which is the conservative direction.
- **One finding can satisfy one entry.** Two entries that describe the same weakness would each need
  their own finding; the manifest avoids that, and `TestGradeDoesNotDoubleCount` pins the rule.
