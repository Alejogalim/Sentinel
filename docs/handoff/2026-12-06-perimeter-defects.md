# BLOCKING — two Perimeter defects break T3's pass test

Found by the teammate while wiring the signed Maze bundle into L1, 2026-12-06.
Both are in `internal/perimeter/gateway.go`. Neither is fixed: the file is the
lead's and the ladder semantics are theirs.

## 1. A session earns the decoy by asking for it

`ServeHTTP` scores the request — including `Decoy: isDecoy` — and only then checks
whether the level allows serving:

```go
obs := g.observe(id, Request{ ..., Decoy: isDecoy, ... }, ...)
...
if isDecoy && obs.level >= 2 && cfg.Ladder.Maze { ... serve decoy ... }
```

So the request for a decoy route is itself evidence of being a bot, and a level-1
session is escalated by that ask and served the decoy.

**Evidence:** session `s_891e8074`, level 1, risk 0.58, requested
`/api/categories/_v7/ledger-alias`, received
`{"alias":"ledger-v7",...,"canary":"resolveTenantLedgerAliasV7"}`.

**Suggested fix:** decide with the level computed *before* this request's decoy
hit, then record the hit so the next scoring pass sees it. Three lines, but it
changes ladder behaviour, so it is the lead's call.

## 2. Normal browsers are scored as agents

A headed Chromium visit — 7 requests, assets loaded, `headless_hints=0`,
`missing_referer_ratio=0.25` — lands at **level 3, risk 0.95**. Levels are sticky:
`s_f355083f` later fell to risk 0.11 and stayed level 3.

Consequence: a human browsing Tradequote gets decoy links and decoy content. That
breaks T3's "never to human sessions" and would look broken to a judge who opens
the app during judging.

**Evidence:** sessions `s_129fc501` (headed Chrome, level 3 at 0.95) and
`s_f355083f` (level 3 while risk 0.11). The startup log says
`model n=0 auc=0.000`, so the trained weights appear not to be loading and the
defaults are doing all the work — worth checking before the demo.

## What is fine

The signed-bundle path works: `LoadBundle` verifies the Ed25519 signature against
`<bundle>.pub.pem` written beside it by Vantage, and refuses a bundle it cannot
verify. A genuinely flagged session (curl at level 3, risk 1.0) receives the
decoy with its canary, and the absorbed counter is real.
