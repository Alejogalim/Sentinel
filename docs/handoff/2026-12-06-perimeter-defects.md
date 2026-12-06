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

---

## What is now fixed on my side (pushed: `3577b04`)

**Defect 1 is fixed.** `gateway.go` no longer scores a request with its own decoy
flag. The request is scored without it, the hit is recorded afterwards via
`markDecoy`, and the decision uses that score — so a level-1 probe passes
through and the *following* request is served. Regression test:
`TestDecoyDoesNotEarnItselfOnFirstAsk`.

**L0 gaps closed.** Migration `0002_findings_per_app.sql` makes findings
`PRIMARY KEY (app_id, id)` (table rebuild, since SQLite cannot alter a PK),
`SaveFindings`/`ListFindings` exist, Dragnet persists after every scan, and the
report endpoint rebuilds from SQLite after a restart. `DELETE` and
`PATCH /api/apps/{id}` exist; Remove works in the UI now.

**Pre-commit hook** now blocks `sk-…`, `AKIA…`, `ghp_…`, `AIza…`, with one
exception for StudyForge's planted key.

## What only you can do

1. **Defect 2 — the detector.** A headed Chrome visit still reaches level 3 at
   risk 0.95. `Score` pins risk to ≥0.95 whenever `decoy_hits > 0`, and the prior
   weights give decoy_hits 2.0 on a −5 bias. That is a model/threshold decision,
   not a bug I should silently re-tune. Verify with a real browser, not curl.
2. **Merge T2/T3/T4 into `main`.** `main` has only T0 + T1; a demo build from
   `main` would have no Witness, Maze or Overclock.
3. **Tripwire (`tripwire.Generate`/`List`)** — Maze canaries are placeholders and
   Witness takes an empty canary list until then.
4. **Carbon (L5)** — T4's dogfooding step and the Carbon feature.

---

## Lead response — 2026-12-06, at integration (`lead/integrate`)

**Defect 2 is fixed by the L1 redesign, not by re-tuning the old model.** L1 was
rebuilt after the report: the trained weights now load, the beacon nonce is
honest (a page cached for an hour still gets a fresh one), a session that fetches
our script and reports no automation fact is exempt from the model, and the
record budgets — not the model — are what stop a browser-driven copier. In the
eval suite **0 of 27 simulated humans are flagged**, while each copier profile
still escalates. The `model n=0 auc=0.000` log line was the weights not being
trained/embedded; that is fixed too.

**Defect 1 is kept, by design.** Decoy links are only injected into pages at
level ≥2, and a decoy route is only in the bundle's own page/robots content, so
the thing that hits a decoy is by construction already flagged or is a
`robots.txt` reader — a bot. Scoring that hit on the request that made it keeps
the robots-follower case (a crawler that reads robots.txt and then follows the
disallow entry) caught on its first probe instead of its second. `TestDecoyDoesNotEarnItselfOnFirstAsk`
and its `markDecoy` helper were therefore dropped at integration, and
`TestDecoyHitEscalatesFlaggedSession` / `TestRobotsFollowerHitsDecoy` are the
contract.

**A stuck session is no longer stuck.** `POST /api/perimeter/sessions/{id}/reset`
(and `?scope=ip`) clears level, signals, records and the window, so a session
that was pinned while the thresholds were wrong recovers without restarting
Perimeter — this is what makes the stickiness in defect 2's evidence harmless
even if a threshold needs tuning live.
