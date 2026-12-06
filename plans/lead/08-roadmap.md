# Roadmap — from demo to tool (Tiers 1–3 + the Red Team rename)

Written 2026-12-06. Planning only. Scope: Vantage, the offense side. Owner: lead.
Deadline context: submit Dec 12, 20:00 PST. Dec 8–11 is the overflow window in `WORKFLOW.md`.

## 0. What "functional" means here

Not "more checks". A developer keeps using this only if four things are true:

1. It attacks **as them** (a session, not just the public page).
2. It **remembers** — the same weakness is the same row next week, with a state.
3. It **proves a fix worked** instead of asking them to trust a re-scan.
4. It fits a **workflow** — CI gate, a report to send, a trend to watch.

Everything below serves one of those four. Anything that does not is a nice-to-have and is marked so.

## 1. The rename: attacking agents are the Red Team

Cheap by design: display labels and docs only, wire keys unchanged, so no contract churn and no test
rewrite. The engine stays `internal/adversary`; the product name is what people say out loud.

| Now | Becomes | Wire value (unchanged) |
|---|---|---|
| Screen "Attack simulation" | **Red Team** | nav id `vantage`, route `/api/vantage/*` |
| standard run | **Recon** — what the app volunteers | `mode:"standard"` |
| Deep attack | **Exploit** — what an attacker proves | `deep:true` → `mode:"deep"` |
| Controlled writes | **Breach** — what a copier can change | `intrusive:true` → `mode:"intrusive"` |
| agent `recon` | Scout | `agent:"recon"` |
| agent `surface` | Profiler | `agent:"surface"` |
| agent `probe` | Prober | `agent:"probe"` |
| agent `exploit` | Exploiter | `agent:"exploit"` |
| agent `static` | Cartographer | `agent:"static"` |
| agent `judge` | Judge | `agent:"judge"` |

Files: `screens/Vantage.tsx` (labels, `agentLabel`, mode chips), `App.tsx` (nav label), `WORKFLOW.md`
(a mapping note, not a new shape), `plans/lead/06`, `07`, this file. No Go change beyond the step
constant comment. **1.5 h.**

Why not rename the wire fields too: they are asserted in ~30 tests and documented; the gain is
cosmetic and the risk is a demo-day break. Revisit after submission.

## 2. The keystone: fingerprints and finding state

Everything else in Tier 1–3 depends on this, so it goes first.

- `fingerprint = SHA-256(category | normalized title | normalized location)` where location drops
  query noise (`?url=…` → `?url=`), line numbers in bundles, and ports of loopback targets.
- New table `vantage_findings` (app, fingerprint, first_seen, last_seen, status, run_id, evidence).
- Status lifecycle: `open → acknowledged → fixed | false_positive`, plus automatic `reopened` when a
  `fixed` fingerprint shows up again.
- Every run diffs against the previous one: **new / still open / gone**.
- UI: filter chips (`new`, `open`, `fixed`), a badge on new rows, and a header line
  "3 new since 4 Dec".

Definition of done: two runs of the lab produce 0 "new" on the second; editing the lab to remove a
header produces exactly 1 `fixed`; deleting `dedupe`'s fold does not change fingerprints.

## 3. Sequencing (dependencies, not a wish list)

```mermaid
flowchart LR
  F1[F1 fingerprint + state] --> V[verify after fix]
  F1 --> CI[CI mode + baseline diff]
  F1 --> FLEET[fleet view + trend]
  F1 --> SCHED[scheduled runs]
  S[F2 session] --> DISC[browser discovery]
  S --> IDOR[authenticated IDOR / authz]
  CI --> BENCH[benchmark]
  BENCH --> CLASSES[new vuln classes]
```

Nothing in Tier 2/3 starts before F1. Session (F2) and browser discovery are independent of F1 and
can run in parallel with it on the second pair of hands.

## 4. Today (Dec 6) — ~8 h

| # | Item | h | Why today |
|---|---|---|---|
| 1 | **F1** fingerprints + finding state (migration 0012, store, diff, UI chips) | 5 | unblocks four other items |
| 2 | **Red Team rename** (labels, docs) | 1.5 | cheap, and every screenshot after today should say it |
| 3 | **CI mode**: `--fail-on <severity>`, `--baseline`, SARIF 2.1.0 writer, exit codes | 1.5 | smallest item with the largest "real tool" signal |
| — | *buffer* | 0 | the day is 8 h of work in an 8 h day; do not start item 4 tonight |

End state of the day: every run remembers, and a pipeline can fail on a new finding.

## 5. Tomorrow (Dec 7) — ~8 h

| # | Item | h | Why |
|---|---|---|---|
| 4 | **F2** session: per-app auth (cookie or bearer), applied to every request, 401/403 aware | 3.5 | the whole authenticated half of the product |
| 4b | **`internal/vault`**: keyring first, 0600 file fallback, never echoed; a test proves the secret cannot reach a report, a log line or an API body | 1.5 | the decision above, and the thing that makes a real credential safe to hand us |
| 5 | **Verify after fix**: re-run only the checks behind a fixed finding, store a verdict | 3 | turns "I think it's fixed" into "Vantage says closed" |

End state of the day: it attacks as the operator, the credential is stored where the OS stores
secrets, and it closes the loop after a fix.

## 6. Dec 8–11 (overflow window) — 4 days, ~32 h

Order matters; each row is independently shippable.

| # | Item | h | Note |
|---|---|---|---|
| 6 | **Browser discovery** (chromedp, already a dependency): load the app, record XHR/fetch URLs, forms and same-origin links; feed the endpoint map | 6 | biggest coverage win; watch flakiness |
| 7 | **Benchmark**: OWASP Juice Shop on `127.0.0.1:3000`, manifest of ~25 expected findings written **first**, then `docs/results/benchmark.md` with recall/precision | 5 | the credibility number for the write-up |
| 8 | **Scheduled runs + new-finding alert** (reuse Nucleus' scheduler and the Nightscope webhook) | 5 | needs teammate sign-off: it touches Nucleus |
| 9 | **HTML report export** (self-contained, evidence, no external assets) | 3 | what a dev sends to a client |
| 10 | **Domain ownership** (DNS TXT or `/.well-known/sentinel.txt`) gating public targets | 4 | moves **before** item 7: the Juice Shop run is against code we do not own, and "we proved we may test it" is the honest way to do that |
| 11 | **Autofix for Express and FastAPI** (headers + cookie flags) | 4 | Go is done; two more stacks cover most of the demo audience |
| 12 | **Concurrency with backoff** (bounded parallel probes, retry on 429/503) | 3 | real targets are slow |
| 13 | **Unified posture**: Dragnet + Vantage + Perimeter into one score and one timeline on Overview | 6 | the "one story, not eight reports" item |
| 14 | **New classes**: time-based SQLi (2 h) + dependency CVEs from `go.mod`/`package-lock` (3 h) | 5 | pick two, not five |
| 15 | **Fleet view** (apps × score × trend) | 4 | after 13, since it reuses the same aggregate |
| 16 | **Desktop binary pass** (strings → secrets, endpoints, URLs for a `desktop` target) | 4 | "a website and an app", as promised |

That is 54.5 h of work for a 32 h window: **about half fits**. The cut line is below. Two of these
(8, 15) also need teammate sign-off because they touch Nucleus and the Overview aggregate.

## 7. Cut lines (in order, last first)

Cut, if time runs out: 16 → 15 → 14 → 11 → 9 → 8 → 12 → 10 → 7. Item 10 protects item 7, so
they fall together or not at all.

**Never cut:** F1, F2, verify-after-fix, CI mode, the rename, and the demo lab. Those are the four
promises in §0 plus the thing the video shows.

If Dec 8–11 is taken by fixes elsewhere, the honest minimum for the write-up is
**F1 + F2 + verify + CI + benchmark (item 7)** — 22 h.

## 8. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| Browser discovery is flaky (timing, headless quirks) | a run that hangs or finds nothing | keep it opt-in behind a toggle; hard cap 20 pages / 20 s; fall back to the HTML crawl and say so in `notes` |
| Sessions make runs destructive in ways we did not intend | writes on a real app | session mode is read-only by construction: `Breach` still requires the consent chain and the DELETE proof |
| The credential is real, so leaking it is worse than any finding | a stolen session from our own DB or logs | `internal/vault`: keyring first, 0600 file fallback only when there is no Secret Service; never returned by an API (only `hasAuth`), never in a report, redacted in logs; a test asserts absence in all three |
| The desktop has no unlocked keyring (common on a fresh Linux session, and in CI) | session feature dies on the demo machine | runtime probe: keyring → file fallback with a one-line note in Settings, chosen at startup, tested both ways |
| Juice Shop needs docker or node | benchmark blocked | both are installed (docker, node v26, chromium); a 10-minute timer decides, and the documented fallback is our own lab plus a manifest |
| Rename touches the video script, the teammate's docs, and every screenshot taken before today | rework | display-only, done today, before recording anything; a one-line mapping table in `WORKFLOW.md` so the teammate can follow it |
| Nucleus scheduler change (item 8) | merge conflict with teammate's Vantage-adjacent work | contract-first: one new `vantage_runs` schedule row, announce it |

## 9. Not doing (decided)

- **LLM-driven adaptive attack loop.** Non-deterministic, unexplainable in a report, and the model is
  the wrong place to decide what to attack. The model keeps writing the plan and nothing else.
- **DoS / load testing.** Not a fixable finding.
- **Burp parity.** Different product.
- **Auto-sending takedowns or touching a target we do not own.** Unchanged rule.

## 10. Decisions (settled 2026-12-06)

| # | Decision | Consequence |
|---|---|---|
| 1 | **Auth secret in the OS keyring** | New small interface `internal/vault` with a keyring backend and a file fallback, chosen at runtime: keyring when the desktop session exposes D-Bus/Secret Service, otherwise a 0600 file with a loud note. `go-keyring` is one dependency; the Linux fallback is not optional, because the demo machine may have no unlocked keyring. Contract unchanged: routes answer `hasAuth`, never the secret. A test asserts the value never appears in a report, a log line or an API body. |
| 2 | **Rename is display-only** | Screen "Red Team", modes Recon / Exploit / Breach, agent names Scout, Profiler, Prober, Exploiter, Cartographer, Judge. Wire stays `standard` / `deep` / `intrusive`, plus `deep:true` and `intrusive:true`. No test churn, no contract change. |
| 3 | **Benchmark on OWASP Juice Shop** | `docker run -d -p 3000:3000 bkimminich/juice-shop` (fallback `npx juicyshop-cli` or the repo's own docker-compose) on `127.0.0.1:3000`. Because that is a target we do not own, the run needs the existing double gate — this is exactly the case the domain check (item 10) exists for, so item 10 moves **before** the benchmark in the Dec 8–11 order. Manifest of ~25 expected findings with CWE ids, and the report states recall, precision and false positives honestly. |
| 4 | **Domain ownership after submission** | The demo stays on `demo/vantage-lab`. Item 10 is built during Dec 8–11 because the Juice Shop run needs it, but it is not in the video. |

### What decision 3 changes

The benchmark is no longer "run it and see". Juice Shop is on `localhost`, which the scope guard
already allows, but the run is against someone else's code, so:

- it runs under `SENTINEL_VANTAGE_ALLOW_REMOTE` plus a recorded authorization note in
  `docs/results/benchmark.md` (Juice Shop is OWASP's own deliberately vulnerable target; that is the
  whole point of it);
- the manifest is written **before** the first run, so recall cannot be fitted after the fact;
- if Juice Shop cannot start in 10 minutes, fall back to extending our lab and say so in the doc —
  a benchmark that does not run is worse than a smaller honest one.

## 11. Definition of done, per item

Each item lands with: the feature, a test that fails without it, a line in `WORKFLOW.md` if it adds a
route or a field, a row in `docs/results/vantage/README.md` if it produces a number, and the demo
script (`plans/lead/07-vantage-demo.md`) re-run so the lab numbers are still exact. A branch per
item, merged to `main` only when its test and the full suite pass.

## 11b. Reality check on "all three tiers in two days"

The three tiers are 54.5 h of work. Two days at 8 h is 16 h, and Tier 1 alone is 16 h. So:

- **Two days = Tier 1, all of it, and nothing else.** That is deliberately the highest-value 16 h in
  the list: memory, identity, verification, CI. Every Tier 2/3 item is worth less than any Tier 1 item
  and most of them depend on Tier 1 anyway.
- **Compressing Tier 2/3 into the same two days** would mean ~4 h per item on 13 items, which is how
  you get a demo of thirteen half-features. Rejected.
- The honest path to all three tiers is **Dec 6–11** (six days, ~48 h of a 54.5 h list) with the cut
  lines in §7 absorbing the remainder. That still lands before the Dec 12 freeze.

So the two-day promise I am making is: **on Dec 7 at end of day, Vantage attacks as you, remembers
what it found, proves when a fix closes, and fails a pipeline.** Tier 2 and 3 continue Dec 8 and are
cut, not finished, if the rest of the submission needs the time.

If a second pair of hands is free on Dec 7, the one Tier 2/3 item to pull forward is **item 6,
browser discovery** — it is independent of F1/F2, it is 6 h, and it changes what the demo can see.

## 12. Hour-by-hour, today and tomorrow

A concrete order so two people (or one) can start without deciding anything. Times are elapsed
from the start of the block, not wall clock — start when you start.

### Today, Dec 6

| Block (h:min from start) | Work |
|---|---|
| +0:00–0:45 | **F1a** · `internal/adversary/fingerprint.go`: normalization + SHA-256, unit test with a table of 12 real findings from the lab. No store yet. |
| +0:45–2:15 | **F1b** · migration `0012_vantage_findings.sql`, `internal/store/vantage_findings.go` (upsert by fingerprint, status transitions, diff vs the previous run), tests. |
| +2:15–3:15 | **F1c** · run stores findings on finish; the report gains `diff:{new, stillOpen, fixed}`; the route returns it. |
| +3:15–4:30 | **F1d** · UI: new/open/fixed chips, "N new since …" header, a badge on new rows. |
| +4:30–5:00 | run the lab twice and confirm **0 new** on the second, then remove a header from the lab and confirm **1 fixed**. This is the gate for F1. |
| +5:00–6:15 | **Red Team rename**: `agentLabel`, mode chips, nav label, docs. Screenshot after. |
| +6:15–7:45 | **CI mode**: `--fail-on`, `--baseline <file>`, `--sarif <file>`, exit codes 0/1/2, `docs/results/vantage/sarif-example.json`. |
| +7:45–8:00 | `go test ./...`, commit, push, one line in `WORKFLOW.md`. |

If anything overruns, the cut is CI mode, not F1: F1 is what tomorrow depends on.

### Tomorrow, Dec 7

| Block (h:min from start) | Work |
|---|---|
| +0:00–1:30 | **vault** · `internal/vault`: `Put/Get/Delete/Has`; keyring backend behind a build tag, file fallback with 0600; a test that reads a report and a log through a redactor and asserts the secret is absent. |
| +1:30–5:00 | **F2** · `auth` on the app (`cookie` or `bearer`), sent on every request from `send()`, 401/403 flips a session-invalid note instead of silently reporting less; routes take the credential, answer `hasAuth`, never return it. Tests: a fixture that needs a cookie proves IDOR only when the session is set. |
| +5:00–8:00 | **Verify after fix** · `POST /api/vantage/verify {appId, fingerprint}` re-runs the checks that can produce that fingerprint (a small map category → check), stores a verdict of `closed`, `still_open` or `error`; the UI shows a ✓ next to a fixed finding. |

If F2 overruns, verify-after-fix moves to Dec 8 morning: it is Tier 1 too, but it is worth less
without a session.

### The first morning of Dec 8

Items 10 (domain ownership) then 7 (benchmark) — in that order, because the benchmark is the first
run against code we do not own.

## 12b. Status, 2026-12-06 end of day

Landed on `lead/vantage-f1` (pushed):

| Item | State | Evidence |
|---|---|---|
| F1 fingerprints + finding state | **done** | `internal/adversary/fingerprint.go`, migration 0012, `store.ReconcileFindings`, two routes, a findings card with Open/Fixed/Set aside/All, `SINCE THE LAST RUN` line and per-row badges. Live: recon→recon = 0 new; recon→exploit→recon = 0 fixed; a hand-fixed row comes back as "back again" with its resolved time. |
| Red Team rename | **done (display only)** | screen title, modes, six agent names, nav label, `WORKFLOW.md` mapping note. Wire untouched. |
| CI mode | **done** | `vantage_ci.go`: `--fail-on`, `--baseline`, `--write-baseline`, `--sarif`, exit 0/1/2. Live: lab fails at `--fail-on high`, passes baselined, a new medium fails at `--fail-on medium` and passes at `high`. |

Two defects the live runs caught, both fixed with tests:

1. **A standard rescan closed a deep SQLi.** Depth was inferred from the category, and the
   boolean-SQL probe reports `CatInjection`, which a standard run can also emit. Depth is now
   stamped by the producing stage.
2. **A reopened row lost its history.** The reconciliation cleared `resolved`, so the screen
   could not say when the fix had been made. It is kept, and the row reads "was fixed …, back
   since".

Not started (they are tomorrow onward, per §5–6): vault + session (F2), verify-after-fix,
browser discovery, benchmark, domain ownership.

## 12c. Status, 2026-12-07

Landed on `lead/vantage-f1`, each with tests and a live check:

| Item | State |
|---|---|
| F1 fingerprints + finding state | done (12/06) |
| Red Team rename (display only) | done |
| CI mode: fail-on, baseline, SARIF, exit 0/1/2 | done |
| `internal/vault` + session (keyring, 0600 fallback) | done |
| Verify after fix (`POST /api/vantage/verify`) | done |
| Benchmark against a hand-written manifest | done — 17/17, precision 100%, and 94% with one entry removed |
| Parallel force-browsing + exact budget under concurrency | done (also fixed an RE2 panic) |
| Self-contained HTML report | done |
| Domain ownership (well-known file or DNS TXT) | done |
| Browser discovery (opt-in, bounded) | done — found 3 endpoints an HTML crawl could not |
| Unified posture + timeline | done |

Still open from §6: scheduled runs (needs Nucleus), Nitro/Express and FastAPI autofix, new vuln
classes (time-based SQLi, dependency CVEs), fleet view, desktop binary pass. Those are cut in the
order §7 names.

## 13. How this shows up in the submission

Three of these items are worth more than code in the write-up, because they are checkable:

- **The benchmark table** (item 7): "25 known weaknesses in Juice Shop, found 19, 2 false positives,
  X seconds" — one honest paragraph that no other hackathon entry will have.
- **The lifecycle screenshot** (F1): the same five findings across three runs, one marked fixed, one
  reopened. That is the difference between a scanner and a product, and it is one image.
- **The CI line** (item 3): `sentinel-vantage scan --fail-on high` in a GitHub Action, exit code 1 on a
  new finding. Thirty seconds of the video, and it is the moment a judge thinks "I would use this".

The video keeps its current shape. The Red Team rename lands in the labels it already uses, and the
new screenshots replace the old ones; nothing in the demo path changes.
