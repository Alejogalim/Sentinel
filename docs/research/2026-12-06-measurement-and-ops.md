# Research — measurement, detection quality and operations (2026-12-06)

Angle: Perimeter decides who is an agent with a **hand-set logistic prior** (`internal/perimeter/weights.json`,
`n: 0`, `auc: 0`) and a decoy shortcut (`Score()` raises anything with `decoy_hits > 0` to ≥ 0.95). Every claim we
make about detection — in the UI, in the video, in the Devpost write-up — is currently unmeasured. Worse, we cannot
show that the classifier is *good*, and we have no way to show that it is *bad*. This note turns that gap into five
feature candidates, all built on primitives that already exist.

---

## What already exists (the ground truth for "why viable")

| Primitive | Where | What it gives us for free |
|---|---|---|
| `perimeter.Recorder` | `gateway.go`, `-record` / `-label` flags | One JSONL line per request: `{session, label, features[10]}`. Labelled corpus, already wired. |
| `perimeter.Train` / `AUC` | `model.go` | Session-grouped 80/20 split (FNV of session id), logistic fit, held-out AUC, `Model.AUC`/`N`. |
| `Model.Contributions` | `model.go` | Per-feature signed contributions; already used to build `s.reason` in `reasonText`. |
| `GET /sessions` | `admin.go` | Per session: `risk`, `level`, `history` (60 points), `features`, `reason`, `latency_ms`, `requests`, `ua`. |
| `GET /events` (SSE) | `events` + `admin.go` | Timestamped `request`, `ladder`, `decoy_hit`, `tarpit` events — the raw material for latency and absorption. |
| `PUT /config` | `admin.go` | Thresholds and each ladder step change **live**, no restart. |
| Monitor screen | `screens/Monitor.tsx` | Already polls `/api/perimeter/sessions` and subscribes to the event feed. A new panel is additive. |
| `sentinel-perimeter train` | `cmd/sentinel-perimeter` | Fits weights from JSONL and writes `weights.json`; `weights.json` is `//go:embed`, so **activating** new weights needs a rebuild — which is exactly why replay must score in memory. |

What is missing: a corpus, any report, any notion of cost, and any way to compare two models without redeploying.

---

## Search notes (one line each)

**Bot detection evaluation and false-positive rates**
- Proof of Human Research, *Benchmarking Bot Detection Systems Against Modern AI Agents* — agent benchmarks routinely skip human false-positive measurement, which is the half we would be tempted to skip. (research.poh.org/bot-benchmarking)
- AiMultiple, *Bot Detection: 9 Anti-Bot Vendors Benchmarked* (2026) — measured block rates across 23–28 domains with 95% CIs 18.3 points wide; vendor point estimates are not comparable without the interval. (aimultiple.com/bot-detection-software)
- WebDecoy, *Bot Detection False Positives: How to Test Accuracy* — precision/recall/FPR plus the rule of three: zero errors in N human sessions only bounds the rate at ≈3/N, so “0 false positives in 24” means “<12.5%”. (webdecoy.com/blog/bot-detection-false-positives-testing-benchmark)
- DataDome, *Bot detection* — the industry frames the target as 0.01% FP because a false positive costs a sale and trust; a 1–2% FP rate is visible to users. (datadome.co/bot-detection-software)
- SANS 2025 Detection & Response Survey, via Stamus — 73% of teams name false positives their top detection challenge (64% in 2024); “more alerts” is not the metric. (go.stamus-networks.com)

**ML classifier evaluation practice for security products**
- GTK Cyber, *Evaluating Machine Learning in Security Products: A Framework* — calibration needs a few hundred confirmed positives; with small n, prefer coverage and update control, and run candidates in shadow mode. (gtkcyber.com/blog/evaluating-machine-learning-security-products)
- *Calibration Meets Reality* (arXiv 2509.23665, Sep 2025) — calibration degrades under distribution shift and single-point estimates are insufficient; cross-validation runs varied by ±0.004–0.029 ECE. (arxiv.org/html/2509.23665)
- Adaptive Security, *AI Phishing Detection False Positives* — a controlled 97.2% precision is not a production rate; alert screens should show the evidence that moved the score. (adaptivesecurity.com/blog/ai-phishing-detection-false-positives)
- CaptchaLa, *Understanding Bot Detection Metrics* (Apr 2026) — the standard reporting set is TPR, FPR, TNR and latency, not accuracy alone. (blog.captcha.la/posts/2026-04-11-bot-detection-metrics)

**Replay / shadow-mode deployment for security rules**
- Sphinx, *AML Rule Backtesting and Shadow Mode* — backtest a candidate against a fixed historical window, then run it as a champion/challenger whose alerts are logged but never routed. (sphinxhq.com/blog-posts/aml-rule-backtesting-shadow-mode)
- ThreatClaw, *Testing Sigma Rules Before Production* — TP/FP fixtures, then a real replay, then shadow: “a rule that fails any one of these tests is not ‘almost good’, it simply has not been proven yet.” (threatclaw.io/en/blog/sigma-rule-testing-validation-framework)
- *Shadow Before Enforce* — a quiet shadow log is ambiguous (harm rare, surface not probed, or detector broken); offline precision is measured on the distribution you assembled, not the one production has. (agenticlab.sunilprakash.com/patterns/shadow-before-enforce)

**How security products report model quality honestly**
- GTK Cyber (above) — publish calibration, coverage and update control with the model version; “a score that ranks well can still be useless as a probability.”
- Screenshot of practice worth copying: report `n`, the split, the interval, and the dated model version next to every number.
- TechnoLynx, *Model Drift Detection in Production AI* — separate feature drift, prediction drift and concept drift; a drift alert without attribution is “a question, not an answer.” (technolynx.com)

---

## Candidates (ranked 1 → 5 by demo value × viability)

Numbers in the demo cells are the **shape** of the output, not measured values — producing them is the work. Where a
figure appears it is a real constant from the code (`0.95` decoy floor, `0.5/0.75/0.9` thresholds, 15 × 2 s tarpit).

| Feature | What it does (one sentence) | Why viable here (existing primitive reused) | Effort | Demo value (20s) | Main risk or honest limit |
|---|---|---|---|---|---|
| **1. Assay** — detection scorecard | Records a labelled corpus of N human and M agent sessions (browser-use + scripted human passes), trains on a session-held-out split and prints AUC, precision/recall and false-positive rate at 0.5/0.75/0.9, FP per 1,000 human sessions with a 95% upper bound, and the same numbers for the hand-set prior. | `Recorder` already writes labelled feature lines; `Train`/`AUC` already do a session-grouped split; `Model.AUC`/`N` already have fields to fill; Monitor already renders `/sessions`. | M (corpus is the work: ~20 agent runs + one scripted human pass) | Monitor → **“Assay: AUC 0.93, n=44 (24 human / 20 agent); FP 1/24 = 4.2%, 95% upper bound <16%; prior model: n=0, no measurement.”** Then run one live browser-use agent and watch it land in the same band. | At n≈44 the AUC interval is roughly ±0.1 and “0 false positives” only means “<12.5%”; my “human” traffic is my own scripted browser, not users. The `decoy_hits → ≥0.95` floor flatters AUC if the corpus contains decoy hits — report AUC **with and without** those sessions. |
| **2. Ratchet** — alert budget per threshold | For each threshold, a ledger of what it costs: agent sessions caught, human sessions challenged or tarpitted, FP per 1,000 human sessions, and the delta when the threshold moves — applied live. | `PUT /config` already changes thresholds at runtime; `/sessions` already reports `level`, `risk`, `history`; `Level()` already maps risk to level. | S | Drag 0.75 → 0.9 in Monitor: **“human sessions at level ≥2: 3/24 → 0/24; agents still at level ≥1: 19/20 → 16/20.”** One gesture, one trade, no restart. | With 24 human sessions one false positive moves the rate by 42 per 1,000, so this is a decision aid, not a production FP rate; the unit is sessions (a window), never requests. |
| **3. Toll** — protection cost meter | Runs the same browsing task with the ladder off and on, and reports task success, steps and wall-clock (median of 5), added latency per level (p50/p95), requests absorbed and human sessions escalated. | `PUT /config` toggles each step live; `/events` carries a timestamp on every `ladder`/`tarpit` event; `/sessions` exposes `absorbed` and `latency_ms`; preflight already ran browser-use end to end on Tradequote. | M (harness + 10 runs) | Same prompt twice: **“clone Tradequote — ladder off: 12 steps / 38 s; on: 23 steps / 2 m 41 s; 47 requests absorbed; 0 human sessions at level ≥2.”** | browser-use is stochastic: 5 runs per arm gives a range, not a distribution — show every run and the median. The tarpit’s ~28 s drip (15 chunks × 2 s) is deliberate cost; never frame this as a speed win. “Task success” is read from the agent’s final answer and can be wrong. |
| **4. Rewind** — shadow replay of weights | Replays the recorded corpus through a candidate model and the incumbent offline and prints the champion/challenger diff per level: sessions reclassified, agents newly caught, humans newly flagged, AUC before/after. | The corpus is per-request feature vectors; `Train` returns a `*Model` that scores in memory (no `//go:embed` rebuild); `Level()` and the same thresholds give the comparison. | S–M (a `replay` subcommand or a script; no daemon) | **“New weights (trained 30, held out 14): old model missed 2 agents, flagged 2 humans; new model misses 1, flags 1; AUC 0.71 → 0.89 — on 14 sessions that is a direction, not a proven gain.”** | Replaying vectors ignores the ladder’s feedback loop: a tarpitted crawler sends fewer requests, so its later `rpm`/`interarrival_cv` would differ. Rewind measures **scoring, not behaviour**, and a 14-session hold-out cannot establish an improvement. |
| **5. Tally** — per-session explanation | For any session, shows each feature’s value and signed contribution in words, one single-feature counterfactual (“had it loaded assets, it would sit at level 1”), and the measured rate at which the top contribution matches the known cause of each attack run. | `Model.Contributions` and `reasonText` already compute the top-3 contributions that become `s.reason`; `/sessions` already ships `features` and `reason`; Monitor already renders a session row. | S | Click the flagged session: **“hit a decoy route +3.1 · no assets loaded +1.2 · no referer +0.9 → 0.95; drop decoy hits → 0.31 (level 0)”; “top contribution matched the injected cause in 9 of 10 agent runs.”** | Logistic contributions are associations, not causes; the counterfactual is a model query, not a claim about the attacker; 9/10 is 9 of 10, not “90% accurate explanations”. |

---

## Why Assay is #1

It is the only candidate that turns “Perimeter detects agents” from an assertion into a number, and it is the
prerequisite for three of the other four: Ratchet needs human and agent sessions to compute a cost, Rewind needs a
corpus to replay, and Tally needs attack runs with a known cause to check its explanations against. It reuses three
things that already work — `Recorder` writes the lines, `Train`/`AUC` already implement the session-grouped split and
the metric, and Monitor already polls the sessions endpoint — so the new work is corpus collection and one panel, not
new machinery. And its 20-second reveal is the one the demo cannot currently make: a number, the sample size behind
it, the interval around it, and the fact that the model it replaces had `n = 0`. That is also the honest framing:
it does not say the classifier is good, it says how good, on 44 sessions, minus what the decoy shortcut contributes.

---

## Rejected ideas

1. **Calibration / reliability curve now** — the risk shown in the UI is a probability, and “0.87” reads as “87% agent”.
   Tempting, but calibration is the most label-hungry measurement here: the framework above puts a stable requirement
   at a few hundred confirmed positives, and with ~44 sessions each 0.1 bin holds about four sessions, so the curve
   would be noise dressed as rigour. Keep the raw scores in the corpus and revisit when Assay has been run weekly for
   a while; the honest interim is to label the number “risk score”, not “probability”.
2. **Drift watch** — PSI/KS on the ten features versus a fixed reference window, with an alert when the traffic mix
   changes. Rejected for now: at n≈40 the statistic is dominated by noise (a browser upgrade moves `headless_hints`
   for every session at once), and a drift alert nobody can act on is worse than none. It also needs what we do not
   have yet — a stable reference window and labels that arrive late — and, per the drift literature, an alert without
   attribution (“which segment moved”) is a question rather than an answer. Rewind already covers the useful half
   (prediction distribution changes) offline.

---

## Overclaim guards (apply to every one of the five)

- Print **n and the interval** wherever a rate appears; never a bare percentage.
- **Never** say “zero false positives”. Say “0 in 24 → 95% upper bound 12.5%”.
- The human arm is **our own scripted browser**, not users. Say “human sessions”, never “users” or “customers”.
- Rates are **per session window**, not per request; mixing the two inflates every number by the request count.
- Rewind **replays scores, not behaviour**; the ladder changes the traffic it scores.
- Tally’s contributions are **associations**, not causes; the counterfactual is a what-if on the model.
- Every number shown in the UI or video comes from a named run with a date — the report should carry the corpus
  filename and the model version, and both must be re-derivable.
