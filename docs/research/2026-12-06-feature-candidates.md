# Feature candidates — what Sentinel is missing

**Date:** 2026-12-06 · **Author:** research subagent · **Status:** proposal, no code changed

The brief: find product features that are *missing* from Sentinel, not restatements of Dragnet,
Perimeter, Maze, Witness, Overclock or Vouch. Every candidate must run locally in the Wails app,
be buildable by one person in ≤2 days on top of the existing primitives, avoid destructive or
hidden behaviour, and show a number that comes from a real measurement.

Method: read the design doc, `WORKFLOW.md`, the six built packages and the handoff notes; then
searched 2025–2026 literature and vendor pricing. Sources are numbered at the end.

---

## 0. What the codebase already gives us (and what it does not)

Only the primitives that a new feature can reuse:

| Primitive | Where | What it actually provides |
|---|---|---|
| Event bus + SSE | `internal/events` | `request / score / ladder / decoy_hit / canary_served / tarpit`, session, path, risk, level, reason |
| Gateway | `internal/perimeter/gateway.go` | per-session window, 10-feature model, sticky ladder 0–3, tarpit, HTML decoy-link injection, HMAC session cookie, optional JSONL recorder |
| Signed decoy bundle | `internal/maze` + `perimeter/maze.go` | Ed25519-signed honest files (`AGENTS.md`, `llms.txt`, `robots.txt`) and decoy routes; signature verified before serving |
| Witness | `internal/witness` | SHA-256 over canonical subject + canaries, RFC 3161 TSA, Rekor entry, offline verify, changed-file list |
| Licence | `internal/overclock` | Ed25519 `ovc1.<payload>.<sig>` tokens; plans, expiry, feature gates; offline verify |
| Vouch | `internal/vouch` (working tree) | short-lived Ed25519 `vch1` verified-client token: user, tier, session, expiry |
| Store | `internal/store` | SQLite: apps, findings, sessions, events, canaries, witness, licences; `canaries` table is defined but nothing writes it yet |
| Dragnet | `internal/dragnet` | folder/URL scan, six finding categories, LLM triage with redaction, autofix |
| LLM client | `internal/ai` | one OpenAI-compatible client, redaction, JSON-schema replies, cloud/BYO/Ollama |

Gaps that shape the ideas below, stated plainly:

- **Tripwire, Lineup, Nightscope and Carbon are `doc.go` only** (Vouch landed in the working
  tree while this note was written). There is no canary generator, no decoder, no crawler and no
  hardening pipeline. Any candidate that needs canaries must include the smallest viable
  `tripwire.Generate/List` (already specified as L2 in `plans/lead/02-tripwire.md`), or it does
  not work.
- **Gateway events are published to the bus but never persisted.** Nothing writes the `events`
  or `sessions` tables from the live path; the only durable record is the optional JSONL
  `Recorder`. A feature that reports on history needs a subscriber that writes those rows.
- **Vantage has no scheduler.** Nightscope's scheduler is planned for Nucleus; a local
  `time.Ticker` is enough for a demo but is not a production scheduler.
- **No robots.txt parser and no crawler-identity map.** Maze *writes* directives; nothing
  *reads* them back.
- **Maze canaries are placeholders** (`maze.PlaceholderCanaries`) and Witness is called with a
  `nil` canary list. The marks Nightscope would search for do not exist yet.

---

## 1. What the literature and the market say

### 1.1 Agent detection works, but not from HTTP headers alone

The strongest 2026 result is multi-layer: request timing, TLS/JA4, HTTP headers and browser
behaviour together reach **97% accuracy** separating agents, legacy crawlers and humans, and the
authors are explicit that **no single layer is sufficient** [1]. A separate measurement of seven
AI browsing agents found that **only one of seven was detected by existing industrial bot
solutions**, and that browser fingerprints can be *identical* to a human's; typing, scrolling and
mouse behaviour are what separate them [3]. A stress test with coordinated evasion finds that
some agents bypass every evaluated defence, and that "stealth" agents are not necessarily harder
to detect [4]. HUMAN's own write-up says agent traffic is detectable today mainly because agents
still run through known automation engines, and that enforcement should follow intent and impact
rather than origin [5].

Implication for Sentinel: Perimeter's ten HTTP-level features are a real but partial signal. Any
feature that claims *attribution* ("this was browser-use") from headers alone would be
overclaiming. A feature that reports **declared identity** and **behavioural class** separately is
honest and still useful.

### 1.2 Defensive prompt injection works technically, and is the wrong product for us

"Ghosts in the Markup" combines character-level HTML obfuscation with hidden CSS prompt injection
and reports near-zero extraction (0.6% exact match) at the cost of a ~1,773% larger document [6].
WebCloak reports LLM-scraper recall falling from 88.7% to 0% [7]. AutoGuard triggers model refusal
with defensive prompts and evolves them against a presumed attacker [8]. WASP shows injection
success varies enormously by model and scaffolding (0–29% end-to-end on the tested agents) and
that a defensive system prompt is the more reliable mitigation [9].

Implication: the technique is real, but every strong version depends on **hidden** content (CSS
`display:none`, invisible characters). Sentinel's anti-goals forbid exactly that, and for good
reason: hidden instructions in agent-facing content are an accessibility and trust problem, and
they are one diff away from being removed. We should not build a better injection; we should
measure the honest tier we do ship.

### 1.3 Code watermarks are fragile — which makes "survival" the product

The first systematic robustness study of LLM code watermarks finds that semantics-preserving AST
edits (rename, dead-code insertion, try/catch wrapping) drop true-positive detection **below 50%
in many cases** [10]. Work on refactoring attacks against plagiarism detection shows that
token-based detectors need graph normalization (Nocte) to stay useful, and that naive detectors
lose most of their separation under automated refactoring [11]. On the dataset side, commercial AI
code generators do produce clones and do so *stably* [12], while DeCoMa shows code-dataset
watermarks can be detected and purified at 100% recall across 14 schemes [14]. LLM deobfuscation
benchmarks show modern models simplify obfuscated JS well, though execution correctness still
fails often (37.4% average execution failure) [15].

Implication: a canary is not a property, it is a *hypothesis* about what a copier will keep. The
honest product is not another mark; it is a measurement of **which marks survive the copy paths
that actually happen** (build, minify, LLM rewrite, client codegen). That is missing from every
commercial product I found, and it is the natural bridge between Tripwire and Nightscope.

### 1.4 Clone detection is evidence, not verdict — especially for Type-4

A 2026 mapping of 28 LLM-based clone-detection studies finds gains on Type-3/4 but persistent
prompt sensitivity and weak Type-4 performance [13]. A fork study reports the best code model at
**0.74 precision / 0.60 recall** for Type-4 clones and concludes it is "unsuitable for production
use due to high false negative rates" [13a]; a controlled study measures GPT-4 recall at **0.23**
on low-similarity Type-4 pairs and shows identifier names measurably bias the judgement [13b].
Classical detectors with good normalization remain competitive on AI-generated clones [13].

Implication: Lineup's "evidence + confidence, never verdicts" stance is correct, and a **hybrid**
(classical normalization first, LLM adjudication second) is the only defensible design. A feature
that sells "AI clone detection" as a verdict would fail a skeptical judge.

### 1.5 Consent signals are widely published and widely ignored

`llms.txt` is present on about **2.1% of sites** and no major model provider has committed to
reading it; Google's Mueller is on record that AI services do not even request it [17][18].
Cloudflare's Content Signals policy is deployed on **3.8 million domains** [16], and RSL 1.0 (a
machine-readable licensing layer inside robots.txt) launched in December 2025 with 50+ publishing
partners [19]. Cloudflare's pay-per-crawl tollbooth produced **over 1 billion HTTP 402 responses a
day**, but third-party analysis estimates the actively monetizing subset in the low tens of
thousands and finds **the large majority of 402s are simply declined** [20]. In June 2026,
**52% of crawler requests were for AI training**, up from 22% a year earlier, and ClaudeBot crawled
roughly **23,900 pages per referral** in Q1 2026 [20].

Implication: publishing a policy is cheap and nearly universal; **knowing who ignored it** is the
missing product. A billing gate is a bad hackathon bet (most crawlers decline, and payments are a
non-goal), but a **compliance ledger** is a good one: it turns the signals Sentinel already writes
into evidence a small developer can actually use in a licensing conversation or a takedown.

### 1.6 Provenance is maturing, and local-first is the differentiator

Rekor v2 went GA in October 2025, is cheaper to run, and the ecosystem now has log-monitoring
tooling (rekor-monitor) for unexpected entries [22]. Sigstore provenance is default or opt-in in
npm, PyPI, Maven, JSR and others [22]. SLSA adoption is still slowed by "complex implementation"
and "unclear communication" across 1,523 GitHub issues [22]. Existing provenance is built for
*artifacts and CI*, not for "what my web app served and which marks it carried".

Implication: Witness's no-upload, folder-or-URL, canary-aware bundle is genuinely different from
Sigstore for an indie developer. The missing piece is not another log; it is **continuity** — the
proof that the thing you witnessed is still the thing you are serving.

### 1.7 What the market charges

| Product | Published price | What it covers |
|---|---|---|
| DataDome Bot Protect Essentials | **$3,830/mo** ($45,960/yr), ≤100M req/mo | bot + AI-agent detection, managed SOC |
| HUMAN Security | **$93,600/yr**, <20M req/mo | bot defence + AI-agent classification |
| Prosopo Protect | **$23,880/yr** | bot defence with a readable block reason |
| Jscrambler Code Integrity | **$25k–$75k/yr** (public-sector price list) | JS obfuscation + runtime protection |
| Dotfuscator Professional | **~$2,495–$4,250/yr** per developer | .NET obfuscation |
| Cloudflare Bot Management | Business $250/mo; full Bot Management is an Enterprise add-on | edge bot control |

Sources: [21]. The gap Sentinel aims at (a solo developer who will not spend $25k) is real, and
Overclock at ~$9/mo is a 250×–400× cut against the enterprise tiers (still 23× against
Dotfuscator). That does not excuse a feature that cannot show a
number; it does mean the feature should be **operational** (monitoring, evidence, measurement),
because that is what the expensive products actually sell.

---

## 2. Five candidate features

Effort legend: **S** = 1–2 half-days, **M** = 3–4, **L** = 5–6, for one person, including the
smallest UI and a test. All example numbers below are *targets for the demo run*, not measured
results; the UI must render only values the run produced.

| Feature | What it does (one sentence) | Why it is viable here (which existing primitive it reuses) | Effort | Demo value (20 seconds) | Main risk or honest limit |
|---|---|---|---|---|---|
| **Mark Survival Funnel** | Pushes the canaries Tripwire plants through the copy paths a cloner actually uses — production build, minify/obfuscate, an LLM rewrite of the three most valuable files, an OpenAPI-to-client codegen — and reports which marks survive each step and which are already dead. | `canaries` table + Maze's canary shapes; `ai.Client` for the rewrite; `witness.Digest` binds the mark set to a snapshot; esbuild/Vite already in the demo apps; SQLite for run history. Depends on the planned `tripwire.Generate/List` (L2), which is 30–60 lines. | **M** | A funnel: 10 planted → 10 built → 4 after minify → 7 after LLM rewrite → 5 in the generated clone. Split screen: the rewritten pricing file with the surviving `SKU BM-7741-Q` highlighted, and the finding "data marks in strings survive; the 3 function-name marks never reached the bundle at all because the decoy module was tree-shaken". | One pipeline is not every copier, the LLM rewrite is stochastic, and the rewrite prompt is itself a variable. Report n, model, prompt and tool versions, run both a verbatim-rewrite and a clean-room prompt, and call the result a **lower bound**. A determined human who knows the mark can remove it — that is the point of measuring, not denying. |
| **Consent Ledger** | Parses the robots.txt/Content-Signals that Maze publishes, classifies every gateway request against the rules for its *declared* crawler, and produces a signed report of who ignored which directive. | Perimeter's per-session window and `sessions.UA`; the `events` table (needs a small subscriber to persist bus events); `maze.HonestFiles` robots.txt; Witness's Ed25519 key to sign the report; a Vouch-verified session is the closest available human control. | **S** | A browser-use run sending `GPTBot` hits `/api/internal/materials`; the ledger flips to "declared GPTBot: 9 of 12 requests disallowed, 2 decoy hits"; click **Sign report**, then verify it offline and change one byte to show it fail. | The UA is self-declared and trivially spoofed, and robots.txt binds only crawlers that choose to comply. Never call it attribution or a legal violation; say "the identity you declared ignored the directive you published", and show behavioural class separately. Small n on a demo app. |
| **Trap Lab** | Runs the real browser agent against your own app N times with protections off and on, and reports requests absorbed, task success rate, and false positives on a human baseline. | Perimeter's ladder + Maze decoys + the event stream; the `browser-use` harness from preflight P5; `ai.Client`; Witness signs the run report; a Vouch-verified headed session is the human control. | **L** | Split screen, same task, 3 runs each: agent finishes in 11 requests with Maze off, burns 47 requests and fails 3/3 with it on; a headed human run gets real content 1/1 and sees no decoy. | Nondeterministic, one framework and one task, and "gave up" is a judgement. Pre-register success (canary present in output or a task assertion), run n=5, record a backup take, and never generalise from one agent. |
| **Mark Watch** | On a schedule, fetches the deployed bundle and API responses, checks the canary set is still present and the bytes still match the last witness, and alerts on the first disappearance or drift. | `witness.SnapshotURL` + `Digest` + `tripwire.List` + the store; a local `time.Ticker` now, Nightscope's scheduler later. Needs one small extension: `SnapshotURL` today hashes only the page HTML, so Mark Watch must also fetch the referenced JS assets. | **S** | Redeploy with the decoy module tree-shaken; within one cycle the timeline reads "12/12 → 9/12 marks, 1 file changed", with the exact missing SKU and the deploy time. | Only checks what you point it at; CDN caches and stale deploys can lie; a mark can be present but never reached. Alert on **disappearance** and diff against the last good run, not on every change, or it becomes noise. |
| **Licence Desk** | Answers a declared AI crawler with a machine-readable licence offer (HTTP 402 + RSL-style terms), issues a signed access token to anyone who accepts (free for research, paid for commercial), and records every request made under it. | Perimeter's gateway; Overclock's Ed25519 `Issue/Verify` (same shape, separate token prefix); Maze's honest files as the terms; the event stream for the ledger. | **M** | `curl` gets `402` + a JSON offer; paste the token; the same request returns `200`; the ledger shows "1 licensed crawler, 214 requests, 0 ignored directives" and "17 unlicensed sessions declined". | Adoption is the whole game: Cloudflare reports >1B 402s/day and most are declined, and payments are a non-goal. Frame it as **consent + audit**, not revenue; the number to show is the refusal rate, not dollars. |

---

## 3. Ranking

Scores are 0–10 and deliberately coarse; product = demo × viability.

| Rank | Feature | Demo | Viability | Product | One-line reason |
|---|---|---|---|---|---|
| **1** | Mark Survival Funnel | 8 | 9 | **72** | Every other promise depends on a mark that still exists after copying. |
| **2** | Consent Ledger | 7 | 10 | **70** | Pure observation of data the gateway already sees; no model, no flake. |
| **3** | Trap Lab | 10 | 6 | **60** | Best live moment, but one agent and one task prove less than they look. |
| **4** | Mark Watch | 6 | 9 | **54** | Cheap, continuous, and catches a silent failure the lab cannot. |
| **5** | Licence Desk | 7 | 7 | **49** | Right market direction, wrong claim; it collects refusals more than revenue. |

**Why #1 wins.** Sentinel's whole chain — Nightscope searching, Lineup decoding, Witness recording
— assumes the canary is still in the copied artifact. The literature says that assumption is weak:
simple semantics-preserving rewrites drop code-watermark detection below 50% in many cases [10],
and LLM deobfuscation now simplifies obfuscated JS better than classical baselines, though its
execution correctness still fails often [15]. A product that ships marks
without measuring their survival is selling a hope. The Survival Funnel turns that weakness into
the feature: it runs the same transformations a copier runs, reports `k/n` survivors per
transformation, and tells the user which *shape* of mark to plant (data values in paths the copier
must keep, not exported function names the bundler renames). It is also the most reliable demo:
the build and minify steps are deterministic, the model call is bounded to three files, and the
number changes when you change the mark shape — which is exactly the kind of "does that actually
work?" answer a skeptical judge is asking for. #2 is close because it is nearly free and
market-relevant, but it measures someone else's behaviour; #1 measures whether *our own* product
works, which is the more important question for a security tool.

Why the others sit where they do:

- **#2** is the best value per half-day and the most honest answer to "robots.txt is ignored". It
  loses to #1 only because a compliance report is an observation, not a capability.
- **#3** has the highest demo ceiling and should be built if there is a spare day, but it can flake
  on stage and it measures one agent on one task. It is a validation tool, not a guarantee.
- **#4** is the natural subscription feature (continuous monitoring) and pairs with #1: the lab
  proves a mark survives a copy, the watch proves it survived *your own deploy*.
- **#5** is the weakest claim. Cloudflare's own numbers show pay-per-crawl mostly collects
  refusals, so a demo that implies revenue would be dishonest. Keep it as a consent/audit
  mechanism or cut it.

---

## 4. Two ideas I rejected

**Rejected: booby-trapped decoys / anti-copy payloads.** The tempting version is decoy code that
breaks a copier's build, a prompt that makes an agent delete its own output, or AutoGuard-style
refusal injection [8]. It fails on three counts. It is destructive or hidden, which violates the
design's anti-goals and raises CFAA §1030(a)(5)(A) exposure; it only works against a careless
strawman (a copier who diffs the bundle sees the payload, and WASP shows injections are unreliable
across models [9]); and it cannot produce an honest number, because the interesting outcome
("the copier's build failed") happens on someone else's machine, which we must not touch or track.
The same reasoning rules out hidden-Unicode watermarks in agent-facing files: they are invisible
to the human reviewer, which is exactly the failure mode Maze's linter exists to block.

**Rejected: agent-framework attribution ("this was browser-use").** The 97% multi-layer result [1]
depends on TLS/JA4, IP reputation and browser/behavioural signals (mouse, keystrokes, scroll) that
a Go reverse proxy never sees. FP-Agent found browser fingerprints can be identical between agents
and humans, and only one of seven agents was caught by existing industrial tools [3]. Building
attribution from UA + ten HTTP features would overclaim, could mislabel a human customer or a
competitor, and is trivially spoofed. The honest version is already inside #2: report **declared
identity** and **behavioural class** as separate columns, and never merge them into a name.

Also considered and deliberately not picked: a public origin-claim page (Witness + Rekor already
proves priority; the missing piece is continuity, which is #4), and pay-per-crawl billing (the
market data says most crawlers decline [20], and payments are a non-goal; #5 keeps only the
consent and audit parts).

---

## 5. Build notes and measurement rules

- **Shared dependency:** #1, #2 and #4 all need `tripwire.Generate/List` and a real canary row in
  the `canaries` table. Build that first (it is already L2), or none of the numbers mean anything.
- **#1** must log: mark id, carrier type (identifier / string / route / field), transform name and
  version (`vite 7.x`, `esbuild 0.2x`, model id), n marks, survivors, and the generated artifact
  hash. The funnel is only honest if the transform is reproducible from the log.
- **#2** must log: declared UA, matched robots group, path, allowed/disallowed, rule source
  (`robots.txt` line), timestamp, session. Sign the canonical JSON, not the pretty-printed file.
  Report both the raw count and the denominator; "9 disallowed" means nothing without "of 12".
- **#3** must pre-register the task, the success check and the run count before the first run. A
  run that is judged successful after watching the output is an anecdote, not a measurement.
- **#4** must store the last *good* digest and canary set, and alert on transition only. Every
  alert should name the file, the mark and the first-seen time.
- **#5** must not imply payment. If a token is issued, it should say who issued it, what it
  permits, and when it expires; the report should count refusals as the primary number.
- **All five:** the UI shows `n`, the timestamp and the source of every number, in the same style
  as Perimeter's AUC and Dragnet's score. No number from a blog post goes on screen; market
  figures belong in the write-up, not the dashboard.

---

## 6. Sources

1. D. Kang et al., *Whose Agent Are You? Multi-Layer Fingerprinting and Attribution of Autonomous Web Agents*, arXiv:2606.20910, Jun 2026. <https://arxiv.org/html/2606.20910>
2. *On the Internet, Nobody Knows You're an LLM Bot: Unmasking Web Agents with Multi-Layer Fingerprinting*, arXiv:2606.30119. <https://arxiv.org/html/2606.30119>
3. *FP-Agent: Towards Fingerprinting AI Browsing Agents*, IMC '26, DOI 10.1145/3777912.3847600. <https://dl.acm.org/doi/10.1145/3777912.3847600>
4. P. Nilforushan et al., *Are Web Agents Still Detectable? Stress-Testing Bot Defenses with Coordinated Evasion*, arXiv:2611.31962, Nov 2026. <https://arxiv.org/html/2611.31962>
5. HUMAN Security, *AI Agent Detection: Signals, Tools & Best Practices*, Apr 2026. <https://www.humansecurity.com/learn/blog/ai-agent-signals-traffic-detection>
6. W. Brach et al., *Ghosts in the Markup: Techniques to Fight LLM-Powered Web Scrapers*, FRUCT 2025, DOI 10.23919/FRUCT65909.2025.11008269. <https://fruct.org/files/publications/volume-37/fruct37/Bra.pdf>
7. X. Li et al., *WebCloak: Characterizing and Mitigating Threats from LLM-Driven Web Agents as Intelligent Scrapers*, S&P '26; artifact Zenodo 17374104. <https://zenodo.org/records/17374104>
8. S. Lee, S. Park, *AutoGuard* (defensive prompt injection), ICLR '26 submission; reported by The Register, Nov 2025. <https://www.theregister.com/software/2025/11/21/boffins-build-ai-kill-switch-to-thwart-unwanted-agents/>
9. *WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks*, arXiv:2504.18575. <https://arxiv.org/html/2504.18575>
10. T. Suresh et al., *Is the Watermarking of LLM-Generated Code Robust?*, arXiv:2403.17983v4, Aug 2025. <https://arxiv.org/html/2403.17983v4>
11. R. Maisch et al., *Same Same But Different: Preventing Refactoring Attacks on Software Plagiarism Detection* (Nocte), arXiv:2510.25057, ICSE '26. <https://arxiv.org/pdf/2510.25057>
12. *An Empirical Study of Code Clones from Commercial AI Code Generators*, PACMSE 2025, DOI 10.1145/3729397. <https://dl.acm.org/doi/full/10.1145/3729397>
13. *A systematic mapping study on the research landscape of LLM-based code clone detection*, 2026; *Semantic Code Clone Detection: Are We There Yet?*, arXiv:2606.25272. <https://arxiv.org/html/2606.25272>
13a. *An LLM-based Technique for Detection of Code Clones Across Open Source Microservice Repository Forks* (Codestral-22B, precision 0.74 / recall 0.60), Research Square, Oct 2026. <https://assets-eu.researchsquare.com/files/rs-11181478/v1_covered_f25206ac-7ad2-4597-a853-37a7000759b9.pdf>
13b. R. Inoue, *Impact of Identifier Names and Syntactic Similarity on LLM-Based Type-4 Clone Detection*, Osaka University thesis, Feb 2026 (cites GPT-4 recall 0.23 on low-similarity Type-4 pairs). <http://sel.ist.osaka-u.ac.jp/lab-db/Mthesis/archive/179/179.pdf>
14. *DeCoMa: Detecting and Purifying Code Dataset Watermarks through Dual Channel Code Abstraction*, PACMSE 2025, DOI 10.1145/3728952. <https://dl.acm.org/doi/abs/10.1145/3728952>
15. G. Chen et al., *JsDeObsBench: Measuring and Benchmarking LLMs for JavaScript Deobfuscation*, CCS '25, DOI 10.1145/3719027.3744871; *CASCADE*, arXiv:2507.17691. <https://arxiv.org/html/2506.20170>
16. Cloudflare, *Giving users choice with Cloudflare's new Content Signals Policy*, Sep 2025. <https://blog.cloudflare.com/content-signals-policy/>
17. HTTP Archive, *Web Almanac 2025 — SEO* (llms.txt adoption 2.13% desktop / 2.10% mobile). <https://almanac.httparchive.org/en/2025/seo>
18. Search Engine Land, *Does llms.txt matter? We tracked 10 sites to find out*, Jan 2026. <https://searchengineland.com/does-llms-txt-matter-467740>
19. *RSL 1.0 has arrived*, The Verge, Dec 2025; Digiday, *More publishers join RSL's AI content licensing efforts*, Nov 2025. <https://www.theverge.com/news/841222/rsl-licensing-ai-spec-launch>
20. Cloudflare, *Pay Per Crawl* docs and *Content Independence Day, one year on*, Jul 2026; *No Free Crawl: What AI Access to the Web Actually Costs in Late 2026*, Nov 2026. <https://developers.cloudflare.com/ai-crawl-control/features/pay-per-crawl/what-is-pay-per-crawl/>
21. DataDome pricing; Prosopo bot-management comparison; Jscrambler G-Cloud price list; Dotfuscator pricing. <https://datadome.co/pricing> · <https://prosopo.io/compare> · <https://www.jscrambler.com/pricing>
22. Sigstore, *Rekor v2 GA*, Oct 2025; Trail of Bits, *Catching malicious package releases using a transparency log*, Dec 2025; InfoQ, *Supply Chain Security: Provenance Tools Becoming Standard*, Aug 2025. <https://blog.sigstore.dev/rekor-v2-ga> · <https://blog.trailofbits.com/2025/12/12/catching-malicious-package-releases-using-a-transparency-log>
