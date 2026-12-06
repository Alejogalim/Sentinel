# Evidence and legibility — five feature candidates

**Date:** 2026-12-06 · **Author:** research subagent · **Status:** proposal, no code changed

The brief: Sentinel's weakest link is not detection. A developer cannot act on what we find, and a
judge cannot see the value in 20 seconds. Find features that fix one or both, without repeating
Mark Survival Funnel, Consent Ledger, Trap Lab, Mark Watch or Licence Desk, and without
restating Dragnet, Perimeter, Maze, Witness, Lineup or Vouch.

Method: re-read the design doc, `WORKFLOW.md`, the built packages and the Dragnet notes; searched
2025–2026 developer-security UX research, SCA/SBOM tooling design, procurement evidence practice,
exposure-management products, CI gating and reproducible-scan tooling. Sources are numbered at the
end, one line each.

---

## 0. What the research says, in four lines

1. **Detection is the commodity; resolution is the product.** Snyk's own DX write-up states it
   plainly ("detection is not the product, resolution is") and describes moving from a findings
   dashboard to fix-first PRs because developers never visited the dashboard [5]. Snyk's default
   auto-fix threshold is now a risk score of 700, and its vulnerability list groups by *upgrade*
   so a user sees how many issues one change buys [6][7].
2. **Findings without context and a next step get ignored.** The 2025 USENIX SCA study (20
   developer interviews) finds alerts "too generic", missing reachability and exploitability
   context, with triage done by hand [1]. A 12-participant study of alert reasoning ranks the
   reasons developers ignore a warning: perceived false positive 23.3%, deadline pressure 20%,
   looks low-impact 16.7%, unclear message 13.3%, no explanation 13.3%, unsure how to fix 10% [3].
   At npm scale, issues with a known fix get handled; issues without one do not, even with a
   reproduction [2]. A Microsoft case study of 195 banned APIs found 84% of deviations were
   conscious, with the developer writing down a rationale — so the fix advice has to be worth
   arguing with, not just present [4].
3. **Gates must read only the change.** The clearest field note is from a scanner's own docs:
   failing CI on the whole backlog "blocks every future change until the backlog is cleared —
   which usually means the gate gets disabled instead" [16]. A sibling tool makes the rule explicit:
   a gate should read what the change introduced and nothing else, and it warns about comparing a
   tree against itself [17].
4. **Evidence is accepted when it is scoped, linked to a retest, and honest about limits.**
   Procurement material rewards a finding → change → retest chain with the same reference on each
   page, and says to redact only what you must so the reviewer can still assess the answer [11].
   Reviewers ask for an attestation letter or executive summary first, and explicitly do not need a
   working exploit [12]. GitLab's TPRM standard treats an unresolved High/Critical finding *with no
   remediation plan or date* as the deficiency [10]. On the tool side, scanner outputs disagree
   enough that a report should not exceed its instrument [21], and a signed scan bundle only proves
   a scan happened — not that it was correct, and not who ran it unless the signature is
   identity-bound [23].

Design consequence: the winning features are **decision artifacts**, not dashboards. Each one below
produces something a person can act on or hand to someone else, and each one carries its own limit
on the same screen as its claim.

---

## 1. Five candidates

Effort legend: **S** = 1–2 half-days, **M** = 3–4, **L** = 5–6, for one person, including the
smallest UI and a test. Numbers in the demo column are *targets for the demo run*; the UI must show
only values a run produced, with n, tool version and artifact hash next to them.

All five are deliberately **not** the existing autofix: today Dragnet applies one patch at a time
and reports the score after it (StudyForge source `17/100 → apply → 43/100`, per
`plans/teammate/01-dragnet.md`). Fix Payoff is a portfolio decision over all findings; Copier's Eye
is a reader of the scan's own artifacts; Commit Gate is enforcement outside the app; Attestation
Sheet is an outward-facing claim; Plain Severity is the sentence a non-expert reads.

| Feature | What it does (one sentence) | Why viable here (existing primitive reused) | Effort | Demo value (20s) | Main risk or honest limit |
|---|---|---|---|---|---|
| **Fix Payoff** | Turns the last scan into an ordered plan where every fix shows the score it *actually* buys, measured by applying each patch alone in a throwaway worktree and re-scanning, plus files touched and minutes. | Dragnet already emits unified diffs, applies them on a branch and re-scans (verified 17 → 43); the store holds findings; score weights are rule constants, so a rule-finding delta is deterministic. | **M** | Seven findings collapse to three ranked rows. Click "move the key to the server": 17 → 43 in ~9 s, the row reads "+26 · 2 files · ~4 min", the plan re-orders, and the rows that need a human edit read "not measured — needs a design change". | The score is our rubric, not risk. Deltas are **marginal and do not sum** — say so and re-scan after every step. URL scans cannot be patched, so they show no delta. A fix can clear the finding while the deployed build stays dirty until redeploy. |
| **Copier's Eye** | A read-only side-by-side view of exactly what an unauthenticated visitor can retrieve — rendered DOM, the bundle with names restored from source maps, the API map, embedded prompts — with every pane linked to the finding and to the byte it came from. | Dragnet URL mode already collects the page, same-host scripts, source maps, endpoint strings and redacted triage chunks; this is a viewer plus deep links, no new detection. | **M** | Paste Tradequote's URL; ~6 s later the right pane shows `priceLine()` with the 1.5/4/7% ladder and `POST /api/quotes`. Click the function: "found at `dist/assets/index-*.js`, offset 41,208; map restores `src/lib/pricing.ts`." | Retrievability ≠ exploitability — every pane must say "reachable without signing in; not a demonstrated exploit". One route, one anonymous session. Without source maps you get bytes, not names, and the view must say so rather than invent them. Server-side and authenticated surfaces are out of scope. |
| **Attestation Sheet** | A one-page, scoped, signed statement of what was scanned at which commit, which checks ran, what was found by severity, what was excluded, and how to verify it offline. | Witness already canonicalises a subject, signs with Ed25519 and verifies offline; Dragnet supplies counts and exclusions; `ai.Redact` keeps secrets out. Lineup's pack is for a dispute; this is for a buyer or reviewer. | **M** | Open the sheet, click Verify: "signature ok · commit 4f2a1c · 37 files · rule set r2026-12-06 · 0 critical open". Edit one count: verification fails and names the field. The footer lists the three things it does not prove. | Reviewers accept SOC 2 / pen-test reports, not vendor scans — call it supplementary evidence of one claim at one commit, never "compliant" or "secure". A signature proves our key produced it, not that the scan is right [23]. AI-triaged findings are excluded from the hash or marked "not re-derivable" [21]. A clean sheet covers only what the rules can see. |
| **Commit Gate** | A CLI mode that fails a build only on findings the change introduced, against a committed baseline, and emits SARIF for the code host. | Dragnet's rules are fast and deterministic and already return structured findings; a baseline is a JSON file of fingerprints; the module already builds three binaries. | **S** | Add a key to `src/config.ts` on a branch: 4 s later the gate exits 1 with file:line and "1 new critical (7 existing not gated)". Delete it: exit 0. | Rule-only detection means green is "no rule fired", not "safe". The baseline must be pinned to a rule-set version or an upgrade floods the diff. Gate on new findings only, or the gate gets disabled [16]. A PR that edits the baseline can weaken it unless the base branch's copy is authoritative [17]. |
| **Plain Severity** | Rewrites each finding as one fixed four-part sentence — what a copier gets, what it costs you, the smallest fix, what this does not prove — with a jargon lint that blocks unexplained terms. | Dragnet already carries why/fix text; the LLM client does JSON-schema replies; templates are fixed strings with slots, so the model fills slots instead of inventing claims. | **S** | The Tradequote pricing finding flips from "HIGH · client-side business logic" to: "Anyone can read your quote maths in the browser; a competitor could copy the discount ladder and undercut you this week. Fix: move `priceLine` behind `/api/quote` (2 files). This does not prove anyone has copied it." Then the pilot: 5 of 5 readers could say what was at risk, vs 2 of 5 for the raw text. | n=5 is a pilot, not evidence. The model can drift into overclaiming, so slots come from a reviewed table and any unlabelled claim fails the lint. Readability scores are weak proxies. Jargon cannot be banned outright — only left unexplained [19][20a]. |

---

## 2. Ranking

Scores 0–10, deliberately coarse; product = demo × viability. Tie-break, fixed in advance: the
demo that needs the least narration wins.

| Rank | Feature | Demo | Viability | Product | One-line reason |
|---|---|---|---|---|---|
| **1** | Fix Payoff | 8 | 8 | **64** | The only idea that answers "what do I do first, and what does it buy" with a number that moves on screen. |
| **2** | Copier's Eye | 9 | 7 | **63** | The strongest 20-second moment: a judge sees the leak as a copier sees it. |
| **3** | Attestation Sheet | 8 | 7 | **56** | Turns a scan into an artifact a third party can check — and tamper-demo. |
| **4** | Commit Gate | 7 | 8 | **56** | Cheapest real-product signal; demo is a terminal, so it needs one line of narration. |
| **5** | Plain Severity | 6 | 9 | **54** | Highest value per half-day, weakest visual; do it if a day is spare. |

**Why Fix Payoff is #1.** It is the shortest path from "we found seven things" to "do this one,
it buys 26 points and four minutes", which is precisely the gap the angle names. It is also the
lowest-risk build on the list: the apply → re-scan loop already exists and is measured in the
Dragnet notes, the scoring weights are constants, and the new work is sandboxing each fix
separately, recording the delta, and refusing to guess where a re-scan cannot see the change. That
refusal is the feature — it tells a non-expert which rows are measured and which are opinions,
which is exactly what the SCA interviews say is missing [1][3]. It also satisfies the market
direction: Snyk reworked its default view around the *cost/benefit of one upgrade* because
developers fixed more that way [6], GitHub ships EPSS precisely so users can ignore the 90% of
alerts below 0.95% likelihood [8], and the 2025 risk-and-exposure market guide says board reporting
has moved from activity counts to measured risk reduction [14]. Fix Payoff is the hackathon-scale
version of that same move: one ordered list, one measured delta per row, and an explicit statement
that the numbers are marginal. It loses to Copier's Eye on pure spectacle and beats it on
everything else — it can be built and rehearsed in the time left, and it can fail only in ways the
UI already declares.

Where the rest sit:

- **#2 Copier's Eye** is the best thing to *watch*. It loses #1 only because the viewer must be
  careful to say "retrievable, not exploitable"; that sentence is the difference between a credible
  demo and an overclaim, and it is one careless screenshot away from being dropped.
- **#3 Attestation Sheet** is the only candidate that produces something a customer keeps. It sits
  below the top two because the hard part is not cryptography (Witness has it) but scope wording,
  and because a reviewer may reasonably say "this is not a pen test" [10][12].
- **#4 Commit Gate** is the most professional-looking feature per hour and the most likely to be
  used after the hackathon; it ranks fourth because a build going red is a weaker 20 seconds than a
  leak appearing on screen.
- **#5 Plain Severity** is the cheapest and the easiest to defend; it ranks last because the demo is
  a text transformation plus a five-person pilot, and five people is a signal, not a result.

---

## 3. Two ideas I rejected

**Rejected: a public "Sentinel score" badge for the developer's site.** The tempting version is a
shareable badge — "87/100, scanned by Sentinel" — because it is cheap, viral and reads instantly.
It fails because our 100 − weights score is an internal rubric, not a validated measure of
exposure: it ignores server-side logic, authentication and everything the rules do not model, and
the weights were chosen to make a demo legible. Publishing it invites exactly the false assurance
the design doc forbids, a security reviewer cannot audit it, and a badge is trivially copied and
then points at nothing. The honest alternative is already #3: a scoped sheet that names checks,
counts, commit and exclusions, and says what it does not cover.

**Rejected: an autonomous "fix everything" agent that rewrites the repo unattended.** Dragnet's
autofix covers three mechanical kinds (sourcemap flag, credential to env, whole-line `console.log`);
the findings that matter most — client-side pricing, leaked prompts, an endpoint map — need design
decisions and can change behaviour. An unattended multi-file rewrite on a user's repo is the
fastest way to lose the trust the rest of the product is asking for, it cannot be verified inside a
demo window, and cloud triage of source already requires previewed consent per call. The
defensible version is #1: propose, measure, let the human apply. (This is also why the repo's own
autofix refuses a dirty tree and deletes a branch when a patch fails.)

Also considered and not picked: a hosted share link for redacted reports (it puts derived source on
our server, against the local-first decision, and duplicates #3 offline); a "clone cost" calculator
that estimates what a copier saves (no honest basis for the number); and a security-questionnaire
autofiller (it would answer questions we cannot evidence, which is the failure mode #3 is built to
avoid).

---

## 4. Honesty rules these five share

- Every number on screen carries n, the tool/rule-set version and the artifact hash (or the words
  "estimate" and the reason).
- Marginal measurements are labelled marginal. "Apply A and B, rescan" is the only additive claim
  allowed, and it is a new run, not a sum.
- A claim never exceeds the instrument: rules see strings and structure, not authorisation; a
  signature covers bytes, not correctness [21][23].
- Every artifact names what it does not cover, in the same view as the claim — commit, scope,
  exclusions, and the one sentence a reviewer will ask for anyway.
- The demo uses only our own apps, and any client/competitor impact is described as a possibility,
  never as a measurement.

---

## 5. Sources

1. E. Lin et al., *Context Matters: Qualitative Insights into Developers' Approaches and Challenges with SCA*, USENIX Security '25 — 20 interviews; alerts lack reachability/exploitability context; triage is manual. <https://www.usenix.org/system/files/usenixsecurity25-lin-elizabeth.pdf>
2. *"I wasn't sure if this is indeed a security risk" — Security Issue Reporting in npm Repos*, arXiv:2506.07728, Jun 2025 — 10.9M issues; 14.8% security-related but untagged; known-fix issues get resolved, others do not. <https://arxiv.org/abs/2506.07728>
3. *Understanding Developer Reasoning in Addressing Vulnerability Alerts* (thesis, U. Porto, 2025) — reasons for ignoring: false positive 23.3%, time 20%, low impact 16.7%, unclear message 13.3%, no explanation 13.3%, unsure how to fix 10%. <https://repositorio-aberto.up.pt/bitstream/10216/168349/2/733280.pdf>
4. Microsoft/NSF, *Understanding Why and Predicting When Developers Adhere to Code-Quality Standards* (2024) — 84% consciously deviate with a rationale; warnings in non-shipping code are judged not worth fixing. <https://par.nsf.gov/servlets/purl/10450634>
5. Snyk, *The 5 Principles of Snyk's Developer Experience*, 2025 — "Detection is not the product, resolution is"; dashboard bypassed; progressive disclosure. <https://snyk.io/blog/5-principles-of-snyk-developer-experience/>
6. Snyk, *Group by Dependency*, Jul 2025, and *Prioritize with Snyk's Open Source Vulnerability Experience* — list regrouped around the cost/benefit of one upgrade; developers fixed more. <https://updates.snyk.io/group-by-dependency-a-new-view-for-snyk-open-source-319578/> · <https://snyk.io/blog/prioritize-with-snyks-open-source-vulnerability-experience/>
7. Snyk, *New Threshold Defaults for Automatic Fix Pull Requests*, Jun 2025 — default risk-score threshold 700 to cut noise. <https://updates.snyk.io/new-threshold-defaults-for-automatic-fix-pull-requests-316706/>
8. GitHub Blog, *How we're making security easier for the average developer*, Apr 2025 — Dependabot alerts carry EPSS; only ~10% of alerts score above 0.95%. <https://github.blog/security/application-security/how-were-making-security-easier-for-the-average-developer/>
9. GitHub Blog, *Cutting through the noise: How to prioritize Dependabot alerts*, Apr 2025 — EPSS × CVSS matrix, repo context, SLAs. <https://github.blog/security/application-security/cutting-through-the-noise-how-to-prioritize-dependabot-alerts/>
10. GitLab Handbook, *Third Party Risk Management* — attestations accepted; unresolved High/Critical with no remediation plan or date is a deficiency. <https://handbook.gitlab.com/handbook/security/security-assurance/security-risk/third-party-risk-management/>
11. Vornin, *Customer security questionnaire: vulnerability evidence*, 2026 — finding → change → retest chain, same reference on each page; redact only what you must. <https://vornin.com/articles/customer-security-questionnaire>
12. Barrion, *Customer asked for a pentest report? What to send*, 2026 — attestation letter first, exec summary next, full report under NDA; reviewers want fix status, not a working exploit. <https://barrion.io/penetration-testing/customer-pentest-report>
13. Shared Assessments, *New in the 2025 SIG Update* — SIG Lite 128 / Core 627 / Detail 1,936 questions; evidence expectations per control. <https://sharedassessments.org/blog/2025-sig/>
14. SACR, *Market Guide 2025: Evolution of Modern Risk and Exposure Management Platforms*, Oct 2025 — board reporting is outcome-based: risk reduction and exposure trends, not counts. <https://softwareanalyst.io/reports/market-guide-2025-evolution-of-modern-risk-and-exposure-management-platforms>
15. Wiz, *Exposure Management GA*, Dec 2025 — consolidating findings into one risk issue, validating exploitability, mapping to code and owner; vendor claims, not independent results. <https://www.wiz.io/blog/wiz-exposure-management-now-generally-available>
16. KubeVigil, *Baseline & drift detection* docs — "failing CI on all of them blocks every future change until the backlog is cleared, which usually means the gate gets disabled"; fingerprint fields; gate on new only. <https://github.com/stribog-cloud/KubeVigil/blob/main/docs/policies/baseline-drift.md>
17. Draugr, *Gating a pull request on what it introduced* — a gate reads only the change; scanning a working tree against itself yields an empty diff; P1–P4 from severity plus exposure. <https://draugr.dev/learn/pull-request-diff/>
18. Fleetreach, *Track drift between scans* — new / fixed / still open, compared per occurrence, exit codes. <https://tess-fun.github.io/fleetreach/docs/guides/track-drift-between-scans/>
19. IEEE Xplore 10965665 (Apr 2025), stakeholder study of severity communication — CVSS described as unusable for non-technical stakeholders; plain classification preferred. <https://ieeexplore.ieee.org/document/10965665>
20. *Actionable Cybersecurity Notifications for Smart Homes*, arXiv:2510.21508, Oct 2025 — n=130; intermediate-complexity notifications rated most understandable and most motivating across proficiency levels. <https://arxiv.org/html/2510.21508>
20a. *A Systematic Review of Security Communication Strategies*, arXiv:2504.02109, Apr 2025 — 3,400+ papers; users need technical specificity for credibility yet struggle with jargon, so explain terms rather than remove them. <https://arxiv.org/pdf/2504.02109>
21. *Vexed by VEX tools: Consistency evaluation of container vulnerability scanners*, arXiv:2503.14388, Mar 2025 — low consistency between scanners; a report should not exceed its instrument. <https://arxiv.org/abs/2503.14388>
22. OASIS, *Signal in the Noise: An Industry-Wide Perspective on the State of VEX*, Dec 2025 — VEX should describe exploitability, not serve as a policy tool for ignoring issues; CSAF 2.0 became ISO/IEC 20153 in May 2025. <https://www.oasis-open.org/2025/12/22/signal-in-the-noise-an-industry-wide-perspective-on-the-state-of-vex/>
23. dumpscan, *The guarantee / verify* (2025) — reproducible scan claims via input, feed, comparator and exclusion digests plus a findings root; "a signature proves a scan happened, not who produced it". <https://github.com/moonrunnerkc/dumpscan>
24. jsmon, *Application Exposure Intelligence* (2025) and Salt Security, *Salt Surface*, Jul 2025 — the attacker's-eye view of bundles, source maps and endpoints; vendor figures (e.g. "1 in 8 JS files has a secret") are marketing, not measurements. <https://jsmon.sh/products/application-exposure> · <https://salt.security/blog/seeing-your-apis-through-an-attackers-eyes-introducing-salt-surface>
25. corrode, passive browser-surface scanner (Nov 2025) — separates severity from confidence, records evidence provenance, keeps full evidence out of the redacted Markdown report. <https://github.com/ul0gic/corrode>
