# Soteria — Design

Hackathon: BUILD 4 ALL (Devpost), Dec 5–12 2026, deadline **Dec 12, 8:00 PM PST**. Deliverables: working prototype, ≤3-min demo video, Devpost write-up. Judging: Impact 30%, Creativity 20%, CS connection 15%, Working demo 15%, Accessibility/Inclusion 10%, Presentation 10%. Target awards: Grand Prize, Best AI/ML.

## 1. Intent and why

Indie developers and small teams spend months building an app; a copier (human or AI agent) can now map it, reverse engineer it, or describe it to a coding agent and ship a clone in hours, killing the creator's ability to monetize. Enterprise anti-bot / anti-tamper / brand-protection products exist but cost $20k–$100k+/yr and none of them models *an agent mapping functionality* or produces *proof that an app was rebuilt from yours*.

Soteria is a protection layer any web app (and, partially, desktop app) can put in front of itself that makes cloning **fail where it can, expensive where it can't, and provable when it happens**.

### Hard limits (stated in the pitch, not hidden)

| Limit | Basis | Consequence |
|---|---|---|
| Anything rendered can be captured | Analog hole (camera on a screen); no OS/browser API prevents capture | No "screenshot blocking" claims |
| Shipped code can't be perfectly hidden | Barak et al. 2001 (VBB obfuscation impossible); iO is ~34 GB for a 1-bit toy circuit | Obfuscation is a cost tax; real secrecy = never ship it |
| Clone detection can't be exact | Rice's theorem (semantic equivalence undecidable) | Detector outputs evidence + confidence, never a verdict |
| Ideas/function aren't owned | 17 U.S.C. §102(b), Google v. Oracle, SAS v. WPL | Pure "described it to an agent" clones are only answerable with priority proof and inherited markers |

Evidence that motivates the design: GPT‑5.5 + Ghidra/Binary Ninja over MCP reconstructs up to 91.7% of Tigress-obfuscated binaries, 78.8% even under virtualization (arXiv 2612.05213, Dec 2026). WebCloak (S&P'26) cut LLM-scraper recall 88.7% → 0%. Acoda (arXiv 2606.11755) induces LLM refusal/misreading up to 70%. Vendor injection defenses are improving fast (Anthropic reports ~0–28% ASR on current models), so agent-facing traps must rotate and be measured, not assumed.

## 2. Goals, non-goals, anti-goals

**Goals**
- G1. Detect an AI/browser agent systematically mapping a web app, within seconds, from server-side signals only.
- G2. Escalate response by risk: honest notice → decoys → agent-facing labyrinth → tarpit.
- G3. Make clones carry traceable markers: structural watermarks on every visit, text-level watermarks + canaries on flagged sessions, trap features always present.
- G4. Produce a tamper-evident, independently verifiable record of what the app looked like and when (priority proof).
- G5. Compare a suspect app to the original and output a per-feature evidence report (AI-assisted), separating protectable expression from unprotectable function, plus a *draft* takedown notice.
- G6. Offer an opt-in verified-client tier (user's idea 1, reframed) and agent-facing licensing/decoy content (user's idea 2, reframed).
- G7. Show measured numbers in the demo: detection latency, tokens/requests burned, canary recovery, classifier AUC with n.

**Non-goals (this week)**
- Kernel drivers, full desktop anti-tamper suite, mobile SDKs.
- Internet-scale crawling; Google Play scraping.
- Production multi-tenant SaaS, billing, auth beyond a single demo admin.

**Anti-goals (would make this a failure even if it works)**
- Anything that damages, deletes, exfiltrates, disables approvals, or executes on the copier's machine (CFAA §1030(a)(5)(A), EU 2013/40 Art. 4). No hack-back.
- Hidden or ToS-buried installs, persistence, uninstall suppression, keystroke/screen/clipboard capture, biometrics (Sony BMG, FTC v. Sears, FTC v. DesignerWare, BIPA).
- Trap text in the accessibility tree (`aria-*`, `alt` read by screen readers) or anything that degrades real users (EAA, ADA).
- Hidden-Unicode payloads in `AGENTS.md` / `.cursor/rules` (that is Pillar's published attack).
- Cloaking verified search crawlers.
- Auto-sending DMCA / App Store complaints (§512(f); only the rights holder signs).
- Claiming "uncloneable" or "prevents copying."
- Demoing against any real third-party site or named competitor.

## 3. Constraints

- 7 days, student team, Go as primary language.
- Available: n8n Cloud Pro, Momen credits (130), Discord. Free/cheap LLMs (Gemini Flash / Groq free tiers, OpenRouter free, local Ollama).
- Demo must run reliably offline-ish; record a backup video.
- Everything demonstrated runs against **our own** sample app and **our own** agent-built clone of it.

## 4. Approaches considered

| # | Approach | Trade-off | Decision |
|---|---|---|---|
| 1 | **Gateway + Proof (web-first)**: Go reverse proxy adds detection/decoys/watermarks; Proof ledger; AI clone diff; n8n radar | Most vivid demo, widest audience, strongest AI story; desktop only shown as a slice | **Chosen** |
| 2 | Desktop Vault (Go custom VM, Acoda-style passes, TPM-gated code unlock) | Deepest CS, narrow audience, TPM demo risk | Reduced to a stretch slice (Sentinel RASP + optional TPM gate) |
| 3 | All four layers thin | Matches "protect anything" vision; every layer shallow, crowded video | Rejected |

User additions folded into approach 1:
- **Idea 1 — client installed via ToS** → reframed as **Sentinel**, an *opt-in verified-client tier*. Reason: a website cannot install files; ToS/browsewrap isn't valid consent for device access (Nguyen v. B&N; FTC v. Sears; ePrivacy Art. 5(3), EDPB 2/2023). Anti-cheat (Vanguard/EAC) is the legitimate precedent: explicit, privilege-gated, plainly disclosed.
- **Idea 2 — file that makes agents mess up copying** → reframed as **Lure**: truthful licensing notices that induce refusal + decoy specs/canaries served only to flagged sessions. Reason: misleading/wasting tokens is legally cheap (Intel v. Hamidi); damaging is a crime.

## 5. Architecture

```mermaid
flowchart LR
  U[Visitor / Agent] --> G[Soteria Gateway\nGo reverse proxy]
  G --> A[Protected sample app]
  G --> S[(SQLite: sessions, events,\ncanaries, ledger)]
  G --> L[Lure: decoys, labyrinth,\nlicensing notices]
  G --> W[Watermarker]
  SE[Sentinel\nverified client] -- signed verdict --> G
  P[Proof ledger] --> TSA[RFC 3161 TSA + Rekor]
  N[n8n Radar] -- /radar/ingest --> G
  LENS[Lens: AI clone diff] --> R[Evidence report +\ndraft notice]
  D[Console dashboard\nGo + htmx] --- G
```

Single Go binary (`soteria`) with subcommands: `gateway`, `proof`, `lens`, `sentinel-verify`; dashboard served by the gateway. Sample app is a separate small **server-rendered** web app (12-ish routes) plus a JSON API behind it.

Scope this week *(our call)*: the gateway is proven on server-rendered HTML + JSON APIs, handling gzip/br decoding and stripping/re-computing CSP/SRI where it rewrites. Client-rendered SPAs and streamed responses are stated as a limitation in the write-up; "drop in front of any web app" is the roadmap claim, not the demo claim.

### 5.1 Gateway (G1, G2)
- `net/http/httputil.ReverseProxy` + `ModifyResponse`; middleware chain: session → score → policy ladder → watermark → (decoy/tarpit).
- Session key: signed cookie when present, else H(IP, UA, JA4/TLS fingerprint where available, Web Bot Auth signature presence).
- Web Bot Auth (RFC 9421 signatures): verify when present; declared agents get their own policy.
- **Scorer (AI feature):** ~10 features over a sliding window — routes/min, unique-route ratio, route-distribution entropy, inter-request interval CV, backtrack ratio, max depth, static-asset fetch ratio, referer-chain breaks, decoy hits, challenge latency. Logistic regression trained offline (Python) on browser-use sessions vs recorded human sessions; weights embedded as Go literals. LLM writes only the human-readable reason string, never the score. Report AUC with n.
- **Ladder:** risk 0 real content + honest notice; 1 adds `nofollow`/`noindex` decoy links; 2 adds agent-facing labyrinth text in non-rendered nodes (never a11y attributes) and decoy endpoints; 3 tarpit (slow chunked responses, bounded so it can't become DoS on our own infra). Optional PoW step-up at ≥2.
- All signals server-side: no injected fingerprinting JS (avoids consent issues and spoofing).

### 5.2 Watermarker + canaries (G3)
- **Every visit** (invisible to users and to the accessibility tree): HMAC(session) → CSS class-name salt, HTML attribute order, JSON key order, whitespace pattern in served HTML source.
- **Flagged sessions only** (risk ≥1): zero-width/variation-selector marks in text nodes and harmless numeric jitter in demo data. Never applied to unflagged users, so screen readers, copy/paste, and form values stay clean *(our call, follows the a11y anti-goal)*.
- Canaries: per-deployment fake identifiers/endpoints/fields (e.g. `resolveTenantLedgerAliasV7`, `/api/_v7/ledger-alias`) recorded in the canary registry and in the Proof ledger.
- Decoder: given HTML/HAR/text/screenshot-OCR, recover session ID → which visit the clone came from.

### 5.3 Lure (G6, user idea 2)
- **Honest tier, always on:** `robots.txt` with Content Signals, `llms.txt` and `AGENTS.md` stating the license, that cloning/reimplementation is not permitted, and asking agents to stop — plain text, no hidden Unicode. DSM Art. 4 TDM opt-out.
- **Flagged tier:** decoy spec pages and fake-but-plausible deprecated endpoints that embed canaries; labyrinth pages linked only for risk ≥1.
- **AI generator:** LLM drafts decoys from the real route table/spec into a constrained JSON schema → **policy linter** rejects shell metacharacters, destructive verbs, credential paths, non-allowlisted URLs, a11y attributes → human approves → bundle signed and rotated per deploy.
- **Eval harness:** run browser-use (+ at least one coding agent, e.g. Claude Code/Codex CLI pointed at a scraped copy) against protected vs unprotected app; record refusal rate, tokens/requests burned, canary recovery, and false positives (screen reader output, curl, a search-crawler UA).

### 5.4 Sentinel (G6, user idea 1)
- Web: **verified tier** via WebAuthn/passkey enrolment; one premium endpoint requires it. Plain-language consent screen, basic access always available without it.
- Desktop slice: Go RASP library embedded in a tiny sample desktop app — debugger check (TracerPid/IsDebuggerPresent), Frida/injected-module check, self-hash of the binary, allowlisted RE-tool name check — classifies locally and sends only an Ed25519-signed verdict + coarse reason code. No process lists, screen, or keystrokes leave the device.
- Stretch: TPM-sealed key (`go-tpm`) releasing an encrypted feature blob only to an attested client ("copied binary on laptop B never gets the code").

### 5.5 Proof (G4)
- Snapshot = spec JSON + route table + screenshots + canary manifest → RFC 8785 canonical JSON → SHA-256 → RFC 3161 timestamp (FreeTSA via `digitorus/timestamp`) + Rekor entry (`sigstore-go`); OpenTimestamps optional.
- `soteria proof verify <bundle>` verifies offline against the TSA cert and Rekor inclusion proof.

### 5.6 Lens — AI clone diff (G5)
- Capture both apps with chromedp along a recorded flow: screenshots, accessibility tree, DOM.
- Stage 1 recall: pHash (`corona10/goimagehash`), AX-tree (role,name,depth) shingle Jaccard, watermark/canary scan (near-conclusive when hit).
- Stage 2 adjudication: vision LLM judge, strict JSON per feature `{evidence_nodes, evidence_regions, protectability: expression|mixed|function, similarity, rationale}`, run twice with order swapped; no cited evidence → no claim. Suspect content treated as hostile (scripts stripped, token caps, judge has no tools; injection test case included).
- Output: evidence report + **draft** DMCA / App Store 5.2 notice for a human to review and sign.

### 5.7 Radar
- n8n Cloud workflow: Schedule → GitHub code search for canary strings, iTunes Search, Product Hunt → POST `/radar/ingest` → alert in console.

### 5.8 Console
- Go + htmx served by the gateway: live sessions with risk score and reason, ladder actions, canary hits, Proof snapshots, Lens reports, Radar alerts. (Momen not used: single binary, no external dependency during the demo.)

## 6. Demo script (≤3 min)

1. Problem + honest limits (20s).
2. browser-use agent attacks the protected sample app live: risk climbs, reason shown, decoys/labyrinth engage, requests/tokens burned counter (50s).
3. Agent-built clone of our app → Lens: canary `resolveTenantLedgerAliasV7` + session watermark found, per-feature report, draft notice (50s).
4. Proof verify: snapshot dated before the clone (15s).
5. Sentinel: verified tier / desktop verdict; stretch TPM unlock on A vs refusal on B (25s).
6. Impact + accessibility (free for indie devs, a11y-safe, no spyware) (20s).

## 7. Timeline

| Day | Deliverable |
|---|---|
| Dec 5–6 | Sample app; gateway proxy, sessions, SQLite, event log; honest Lure tier |
| Dec 7 | Scorer features + ladder + decoys/labyrinth/tarpit; collect agent vs human sessions, train LR |
| Dec 8 | Watermarker + canary registry + decoder; LLM decoy generator + linter |
| Dec 9 | Proof ledger + verify; Lens capture + stage 1 |
| Dec 10 | Lens LLM judge + report + draft notice; n8n Radar; console |
| Dec 11 | Sentinel (WebAuthn tier + desktop RASP verdict); eval harness numbers; stretch TPM |
| Dec 12 | Freeze by noon PST, record video + backup, Devpost write-up, submit before 8 PM PST |

**Cut order if behind** *(our proposal)*, cut first → last: TPM stretch → desktop RASP slice → n8n Radar → value-profiler-style extras → Lens stage-2 LLM judge (keep stage 1 + canary scan) → eval harness breadth (keep browser-use only). Never cut: gateway + scorer + ladder, canaries/watermarks, Proof verify, the live agent demo.

**Judges access** *(our call)*: video + public repo are required/enough (project URL is optional per rules). Local demo, backup recording; no public hosted gateway this week.

## 8. Left to the builder

Package layout, SQLite schema, exact feature weights, labyrinth text generation method, chromedp vs rod, which LLM provider per step (free tier preferred), sample app domain, dashboard styling, task split across team members.
