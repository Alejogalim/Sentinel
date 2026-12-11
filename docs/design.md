# Sentinel — Design

Hackathon: BUILD 4 ALL (Devpost), Dec 5–12 2026, deadline **Dec 12, 8:00 PM PST**. Deliverables: working prototype, ≤3-min video, Devpost write-up. Judging: Impact 30%, Creativity 20%, CS 15%, Working demo 15%, Accessibility 10%, Presentation 10%. Targets: Grand Prize, Best AI/ML. Team: 2 (lead + guided teammate). Execution: [`docs/archive/WORKFLOW.md`](archive/WORKFLOW.md) and [`docs/archive/plans/`](archive/plans/).

## 1. Intent

Indie developers and small teams spend months on an app; a copier — or an AI agent — maps it, lifts its logic and data, or describes it to a coding agent and ships a clone in hours. Enterprise protection costs $20k–$100k+/yr and nobody sells "find what you're leaking, catch the agent, prove the clone came from you."

Sentinel is a **desktop app** anyone can use to protect a web or desktop app: point it at a link or a source folder; simple mode does everything with recommended defaults, advanced mode exposes every control. Principle: **every feature must be useful to a paying user, not decoration.**

### Names (theme: cyberpunk night shift)

| Name | What it is | User question it answers |
|---|---|---|
| **Vantage** | Desktop app (control center) | — |
| **Dragnet** | Exposure scan: secrets, logic in client bundle, source maps, endpoint maps, prompt leaks | How exposed is my app? |
| **Perimeter** | Gateway reverse proxy + AI-agent detection + response ladder | Protect it |
| **Maze** | Agent-facing content: honest licensing files, decoys, fake pages, tarpit content | Protect it |
| **Tripwire** | Canaries + watermarks that clones inherit | Protect it / catch copies |
| **Carbon** | Code hardening (garble, javascript-obfuscator) with before/after measurement | Protect it |
| **Witness** | Timestamped, verifiable proof of what the app was and when | Prove it's mine |
| **Nightscope** | Clone radar: scheduled internet search for Tripwire marks and lookalikes | Tell me when someone copies |
| **Lineup** | Clone comparison + evidence pack + draft takedown notice | Help me act |
| **Overclock** | Pro subscription / license | — |
| **Vouch** | Opt-in verified client tier | Protect it (trusted users) |
| **Nucleus** | Backend server (licenses, Nightscope scheduler, hosted Perimeter) | — |

**Two features, one bundle.** The screens are grouped: **Sentinel** is the defense suite below;
**Vantage** is a single attack-simulation screen — the attacker's vantage point on the same app.
It maps and probes the target read-only, proves what it can, and patches what a source folder can
take. Same rule as everything else here: our demo apps and the user's own app, never a third party.

### Hard limits (stated in the pitch)
| Limit | Basis | Consequence |
|---|---|---|
| Rendered output can be captured | analog hole | no screenshot-blocking claims |
| Shipped code can't be perfectly hidden | Barak et al. 2001; iO impractical | Carbon is a measured cost tax |
| Clone detection is inexact | Rice's theorem | Lineup gives evidence + confidence, never verdicts |
| Ideas/function aren't owned | 17 U.S.C. §102(b), Google v. Oracle | pure idea clones answered only by Witness + Tripwire |

Evidence: GPT‑5.5 + Ghidra/Binary Ninja via MCP reconstructs up to 91.7% of obfuscated binaries, 78.8% under virtualization (arXiv 2612.05213). WebCloak cut LLM-scraper recall 88.7%→0% (S&P'26). Acoda induces LLM refusal/misreading up to 70% (arXiv 2606.11755). Vendor injection defenses are strong → Maze content must rotate and be measured.

## 2. Goals / non-goals / anti-goals

**Goals**
- G1 Dragnet from a URL (simple) or source folder (advanced), each finding with a concrete fix.
- G2 Perimeter detects an agent mapping an app within seconds from server-side signals; escalating ladder.
- G3 Tripwire: structural watermarks for all sessions, text marks + decoy rows for flagged sessions, canaries in code.
- G4 Witness: verifiable proof without uploading code.
- G5 Lineup: per-feature evidence report + draft notice (never auto-sent).
- G6 Nightscope: scheduled search, webhook alerts.
- G7 Measured demo numbers: detection latency, requests/tokens burned, canary recovery, classifier AUC (n stated), Carbon before/after.

**Non-goals (this build):** real payments, kernel drivers, mobile SDKs, internet-scale crawling, multi-tenant production hosting, client-rendered HTML rewriting.

**Anti-goals:** damaging/executing anything on a copier's machine (CFAA §1030(a)(5)(A)); hidden or ToS-buried installs, screen/keystroke capture; trap text in the accessibility tree; hidden-Unicode payloads in agent instruction files; cloaking search crawlers; auto-sending takedowns; "uncloneable" claims; demos against third-party sites; uploading user source without explicit, previewed consent.

## 3. Product decisions

| Topic | Decision |
|---|---|
| Form factor | Vantage = Wails **v2** desktop app (Go backend + React/TS UI). Local-first: source processing never leaves the machine. Wails v3 is still beta (v3.1 weekly releases, Nov 2026) → not used. |
| Stack | Go 1.23+ everywhere on the backend. Frontend: React 19 + TypeScript + Vite + Tailwind + shadcn/ui (Radix) + Motion; uPlot for live time series, ECharts for report charts, TanStack Table (virtualized) for live session logs. |
| UI ↔ core | Vantage's UI talks to its Go core over a **local HTTP + SSE API** (not only Wails bindings). Same UI runs in a Chromium tab served by the core → fallback if Linux WebKitGTK janks, and the demo recording always looks smooth. |
| Modes | **Simple**: Add app (link or folder) → Scan → toggle recommended protections. **Advanced**: per-feature tabs, raw config, diffs, model per task. |
| Web protection delivery | Link only → Dragnet, Witness, Nightscope (zero setup). Simple → **hosted Perimeter** via DNS CNAME. Advanced → **self-hosted Perimeter** binary/Docker generated by Vantage. One binary for both. Middleware SDK: later. |
| Supported stacks (full) | JS/TS web apps (React/Next/Vite) and Go. Others: language-agnostic Dragnet, Witness, Maze files. |
| Carbon | Advanced only, Go + JS, always with a before/after AI measurement. |
| AI | One OpenAI-compatible client (base URL, key, model). Presets: Sentinel Cloud (demo: CommandCode key, DeepSeek V4.1 Flash), BYO key, local Ollama. Before any cloud call: redacted preview + one-time consent. |
| Tiers | **Free**: everything local (Dragnet, Maze files, Tripwire, Witness) with Ollama/BYO key. **Overclock** (~$9/mo, student discount): hosted Perimeter, Nightscope, Lineup, cloud AI. Ed25519-signed license keys; no payment processing this build. |
| Dogfooding | Sentinel's own binary goes through Carbon + Tripwire; Overclock gate protected by Sentinel. |
| External services | No n8n, no Momen. Nightscope is a Go scheduler in Nucleus; alerts via generic webhook. |
| Perimeter focus | JSON APIs + static pass-through; HTML rewriting limited to injecting decoy links / Maze content. |

### Visual identity: black and gold

Feel: a night watch over something valuable. Pure black canvas, metallic gold as the "watching" color, ember only when an attack is happening.

| Token | Hex | Use | Contrast |
|---|---|---|---|
| `void` | `#000000` | App canvas | — |
| `basalt` | `#12100C` | Panels, cards | — |
| `raised` | `#1C1913` | Hover, popovers, selected rows | — |
| `seam` | `#3A3122` | Dividers (decorative only) | 1.5:1 |
| `gold` | `#D4A93C` | Primary actions, focus rings, live "watching" state, input borders | 9.5:1 on void |
| `gold-bright` | `#F2D27A` | Top stop of the metallic gradient, hover | — |
| `gold-deep` | `#8C6A1E` | Bottom stop of the gradient, pressed | — |
| `ivory` | `#EFE8D8` | Primary text | 15.6:1 on basalt |
| `ash` | `#A39A86` | Secondary text | 6.8:1 on basalt |
| `ember` | `#E0563B` | Agent detected, critical findings | 5.0:1 on basalt |
| `verdigris` | `#5FB39A` | Verified, passed, safe | 7.6:1 on basalt |

- **Type:** Unbounded (wordmark, big numbers like the copyability score), Geist Sans (all UI text), Geist Mono only for real data (hashes, session IDs, SKUs). Sentence case everywhere.
- **The one bold element:** Perimeter's watch ring, a gold radial scope with a slow sweep. When an agent is detected it pulses once and turns ember. That's the only ambient animation; everything else moves only in response to the user.
- **Gold is earned:** the metallic gradient appears only on the Sentinel mark and the watch ring. Buttons use flat `gold` with black text. No glassmorphism, no `backdrop-filter`, no large blurs (they read as templated and are the main WebKitGTK slowdown).
- Animate only `transform`/`opacity`; respect reduced motion; visible gold focus rings.

## 4. User ideas, reframed
- **"Client installed via ToS"** → **Vouch**, opt-in verified tier (WebAuthn passkey on web; signed RASP verdict in desktop apps). Websites can't install files; ToS isn't consent for device monitoring (FTC v. Sears, Nguyen v. B&N, ePrivacy 5(3)). Anti-cheat is the legitimate model. Lowest priority.
- **"File that makes agents mess up copying"** → **Maze**: honest licensing notices always; LLM-generated decoys + Tripwire canaries only for flagged sessions; policy linter; never destructive (Intel v. Hamidi: wasting resources ≠ damage; CFAA: damage = crime).

## 5. Architecture

```mermaid
flowchart LR
  subgraph V[Vantage - desktop app]
    UI[React UI\nsimple/advanced] --> CORE[Go core: Dragnet, Witness,\nTripwire, Maze, Lineup, Carbon, ai]
  end
  CORE -- admin API + SSE --> P[Perimeter]
  CORE -- license, Nightscope, hosted Perimeter --> N[Nucleus]
  X[Visitor / agent] --> P --> APP[Protected app API]
  CORE --> TSA[RFC 3161 TSA + Rekor]
  CORE --> LLM[OpenAI-compatible LLM\ncloud / BYO / Ollama]
  N --> HOOK[Webhook alerts]
```

One Go module `github.com/Alejogalim/sentinel`, three binaries: `sentinel-vantage`, `sentinel-perimeter`, `sentinel-nucleus`. SQLite via pure-Go driver.

## 6. Demo apps
- **Tradequote** — instant job quotes for small contractors; Vite+React+TS UI, Go API; assets: pricing engine + ~2,000 seeded materials. Carries the full chain.
- **StudyForge** — notes → flashcards + spaced repetition; **vibecoded on purpose** in ≈4h, keeping typical leaks. Carries simple mode.
- Both are ours; attacks run only against them.

## 7. Demo video (≈2:50)
Problem + limits (20s) → StudyForge: Dragnet in simple mode (25s) → Tradequote: agent attack live, Perimeter score climbs, Maze absorbs it; agent-built clone; Lineup finds Tripwire marks, evidence + draft notice (90s) → Witness verify + "Sentinel protects itself" (20s) → impact, accessibility, honest limits (15s).

Demo line: "Dragnet found 6 leaks, Perimeter caught the agent in 14 requests, Maze trapped its crawler, Tripwire exposed the clone, and Witness proves we were first."

## 8. Approaches considered
| # | Approach | Decision |
|---|---|---|
| 1 | Gateway + proof web-first, AI clone diff | Chosen, inside a desktop app |
| 2 | Desktop vault (custom VM, TPM-gated code) | Reduced to Carbon + Vouch |
| 3 | All layers thin | Rejected |
| — | Upload source to our cloud | Rejected: users would hand us the asset they fear losing |
| — | n8n-based radar | Rejected: access expires in a month |

## 9. Left to the builder
Package internals, SQLite schema, classifier weights, UI styling, exact prompts, chromedp vs rod.
