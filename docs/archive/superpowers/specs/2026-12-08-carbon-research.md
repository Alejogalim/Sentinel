# Carbon redesign — research (2026-12-08)

Four parallel web-research passes (DeepSeek V4.1 Flash). Claims carry their source links; vendor claims are marked as such by the authors.

---

## CloneThreat

### Carbon threat research: what AI cloning actually gets in 2025–26

## Findings: the pipelines, and where your code leaks

**Four clone pipelines matter, and they read different surfaces.**

1. **Pixel → code.** `screenshot-to-code` (81.6k★, MIT) takes a screenshot/recording and emits HTML/Tailwind, React, Vue, Bootstrap or Ionic — front-end only, with Gemini doing asset extraction and an optional headless-Chromium preview loop for self-correction ([repo](https://github.com/abi/screenshot-to-code)). It never sees your server. This pipeline clones *look*, not logic.
2. **URL/DOM → code.** URL-to-app tools (same.new, v0, Bolt, Lovable, CopyWeb) work from a screenshot, fetched HTML, or a rendered page and generate a *new* codebase; they are strong on layout/tokens and blind to time-based motion and server behaviour ([taxonomy](https://medium.com/@enrichr/best-ai-tools-to-clone-a-website-from-a-url-2026-edition-ea164da004b0), [CopyWeb](https://copyweb.ai/), [same.new docs](https://docs.same.new/get-started/faq)). Any backend they produce is invented, not copied.
3. **Agent + tools.** Claude Code/Codex/opencode + Firecrawl (“any URL as Markdown, HTML or structured JSON”, JS rendering, [docs](https://docs.firecrawl.dev/introduction)) or Playwright MCP (40.8k★, Apache-2.0) which drives a real browser and reads the *accessibility tree*, not pixels ([repo](https://github.com/microsoft/playwright-mcp)). The agent can also `curl` your bundles, prettify them, and diff routes. This is the pipeline that reads shipped JS.
4. **Binary RE.** Agents now drive Ghidra/IDA/Binary Ninja through MCP servers ([GhidraMCP](https://github.com/13bm/ghidramcp), [REA comparison](https://rea-reverse.com/rea-vs-ghidramcp-ida-pro-mcp)); purpose-built Electron `.jsc` decompilers recover readable JS in seconds ([vendor research](https://jscdecompiler.com/blog/electron-source-code-protection)). API replay/cookie replay is routine: in hCaptcha's Oct-2025 tests, Claude Computer Use completed 18/18 abuse tasks including cookie/localStorage session hijack and hidden-endpoint discovery ([report](https://hcaptcha.uth.edu/blog/report-browser-agent-safety-is-an-afterthought-for-vendors)).

**Consequence:** anything shipped or served to the client is readable. The only durable boundary is code and data that never leave your infrastructure. UI cloning cannot be prevented; logic, data, and API abuse can be made expensive.

### What hardening is actually worth it

- **Source maps are the cheapest real win.** Apple shipped maps for the new App Store in Nov 2025 and its front-end source was archived within hours; Escape detects exposed maps in **70% of organisations** ([Escape](https://escape.tech/blog/apple-app-store-source-map-leak/), [Sentry](https://blog.sentry.security/abusing-exposed-sourcemaps)). Removing them deletes comments, original names, and internal route names — but not the logic, which minified code still contains.
- **Obfuscation is a speed bump, quantified.** JsDeObsBench (CCS'25) measured GPT-4o deobfuscating JS with **93.4% execution correctness** on single transforms, **100% syntax / 84% execution** for rule-based tools; string obfuscation was hardest (46.6% average execution, [paper](https://arxiv.org/abs/2506.20170)). Stacking transforms helps: GPT-4o fell to **20.4% semantic pass at six transforms**, and everything collapsed past six — but at **15–80% runtime slowdown** ([javascript-obfuscator README](https://www.npmjs.com/package/javascript-obfuscator)). These numbers are GPT-4o-era; 2026 frontier agents will do better, so treat obfuscation as cost, not control.
- **Electron layers, measured:** plaintext ASAR = seconds; minify = minutes; obfuscation = hours; **V8 bytecode = seconds with a decompiler** (strings, function names, control flow survive); ASAR integrity/code signing stop *modification*, not *reading*; only native addons buy days–weeks ([analysis](https://jscdecompiler.com/blog/electron-source-code-protection)). Fuses themselves were bypassed via heap-snapshot tampering (CVE-2025-55305, [advisory](https://github.com/electron/electron/security/advisories/GHSA-vmqv-hx8q-j7mg)). Garble is honest about this: “obfuscation, not encryption: the executable contains the decoding key” ([README](https://github.com/burrowers/garble)).
- **Bot walls are porous.** Browser Use's 71-site benchmark reports **81% overall bypass, 93% against Cloudflare** on public pages; headless Chromium scored 2% vs 50% headful ([benchmark](https://browser-use.com/posts/stealth-benchmark)). hCaptcha argues CAPTCHAs remain effective in 2026 ([post](https://hcaptcha.uth.edu/blog/hcaptcha-captchas-are-highly-effective-against-bots-and-agents-in-2026)) — treat bot management as friction plus abuse signal, never as the only gate on sensitive data.

## Ranked controls

Protection = expected resistance to an AI agent with a fixed budget. Breakage = realistic failure mode.

| # | Control | Stack | Protection vs AI cloning | Breakage risk & mode | Verify no breakage | Measure gain numerically | Tooling / license |
|---|---|---|---|---|---|---|---|
| 1 | Move decisions/algorithms server-side; client renders only | Web, desktop | **High** — agent cannot read what it is never sent | Latency, offline UX, chatty APIs | Contract tests + e2e; p95 latency budget | Count logic removed from bundle; agent rubric recovery drops from N rules to 0 | Your backend |
| 2 | AuthN/AuthZ on every call, object-level; short-lived tokens, no long-lived keys in client | Both | **High** — defeats replay and “hidden endpoint” abuse | Auth regressions, session churn | Authz matrix tests; 401/403 assertions; BOLA probes | Replay success = 0; unauthorized object reads = 0; token lifetime | OAuth 2.1/RFC 9700 sender-constrained tokens ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)) |
| 3 | Strip secrets from artifacts + rotate | Both | **High** — leaked keys are the fastest clone path | Build/runtime failure if env plumbing wrong | gitleaks/trufflehog gate in CI; boot smoke test | Secrets found per release = 0; rotation age | gitleaks MIT, TruffleHog AGPL-3.0 |
| 4 | Per-account/device rate limits, quotas, business-flow limits | Both | **Med-High** — caps bulk extraction, not single-page reading | False positives on power users, batch jobs | Load tests; monitor 429s on golden journeys | Requests/session, rows/session, 429 rate, egress/account | Envoy/nginx, Redis; OWASP API4/API6 ([OWASP](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)) |
| 5 | Minimise API shape: field selection, pagination caps, no bulk endpoints | Web | **Med-High** — removes the dataset an agent would clone | Feature loss, N+1 queries | Response-schema snapshots; pagination tests | Max rows/request, fields/response, egress per session | App-level |
| 6 | No production source maps; private upload to Sentry | Web, Electron renderer | **Med** — high ROI, low effort; removes names/comments/routes | Harder debugging | CI assertion `.map` absent; scanner 404 check | `.map` 200s = 0; identifier/comment leakage before vs after | Vite/Rollup `sourcemap:false`; Sentry |
| 7 | Native core (Rust/C++/Go) or WASM for hot proprietary logic | Desktop (also web algos) | **High (desktop)** — native ≈ days–weeks; WASM only ≈ hours ([wasm-decompile](https://v8.dev/blog/wasm-decompile), [WaDec](https://arxiv.org/html/2406.11346v3)) | Build complexity, crashes, ABI/ platform issues | Parity tests vs JS reference; crash-free sessions; platform matrix | Time-to-recover (agent wall-clock), tokens spent | Rust/C++, garble BSD-3-Clause |
| 8 | Device-bound request signing: key in TPM/Secure Enclave, nonce+timestamp, mTLS/DPoP | Desktop, mobile | **High vs replay** — copied requests die | Clock skew, key loss, proxy breakage | Replay/clock-skew tests; install matrix | Replay attempts blocked = 100%; signature failures < 0.1% | RFC 9421, RFC 9700; OS keystores |
| 9 | Selective obfuscation: string array + control-flow flattening + self-defending, with perf budget | Web, Electron | **Low-Med** — 20–47% agent success at high settings; brittle vs newer models | 15–80% slower; CSP/`eval` breakage; harder support | Full e2e in CI on obfuscated build; Lighthouse/bundle budget | Deobfuscation execution pass rate (JsDeObsBench-style), size delta, p95 regression | javascript-obfuscator BSD-2-Clause; Jscrambler commercial |
| 10 | Bot management/CAPTCHA on anonymous surfaces | Web | **Low-Med** — 81–93% bypass on public sites; still raises cost and flags abuse | Real users challenged; accessibility | Synthetic monitors from clean IPs; challenge rate | % scrape blocked; requests-to-first-block; support tickets | Cloudflare/DataDome/hCaptcha commercial |
| 11 | App hardening: ASAR integrity + fuses, signed/notarised updates, strip symbols, garble, disable devtools | Desktop | **Low vs reading, High vs tampering** | Launch/update failures; platform-specific regressions | Install/update matrix on Win/mac/Linux; integrity-fail smoke test | Tamper detections; unsigned-build rejections; symbols remaining | @electron/fuses MIT, electron-builder MIT, garble BSD-3 |
| 12 | Watermarking + canaries: per-customer markers in exports/data, canary keys/endpoints, build IDs | Both | **Low prevention, Med detection** — attribution after leak; LLM rewrites strip markers ([robustness study](https://arxiv.org/html/2403.17983v4)) | False attribution; marker collisions | Detector run against known-good and known-copied samples | Detection latency; attribution confidence; canary hit count | canarytokens, C2PA for media ([spec](https://c2pa.org/)) |
| 13 | ToS/robots/AI-crawl controls + DMCA | Both | **Low technical, enables enforcement** | None technical | Crawl logs; robots compliance | Blocked crawler share; takedown turnaround | Cloudflare AI Crawl Control / pay-per-crawl ([blog](https://blog.cloudflare.com/introducing-pay-per-crawl)) |

## Security theater (call it out in the plan)

Right-click/devtools blocking, domain locks, debugger traps, “encrypted” JS with the key in the bundle, base64 “obfuscated” API payloads, hiding endpoints (network tab finds them), minify-only, CAPTCHA-only gates on sensitive data, anti-screenshot CSS, and “WASM = unbreakable”. Self-defending code is the worst trade: it breaks real users and is the transform agents handle best relative to its cost. Source-map removal is *not* theater, but it is oversold as logic protection. For desktop, bytecode and ASAR packing are anti-casual, not anti-agent.

## How Sentinel should measure the gain

Run a **fixed-budget clone agent** against before/after artifacts (same model, same token cap), and score:

1. **Reconstruction fidelity** — % of an N-item business-rule rubric recovered; visual SSIM on 5 key screens; interaction coverage; API contract match.
2. **Attacker cost** — tokens × price and wall-clock to first working clone; report multiplier (after ÷ before). This is the headline “protection gain”.
3. **Artifact leakage** — secrets found, source-map hits, identifier/comment leakage, decompilable bytecode.
4. **Logic recovery** — JsDeObsBench-style execution-correctness on extracted functions, not “is it ugly”.
5. **Runtime abuse** — requests/session, rows/session, egress/account, 429/403 rate, replay attempts blocked, device fan-out.
6. **Regression gate** — e2e pass rate, error rate, p95 latency, bundle size, crash-free sessions, update success. Any regression downgrades the plan to “breakage”, not “gain”.

## Default plans

**Typical web SaaS:** 1 → 2 → 3 → 6 → 5 → 4 → 10 → 9 (light: strings + CFF, only on auth/paywall code) → 12 → 13.
**Typical desktop app:** 1 → 2 → 3 → 8 → 7 (native core for licensing/premium logic) → 11 → 9 → 12 → 13; Electron-only apps get 6 and 11 first, and must accept that JS logic is readable.

Rule for the scanner: if the sensitive asset is *data*, recommend 2/4/5/10/12; if it is *algorithm*, recommend 1/7; if it is *entitlement*, recommend 1/2/8/11. Never recommend obfuscation as the primary control for anything.
---

## WebJsHardening

### JS Hardening for Web Apps — Research Input for Carbon Redesign

## Bottom line

1. **Only two levers change an AI cloner's cost curve: code that isn't shipped, and code that isn't JavaScript.** Every in-bundle JS transform is reversed by off-the-shelf tooling: webcrack (MIT) deobfuscates *every* javascript-obfuscator feature incl. selfDefending/debugProtection/domainLock, Synchrony (GPL-3.0) is a dedicated "rip javascript-obfuscator" cleaner, and humanify (MIT) restores meaningful names via LLM + AST with no semantic drift ([webcrack](https://webcrack.netlify.app/docs/concepts/deobfuscate.html), [synchrony](https://github.com/relative/synchrony), [humanify](https://github.com/jehna/humanify)).
2. **Measured: LLMs already beat the deobfuscator tools on comprehension, and lose only on syntax.** JsDeObsBench (CCS'25) over 36,260 programs: GPT-4o execution-correct deobfuscation **0.934** vs 0.840/0.835 for Synchrony/js-deobfuscator; LLM averages per transform: compact 0.79, debugProtection 0.72, name obf 0.69, selfDefending 0.66, control-flow flattening 0.58, dead code 0.52, string array 0.47 ([arXiv 2506.20170](https://arxiv.org/html/2506.20170v1)). Stacking 6+ transforms collapses everyone (~20% for GPT-4o, ~2% others) — the only in-JS transform with real effect.
3. **Minification is not a control at all.** A 2025 practitioner study used AST diffs + 10 Claude Code subagents to fully map a multi-MB minified npm bundle in **under 10 minutes** ([Alderson](https://martinalderson.com/posts/minification-isnt-obfuscation-claude-code-proves-it/)). Google ships CASCADE (Gemini + JSIR) in production for exactly this ([arXiv 2507.17691](https://arxiv.org/abs/2507.17691v2)).

---

## Ranked recommendations

| # | Technique | Stack | Protection vs AI cloning | Breakage risk & how it breaks | Verify no breakage | Measure gain | Tooling / license |
|---|---|---|---|---|---|---|---|
| 1 | **Move logic server-side** (Server Actions, RSC, API route, BFF) | Next/Nuxt/SvelteKit/any SSR | **High** — the code never reaches the client; only an encrypted action ID or REST shape ([Next.js](https://nextjs.org/docs/app/api-reference/directives/use-server)). Caveat: server functions are still *public endpoints*; authz is the boundary ([Next.js guide](https://nextjs.org/docs/app/guides/server-actions)). | Low technical risk; medium product risk (latency, offline, per-request cost, TS boundary). Breaks if logic needs local state/GPU/offline. | E2E flows against prod build; server logs show calls; no secrets in client bundle (`grep` bundle for keys). | Client bytes removed; clone agent can no longer reimplement behaviour without re-deriving rules → measure clone-suite pass rate drop. | Framework built-in; no license |
| 2 | **WASM for crown-jewel algorithms** (Rust/C++ → wasm) | Any SPA/SSR | **Medium-high vs copy-paste, medium vs comprehension.** V8's own decompiler emits readable C-like code, but LLVM already destroyed high-level structure ([wasm-decompile](https://v8.dev/blog/wasm-decompile)). OWASP: wasm "is often treated as opaque… in practice modules can be located, fingerprinted, and analyzed" ([WSTG](https://github.com/OWASP/wstg/blob/master/document/document/17-WebAssembly_Testing/01-WebAssembly_Reconnaissance.md)). | Toolchain/build complexity, +size, async init, no DOM access, source maps/DWARF/name section can leak originals. | Unit tests calling the wasm module; e2e; check module loads under CSP; measure init TTI. | Recovered-code similarity (CodeBLEU/AST) vs original Rust; clone-agent SSIM/pass under budget. | Rust `wasm-bindgen`, `wasm-opt`, `wasm-strip`; MIT/Apache |
| 3 | **VM/bytecode obfuscation** (obfuscator.io Pro, Jscrambler) | Any JS bundle | **Medium-high (unverified).** Vendor claims "nothing left to read" + anti-LLM/anti-CDP; also admits "runtime remains observable… keep authoritative decisions on the server" ([obfuscator.io](https://obfuscator.io/)). Jscrambler markets "LLM-Resilient" + polymorphic builds ([Jscrambler](https://jscrambler.com/llm-resilient-code-protection/)). No independent benchmark exists. | Highest: defenses "intentionally break under automation tools, headless browsers and debuggers"; source leaves your machine (API); post-processing forbidden. | Test a **defenses-off** build for function; test production build only with a human/manual pass; hang timeouts. | Tokens/$ a clone agent burns before giving up (vendor's own demo metric). | obfuscator.io paid API; Jscrambler commercial, quote-only |
| 4 | **Stacked javascript-obfuscator** (stringArray RC4 + CFF + deadCode + selfDefending) | App chunks only, never vendor | **Medium.** Best free option: LLM exec drops to ~0.47–0.58 per transform; 6+ transforms → ~20% ([JsDeObsBench](https://arxiv.org/html/2506.20170v1)). Still fully reversed by webcrack/Synchrony when static. | Real: `controlFlowFlattening` broke optional-chaining calls ([#1277](https://github.com/javascript-obfuscator/javascript-obfuscator/issues/1277), [#1298](https://github.com/javascript-obfuscator/javascript-obfuscator/issues/1298)); `renameGlobals` "can break your code" ([docs](https://github.com/javascript-obfuscator/javascript-obfuscator#readme)); `selfDefending` forbids any later minify/format and uses `Function` constructor → strict-CSP hazard ([#610](https://github.com/javascript-obfuscator/javascript-obfuscator/issues/610), [template src](https://github.com/javascript-obfuscator/javascript-obfuscator/blob/master/src/custom-code-helpers/self-defending/templates/SelfDefendingTemplate.ts)); 15–80% slower ([docs](https://github.com/javascript-obfuscator/javascript-obfuscator#readme)). | Playwright e2e + per-route SSIM; console-error budget; CSP violation listener; hang/timeout detection; run suite **with defenses disabled** or expect false failures. | webcrack+humanify the shipped chunk → identifier recovery %, CodeBLEU vs repo source, execution equivalence. | javascript-obfuscator, BSD-2-Clause |
| 5 | **`selfDefending` alone** | Any | **Medium vs static tooling, irrelevant vs an LLM.** Kills the automated pipeline: Synchrony/js-deobfuscator recovered only **2 of 1,298** self-defended samples, while GPT-4o still hit 0.66 exec ([JsDeObsBench](https://arxiv.org/html/2506.20170v1)). | Breaks on beautify/minify/any rewrite by design; fails closed into an infinite loop; CSP friction. | Load test with a browser formatter pass; CSP enforce mode. | Count how many automated deobf runs abort vs succeed; LLM-only recovery. | BSD-2-Clause |
| 6 | **Property mangling** (terser/esbuild `mangle.properties`) | Any, regex-scoped only | **Low-medium.** Costs an LLM almost nothing to map `a.b` → `x.y` semantically; only removes names. | esbuild: "can break your code in subtle ways"; `keep_quoted`, `reserved` needed; frameworks rely on `Function.name` ([esbuild](https://esbuild.github.io/api/), [terser](https://terser.org/docs/options/)). | Full e2e + snapshot of public JSON/API shapes. | Name-recovery rate; delta in clone-agent score. | terser (BSD-2), esbuild (MIT) |
| 7 | **Minify + kill source maps** | Any | **Low as protection, high as leak-fix.** Apple shipped its new App Store with prod source maps, exposing the full Svelte/TS frontend ([AppleInsider](https://appleinsider.com/articles/25/11/05/apple-inadvertently-leaked-front-end-source-code-of-new-app-store-on-the-web), [Escape](https://escape.tech/blog/apple-app-store-source-map-leak/)); Escape reports the issue in 70% of scanned orgs (vendor data). | Near zero; only debuggability. Next.js prod maps are **off by default** but served if enabled ([docs](https://nextjs.org/docs/app/api-reference/config/next-config-js/productionBrowserSourceMaps)); Vite `'hidden'` still writes `.map` ([docs](https://vite.dev/config/build-options)). | `curl` each JS's `sourceMappingURL`; assert 404 on `*.map`; check `sourcesContent`. | Bytes/identifiers an agent can skip → measurable drop in tokens-to-comprehension. | bundler built-in |
| 8 | **Code splitting / lazy loading** | SPA | **None.** Chunks are downloaded on demand and reassembled; webcrack maps `__webpack_require__` to relative paths and even knows `p:"/_next/"` ([webcrack](https://webcrack.netlify.app/docs/concepts/unpack.html)); wakaru unpacks webpack/esbuild ([wakaru](https://wakarujs.com/docs)). | Low (routing bugs). | Route-level e2e. | None — do not sell it as protection. | MIT/Apache-2.0 |
| 9 | **CSS class hashing / CSS "protection"** | Any | **None.** Cloning agents copy production CSS verbatim — Gemini lifted Slack's 4.8 MB stylesheet and reused the real class names ([Cloning Bench](https://vibrantlabs.com/research/cloning-bench)). | Low. | Visual diff. | SSIM unchanged → proves zero value. | — |
| 10 | **License headers / legal banners** | Any | **None technically; legal only.** Terser keeps `@license`/`@preserve` comments by default, esbuild keeps legal comments at EOF — both trivially strippable ([terser](https://terser.org/docs/options/), [esbuild](https://esbuild.github.io/api/)). | None. | Banner present in output. | n/a — count as deterrence, not protection. | — |

---

## Profiles

**Safe default (recommend for every project; apply to app chunks, exclude `react-dom`/vendor):**

```js
// post-bundle, per app chunk
target: 'browser-no-eval',        // CSP-safe
stringArray: true, stringArrayThreshold: 0.75,
stringArrayRotate: true, stringArrayShuffle: true,
stringArrayEncoding: ['base64'],  // RC4 only if CPU headroom
stringArrayCallsTransform: false, // size/perf; marginal gain
controlFlowFlattening: false,     // opt-in per hot module, threshold <=0.3
deadCodeInjection: false,
selfDefending: false, debugProtection: false,
renameGlobals: false, renameProperties: false,
identifierNamesGenerator: 'mangled', seed: <fixed>,
sourceMap: false, compact: true
```
Plus: source maps off or to a private sink, `*.map` 404 at the CDN, no secrets in client code, framework's own minifier untouched. Expected effect: bundle +20–60%, startup +5–20%, LLM comprehension roughly unchanged; it buys *time*, not secrecy — say so in the UI.

**Aggressive (per project, only on isolated modules):** extract the sensitive module into its own entry (or compile to WASM / move to a server action), then: stringArray RC4 + `callsTransform` + `splitStrings`, CFF threshold 1, deadCode 0.5–1, `selfDefending: true`, `debugProtection: false` (it freezes DevTools and breaks headless CI — the vendor itself says defenses break under automation), `renameGlobals` only for a self-contained IIFE. Verify on a copy with runtime defenses disabled, then a manual smoke pass on the real build.

**Never:** `renameGlobals`/`renameProperties: 'unsafe'` on React/Next bundles (framework internals key off property and function names — esbuild warns "some frameworks rely on the name property"); `debugProtection` in anything Sentinel must test headlessly; obfuscating vendor code.

---

## Verification protocol (no-breakage)

1. Build **two** artifacts: `protected` and `protected-no-runtime-defenses`. E2E (Playwright) runs on both; the no-defense build is the functional oracle.
2. Per route: console-error budget, unhandled-rejection count, network 4xx/5xx, hydration warnings, screenshot SSIM vs baseline.
3. Static gates: no reachable `.map`; CSP enforced with `script-src` (no `unsafe-eval`) in report-only first; grep for `eval(`/`new Function`; hang detector (watchdog on first paint).
4. Refuse plans that combine `selfDefending` with a subsequent minify step — documented to break.

## Measuring the gain numerically

Two tiers, both grounded in published methodology:

- **Cheap, deterministic (per module):** `webcrack → humanify` the shipped bundle, then compute identifier-recovery %, AST/CodeBLEU similarity to the repo source, execution equivalence on unit tests, and Halstead/token reduction — exactly JsDeObsBench's four evaluators ([paper](https://arxiv.org/html/2506.20170v1)); JSIMPLIFIER reports 88.2% complexity reduction and >4× readability on 44k real samples ([arXiv 2512.14070](https://arxiv.org/abs/2512.14070)).
- **Decisive (per app):** a **clone-agent trial** under a fixed budget — agent gets only the built artifact, must pass hidden acceptance tests; score = pass rate, SSIM per checkpoint, tokens and wall-clock. This is Cloning Bench's harness: SSIM 0.58–0.87 across frontier agents in 6 h, with 0.23M–78M token spreads ([Cloning Bench](https://vibrantlabs.com/research/cloning-bench)). **Protection gain** = `1 − success_protected/success_baseline`, reported alongside Δtokens and Δms startup so the user sees the price.

## Security theater against LLM deobfuscation

`debugProtection` (freezes your own QA), `domainLock` (one-line patch), `disableConsoleOutput`, `unicodeEscapeSequence`, `deadCodeInjection` as standalone, `splitStrings`, CSS/asset "protection", license headers, and code splitting. They add bytes, not cost, and several actively reduce reliability. `selfDefending` is the exception worth keeping — but as an anti-*tooling* speed bump with a documented verification cost, never as the plan's headline.
---

## NativeHardening

### Hardening research: what actually survives an LLM-assisted clone (2025–26)

## Ground truth that shapes every recommendation

Two 2025 tools redefined the baseline. **GoStringUngarbler** (Mandiant, Mar 2025) automatically turns any garble `-literals` binary back into plaintext strings for all four garble transform families (stack/swap/shuffle/seed/split) [1]. **GoResolver** (Volexity, Apr 2025) recovers obfuscated Go function names by CFG similarity against known library functions [4]. On the JS side, bytenode's own README now says *"V8 bytecode is not encryption"* and names View8 and Ghidra plugins as working decompilers [5]. Decompiler-side LLMs are decent but not magic: LLM4Decompile-9B-v2 reaches **0.649 re-executability** on its own benchmark, and the Ghidra-refinement models are trained to fix decompiler pseudo-code, not to defeat obfuscation [27]; Decompile-Bench (NeurIPS 2025) now measures this at million-scale [28].

The practical consequence: **against an AI agent, "protection" = semantic recoverability, not byte fidelity.** An agent does not need your source; it needs names, strings, and control flow. Assume Ghidra/IDA + jadx/ILSpy + one frontier model is the attacker, and they get one afternoon. Rank techniques by how much *meaning* they destroy, and by whether they break the app.

## Stack-by-stack findings

**Go.** `-trimpath -ldflags "-s -w"` removes the symbol table but leaves pclntab names and positions "for the sake of traces, reflection, and debugging" — garble's README says so explicitly [2]. Garble name obfuscation is real but recoverable by CFG matching [4]; `-literals` is fully reversible by tooling [1]; `-tiny` kills backtraces, panic text, GOROOT and `debug.ReadBuildInfo` [2]; experimental control-flow flattening (`GARBLE_EXPERIMENTAL_CONTROLFLOW=1`) hardens the dispatcher with xor/delegate-table but is documented as experimental with parameter caveats [3]. Plugins are unsupported [2]. **Verdict: low–medium vs agent, medium breakage, cheap to adopt.** Best per unit of effort in the whole list because it's one env var in CI.

**Rust.** `strip`, LTO, `panic=abort` remove names and unwind tables; the code remains ordinary LLVM output that Ghidra/IDA decompile well, and Rust type/panic strings leak. String crates are the weak point: `obfstr` is compile-time only, and **rust-deobf (2026) recovers 8/8 obfstr strings statically via Unicorn emulation without running the binary**, while `strings` and FLOSS see zero [23]. `litcrypt` is XOR with a key that ships inside the binary [24]. **Verdict: low**, near-zero breakage (panic=abort costs you backtraces), so keep as baseline hygiene, not as the plan.

**Electron.** `asar` is an archive: `npx @electron/asar extract` is the whole attack. Fuses are the only meaningful control, and they are enforced *by OS code signing* — the doc says so [7]; on Linux there is no signing, so fuses are a speed bump. ASAR integrity is macOS 16+/Windows 30+ only, validates the header hash, and requires `onlyLoadAppFromAsar` or it's bypassable via the app search path [8]; there is a 2025 CVE for integrity bypass by modifying only the header (CVE-2024-46992) [9]. bytenode is operationally fragile: bytecode is V8-version-locked, and from **Electron 42 (V8 14.8) run-as-node bytecode hard-aborts with SIGTRAP in the main process**; from 43.5 renderer bytecode needs its own compile mode [5]. View8 covers V8 ≤ 11.3 (Node 20) and lags current Electron V8 by 1–2 majors, but the app's own V8 plus `--print-bytecode` always disassembles it [6]. `contextIsolation` is a renderer→main boundary, not code protection — never trade it away. **Verdict: asar/fuses = theater on Linux, low elsewhere; bytenode = low protection, high breakage.**

**Tauri.** The Rust half inherits the Rust verdict; the frontend is Brotli-compressed inside the binary and `tauri-dumper` (2026, MIT) detects, decompresses, lists, extracts **and repacks** assets across PE/Mach-O/ELF [12]. Tauri's own config documents `frontendDist` as just embedded assets [13]. **Verdict: medium overall** (backend logic is genuinely native), near-zero frontend protection, low breakage. Good default for new desktop apps whose IP is backend.

**Python.** PyArmor's docs are candid: with `--obf-code 0 --obf-module 0 restrict_module=0`, *"the security is almost the same as .pyc"* [14]. RFT/BCC raise the bar; BCC compiles functions to C but **cannot handle async, generators, `yield`, `match`, `super`, `eval`, `exec`, `locals`, `sys._getframe`**, mangles tracebacks and `sys.exception()` [15]. Nuitka/Cython compile to C: no bytecode to decompile, but literals sit in `.rodata` and logic decompiles like any C. **Verdict: RFT+BCC = medium vs static tools, high breakage; Nuitka/Cython = packaging, not secrecy.**

**.NET.** ConfuserEx is discontinued since 2016 and targets .NET Framework ≤4.8 [19][20]; Obfuscar/renaming only. Commercial protectors still fall to de4dot frameworks — the 2025 cyber.wtf writeup walks through re-implementing a .NET Reactor delegate/proxy fixer in de4dot [21]. **NativeAOT is the strongest native option**: no IL for ILSpy, and Washi's 2025 Ghidra plugin rehydrates the ReadyToRun `DEHYDRATED_DATA` section to recover the **full type hierarchy, method tables and frozen string literals** [22]. So NativeAOT blocks near-perfect decompilation but not comprehension; reflection-heavy code breaks. **Verdict: high effort, medium–high protection, high breakage risk — pilot on a branch.**

**Java/Kotlin.** ProGuard/R8 rename only; jadx 1.5.7 (Nov 2026) and Vineflower 1.12 (Apr 2026) produce near-source output regardless [29][30]. The folklore "Kotlin `@Metadata` hands back original names" was **measured across 19 APKs / 316k classes in 2026: R8 strips it by default; zero apps had wholesale recovery; where it survives it yields a narrow member-level mapping** [26]. Breakage is the real story: reflection, Jackson/Gson field names, Spring DI, Kotlin reflection. **Verdict: low vs agent, medium breakage, mostly a size/perf tool.**

**Flutter / React Native.** Flutter's own docs: obfuscation *"does not encrypt resources nor does it protect against reverse engineering. It only renames symbols"*; enum names aren't obfuscated; `runtimeType.toString()` breaks [16]. Blutter reconstructs Dart AOT snapshots and object pools, though it's Android arm64-only and weaker on obfuscated apps [17]. Hermes bytecode (RN's default) is disassembled and pseudo-decompiled by `hermes-dec` (bytecode ≥97 supported) [18]. **Verdict: low; keep `--split-debug-info` for symbolication, not for secrecy.**

**Node backends.** `pkg` is archived (last push Jan 2024) [11]. Node SEA (now `node --build-sea`, v25.5+) embeds the bundled JS in a blob. I verified on Node 26.14: building a SEA with `useCodeCache: true` leaves **the full source line plus the function name verbatim in the executable** — `strings` printed `const s="SENTINEL_BILLING_SECRET_";...function verifyLicense(k){...}` [10]. **Verdict: packaging only, zero protection.**

## Ranked recommendation table

| # | Technique | Stack | Protection vs agent | Breakage risk / how | Verify no breakage | Numeric gain | Tooling / license |
|---|---|---|---|---|---|---|---|
| 1 | Move secrets, license checks, gating logic server-side | All | **High** — nothing to recover | Med: needs backend, offline mode, latency | Network-trace test: assert no secret/decision in client | % of gated features still working offline; secrets-in-artifact = 0 | Your backend |
| 2 | NativeAOT | .NET | **Med–High** — no IL; type tree + strings still recoverable [22] | High: reflection, `Assembly.Load`, dynamic DI, some serializers | Reflection/DI smoke suite + full golden tests | jadx/ILSpy output → "not a .NET assembly"; agent feature-spec score | .NET SDK, MIT |
| 3 | Tauri (Rust core) | Tauri | **Med** backend, **none** frontend [12] | Low: IPC/permissions misconfig | `tauri-dumper extract` should yield only public frontend; command fuzz | % backend commands recoverable from binary | Tauri MIT/Apache-2.0 |
| 4 | garble (`-literals -tiny`, controlflow on hot funcs) | Go | **Low–Med**: strings recovered [1], names via CFG [4] | Med: no plugins, no GOROOT/buildinfo, silent fatal errors [2][3] | `garble test`, panic-path test, `garble reverse` stack mapping | Strings recovered / 20 planted; names recovered / 200 funcs | garble, BSD-3 |
| 5 | PyArmor RFT+BCC | Python | **Med** vs static decompilers; runtime dump still works [14][15] | High: async/generators/`match`/`super`/`sys._getframe` excluded [15] | BCC trace log: assert 0 `!` for critical funcs; exception-path tests | % functions BCC'd; decompiler output quality | PyArmor 9, commercial |
| 6 | Rust strip+LTO+panic=abort (+obfstr for a few secrets) | Rust | **Low**; obfstr beaten by emulation [23] | Low: no backtraces, panic=abort changes abort semantics | Backtrace/crash-report pipeline test | Strings recovered / planted set | rustc; obfstr MIT |
| 7 | ProGuard/R8 (+`-repackageclasses`) | Java/Kotlin | **Low** vs jadx/Vineflower [29][30] | Med: reflection, Jackson, DI, Kotlin metadata [26] | Reflection/serialization integration tests | jadx name-recovery %, class count | ProGuard/R8, OSS |
| 8 | Flutter `--obfuscate --split-debug-info` | Flutter | **Low**; names only [16], Blutter partial [17] | Low–Med: `runtimeType.toString`, enums, symbol files required | `flutter symbolize` on a canary crash; enum/runtimeType tests | % symbol names gone; Blutter func-name recovery | Flutter SDK, BSD-3 |
| 9 | Nuitka / Cython | Python | **Low** — C decompiles fine | Med: C build chain, C-extension ABI, startup | Byte-compare behavior suite; plugin import test | `strings`/rodata secret recall | Nuitka Apache-2.0; Cython Apache-2.0 |
| 10 | bytenode + javascript-obfuscator | Electron | **Low–Med**, fragile [5][6] | **High**: V8 lock, Electron 42+ SIGTRAP, renderer-specific bytecode [5] | Launch matrix on every Electron version; `Function.prototype.toString` test | View8 decompile quality; startup time | bytenode MIT; View8 OSS |
| 11 | Electron fuses + ASAR integrity | Electron | **None on Linux**, low elsewhere [7][8][9] | Low: signing/notarization must follow fuse flip | `@electron/fuses read`; tamper test should fail to launch | Bypass time (should be minutes, not seconds) | @electron/fuses MIT |
| 12 | asar / Node SEA / Hermes bytecode / ConfuserEx | Electron, Node, RN, .NET | **Theater** [10][11][18][19] | Low (but false confidence) | `asar extract` / `strings` must find nothing sensitive | Secrets found by `strings` (expect many) | — |

## How Carbon should measure the gain

1. **Planted-secret recall** (seconds, every build): inject K=20 distinctive canary strings (endpoints, license messages, feature flags). After hardening run `strings`, FLOSS, GoStringUngarbler, rust-deobf, hermes-dec, `asar extract`. Report `recovered/K`. This is the honest headline number.
2. **Name recovery** (seconds): for 200 exported functions, check decompiler/pclntab/jadx/ILSpy output for name survival → %.
3. **Agent reconstructability** (the real KPI, release-gated): give the same model only the shipped artifact plus decompiler output; ask for a feature spec and a reimplementation of a fixed behavioral suite; score % of tests passing and % of ground-truth features named. Three runs, median, plus token cost. Normalize against LLM4Decompile/Decompile-Bench baselines [27][28].
4. **No-breakage gate**: differential golden-output suite + stack-specific canaries — Go `recover`/plugins, Python async/generators/`inspect.signature`, .NET reflection/DI, Electron `Function.prototype.toString` and auto-update signature, Flutter `runtimeType` and `flutter symbolize`, crash-report symbolication end-to-end, and AV false-positive check (obfuscated Go/Electron binaries get flagged).

**Call out as theater:** asar extraction, SEA/`pkg`, Hermes bytecode, Flutter obfuscation alone, Electron fuses/integrity on Linux, ConfuserEx (dead), garble `-literals` vs GoStringUngarbler, obfstr/litcrypt vs rust-deobf, and any pure string-array JS obfuscation — an LLM deobfuscates that in one prompt. **Safe defaults:** Go → garble+tiny (cheap, keep); Rust → strip/LTO/abort only; Electron/Tauri → assume the frontend is public, move IP to Rust/server; Python → Nuitka for packaging, PyArmor only if you accept BCC's exclusions; .NET → NativeAOT pilot; Java → R8 for size; Flutter/RN → rely on server-side gating; Node → SEA for distribution only.
---

## SafeRolloutMeasure

### Carbon 2.0 — Verification & Protection-Gain Measurement

## Findings

1. **LLM deobfuscation is now a measured attack, not a hypothetical.** JsDeObsBench (CCS'25) applies 7 real transforms to 36,260 programs and scores LLMs on syntax, execution, simplification (Halstead) and similarity (CodeBLEU): LLM outputs fail execution **37.4%** of the time, and **string obfuscation is the hardest transform for LLMs**, code compaction the easiest ([paper](https://arxiv.org/abs/2506.20170)). Google's CASCADE already uses Gemini + a JS IR to recover strings and API names in production ([paper](https://arxiv.org/abs/2507.17691)). Native is similar: domain-adapted LLMs infer names in stripped binaries ([SymGen, NDSS'25](https://www.ndss-symposium.org/ndss-paper/beyond-classification-inferring-function-names-in-stripped-binaries-via-domain-adapted-llms/)).
2. **The obfuscator's own docs admit the limit.** javascript-obfuscator's README rates the free package "**❌ fully vulnerable (no LLM-specific defenses)**", says `selfDefending` "breaks if beautified", and warns output is **15–80% slower** and much larger ([README](https://github.com/javascript-obfuscator/javascript-obfuscator)). Garble says literal obfuscation "can be reversed given enough effort" and that `-tiny` removes panic stack traces, `runtime.GOROOT` and `ReadBuildInfo` ([README](https://github.com/burrowers/garble)).
3. **Verification is the real differentiator.** Transformed programs break silently: DIFFER found failures or soundness violations in **71%** of debloated variants ([Trail of Bits](https://blog.trailofbits.com/2024/01/31/introducing-differ-a-new-tool-for-testing-and-validating-transformed-programs)); OBsmith found **11 unknown correctness bugs** in JS obfuscators using reference-oriented equivalence testing ([paper](https://arxiv.org/abs/2510.10066)). "Build succeeded" proves almost nothing.
4. **Structural potency is not enough.** Collberg's potency/resilience/cost triad ([paper](https://www.cs.auckland.ac.nz/~cthombor/Pubs/tsewmtpobf.pdf)) is still useful vocabulary, but De Sutter (2025) shows its definitions are unsatisfactory and proposes measuring **effectiveness against the actual attack**, robustness, concealment, sensitivity and cost ([arXiv](https://arxiv.org/abs/2502.14093)). For Sentinel the "actual attack" is an LLM agent, so measure that.
5. **Costs are concrete and must be shown.** Garble builds take ~2× and `-tiny` shrinks binaries ~15%; `-literals` can slow execution. JS obfuscation costs 15–80% runtime and large size growth. Users will notice; hiding it destroys trust.
6. **Prior art converges on "score + factors + plain language".** Snyk's Risk Score is 0–1000 with an explanation of every factor ([Snyk](https://snyk.io/blog/introducing-new-risk-score/)); Socket publishes a 0–100 per-category formula ([Socket](https://docs.socket.dev/docs/package-scores)); Guardsquare ships a Protection Report dashboard of checks ([Guardsquare](https://www.guardsquare.com/blog/guardsquare-protection-report-to-improve-security-posture)); Jscrambler frames the trade-off explicitly as potency/resilience/cost ([Jscrambler](https://jscrambler.com/blog/jscrambler-101-profiling)).

## Pipeline: detect → plan → apply → verify

Detect **manifest-first, LLM second**: `package.json` + lockfile, `go.mod`/`go.work`, `Cargo.toml` (+workspace), `pyproject.toml`/lock, `*.csproj`/`*.sln`, `pubspec.yaml`, `src-tauri/tauri.conf.json`, Electron builder config, CI files. Use [linguist](https://github.com/github/linguist) to exclude vendored/generated code and [stack-analyser](https://github.com/specfy/stack-analyser) (MIT, 700+ technologies) for breadth; DeployHQ's documented approach is exactly this "small set of well-known manifests" heuristic ([DeployHQ](https://www.deployhq.com/support/projects/repository-tech-detection)). Monorepos need per-workspace plans ([pnpm](https://pnpm.io/workspaces), [Cargo](https://doc.rust-lang.org/cargo/reference/workspaces.html), [Go](https://go.dev/ref/mod#workspaces)). The LLM's job is disambiguation, entrypoint/crown-jewel discovery, and plan writing — every claim carrying an evidence path; never let it invent build commands (read `scripts`, `Makefile`, CI).

**Plan schema:** `{id, technique, stack, files[], commands[], expected_gain, breakage_risk, verify{build,test,e2e}, rollback}`. Apply one technique per commit in a worktree; verify each; revert only the failing commit.

## Ranked recommendations

Ranked by protection per unit of breakage for a per-project plan.

| # | Technique | Stack | Protection vs AI cloning | Breakage risk & how | Verify no breakage | Measure gain | Tooling / license |
|---|---|---|---|---|---|---|---|
| 1 | **Move crown-jewel logic & secrets server-side** | Any web/Electron/Tauri | **High** — code never ships; AI can only black-box probe; also kills trivial key extraction | Med — needs backend, offline mode, auth/session redesign, latency | E2E + API contract tests + explicit offline test + p95 budget | Secrets in artifact N→0; LLM recovery ≈0 by construction; count probe requests/time to reimplement; p95 | Your backend; [gitleaks](https://github.com/gitleaks/gitleaks) MIT |
| 2 | **Ship hygiene**: no source maps, no dev/test artifacts, no `.d.ts`, no secrets | All | **Low alone**, but mandatory: a source map is a full blueprint; removing it costs nothing | Low — breaks error reporting and debugging | Grep artifact for `sourceMappingURL`, source paths, secret patterns; build twice; replay an error | Source files exposed N→0; source-map URLs 1→0; LLM identifier recall delta; error-tracking still resolves | [Sentry source-map upload](https://docs.sentry.io/platforms/javascript/sourcemaps/), [Vercel rule](https://vercel.com/docs/conformance/rules/nextjs_no_production_source_maps) |
| 3 | **Go: `garble -literals -tiny -trimpath`** (+ experimental `//garble:controlflow`) | Go | **Med–High** — names/paths/literals replaced; GoReSym only recovers hashes; logic still disassemblable | Med — reflection edges, plugins unsupported, `runtime.GOROOT`/`ReadBuildInfo`, lost panic traces/timezones; `-literals` const strings remain | `garble test ./...`; `garble test -tags=integration ./...`; run binary corpus; panic/`recover` test; `garble reverse` check | nm/[GoReSym](https://github.com/mandiant/GoReSym) symbol recall; strings recall (deps-baseline subtracted); LLM name recovery on decompile; build ~2×; size (−15% with `-tiny`) | [garble](https://github.com/burrowers/garble) BSD-3 |
| 4 | **JS: string array + RC4/rotation + identifier mangling** (no self-defending) | JS/Web/Electron/Tauri frontend | **Med vs raw LLM** (strings are the hardest transform per JsDeObsBench); **Low vs tool-assisted** (CASCADE) | High — dynamic property access, `Function.name`, Angular DI, `eval`/CSP, stack traces; 15–80% slower | Unit + E2E; console/pageerror/network/DOM diff; tests for dynamic imports/property access; CSP check | Identifier recall, string recall, behavior-vector pass, tokens/time, bundle size, p95 | [javascript-obfuscator](https://github.com/javascript-obfuscator/javascript-obfuscator) BSD-2 |
| 5 | **Rust: strip + LTO + `panic=abort` + `obfstr`** | Rust/Tauri backend | **Med** — symbols gone, strings encoded; type names/strings remain and LLMs read decompiled logic | Med — backtraces/crash reports lost; `obfstr` decode cost; `panic=abort` changes unwinding; LTO build time | `cargo test --release --all-features`; smoke run; panic behavior tests; upload symbols to Sentry first | `nm`/`strings` counts; LLM recovery; size/build/p95; crash report still symbolicated | [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html), [obfstr](https://docs.rs/obfstr/latest/obfstr) MIT |
| 6 | **JS: targeted control-flow flattening + dead code** | JS | **Med** — LLMs simplify deep CFGs poorly, but deobfuscators handle it; expensive | High — perf, bundle size, parser/JIT limits, stack traces | E2E + perf budget + size budget; per-module, not global | LLM behavior pass and simplification score; p95; size | Same obfuscator |
| 7 | **.NET: trimming/NativeAOT (+ obfuscator)** | C#/.NET | **Med** — metadata removed, ILSpy/de4dot still work; obfuscation adds CFG/strings | Med–High — reflection, serialization, DI, plugins; AOT compile time | `dotnet test`; publish trimmed; run every reflection/serialization path; treat trim warnings as errors | ILSpy type/method counts; LLM recovery; size/startup | [trimming](https://learn.microsoft.com/en-us/dotnet/core/deploying/trimming/trim-self-contained), [NativeAOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/); ConfuserEx MIT |
| 8 | **Python: PyArmor / Nuitka** | Python | **Low–Med** — bytecode packing/decompilation is a known loop; runtime hooks recover code | Med — introspection, pickling, multiprocessing, `__file__`, frozen apps | `pytest` against the obfuscated dist; import sweep; subprocess/pickle tests | Decompiler output recovery; name/string recall; startup | [PyArmor](https://pyarmor.readthedocs.io/en/v9.1.3/licenses.html) shareware, free tier size-limited; Nuitka **AGPL-3.0** |
| 9 | **Compile hot modules to WebAssembly** | Rust/C++ → Web | **Med** — removes JS source, but wasm is structured; name section leaks unless stripped; decompilers exist | High — SSR/hydration, DOM boundary, size, startup, debugging | Browser E2E + SSR tests + perf budget | Name-section presence; LLM wasm→JS recovery; size/startup | `wasm-pack` MIT/Apache-2.0, `wasm-opt` Apache-2.0 |
| 10 | **Rust OLLVM / lyra** | Rust | **Med–High** — IR-level CFG/string transforms | High — custom toolchain, non-reproducible builds, debug/sanitizer breakage | Pinned Docker build + full tests + perf + crash triage | LLM decompile recovery; build time; p95 | [eshard OLLVM](https://github.com/eshard/obfuscator-llvm/wiki/Rust-obfuscation-guide) LLVM license; [lyra](https://github.com/hakaioffsec/lyra) **GPL-3.0** |
| 11 | **Electron asar / V8 bytecode** | Electron | **None/Low** — ASAR is an uncompressed archive; `npx @electron/asar extract` reads it; V8 bytecode is "not encryption" | Low — native modules/paths if misconfigured | Launch packaged app; E2E; verify asar integrity if used | Extracted files 100% (unchanged); LLM recovery unchanged → proves it isn't protection | [Electron ASAR](https://www.electronjs.org/docs/latest/tutorial/asar-archives), [bytenode note](https://github.com/bytenode/bytenode) |

## Security theater (do not sell as protection)

- **Minification**: only whitespace/comments; trivially reformatted ([esbuild minify](https://esbuild.github.io/api/#minify)).
- **`selfDefending` / `debugProtection` / domain locks / console disable**: bypassable (e.g., [issue #95](https://github.com/javascript-obfuscator/javascript-obfuscator/issues/95)), and `debugProtection` freezes DevTools — it will break your own Playwright verification. If it can't be verified as shipped, don't ship it.
- **ASAR, V8 bytecode, UPX, Base64/XOR string "encryption" with the key in the bundle**: extraction/decoding is one command; UPX has `-d` ([UPX](https://upx.github.io/)).
- **Dead-code injection / opaque predicates alone**: removed by tooling and ignored by LLMs; pure size cost.
- **Client-side license checks / anti-debug**: patched in minutes; sell as *tamper signal*, not protection.

## Verify protocol (gates)

**Gate 0 — baseline manifest (before hardening).** Pin commit, toolchain and lockfile hash. Run build + full tests, store JUnit results. Run a fixed scenario suite and record: console messages/errors, `pageerror`, `requestfailed`, response statuses, network body hashes, normalized DOM text, screenshots, key timings. For CLI/native: golden stdout/stderr/exit codes over an input corpus. Define allowed differences (timestamps, UUIDs, ordering) up front.

**Gate A — build/static.** Same command and flags as baseline; typecheck; assert source maps absent; size delta recorded.

**Gate B — tests.** Same suite, 100% of baseline-passing tests must pass. Per stack: `garble test ./...` and `garble test -tags=integration ./...` (tests compiled obfuscated); `cargo test --release --all-features`; `dotnet test` + trimmed publish smoke; `pytest` against the obfuscated dist; `npm test`.

**Gate C — behavioral differential on the shipped artifact.** Plain vs hardened in a headless browser: same DOM per step, same API calls (method/path/status/body modulo normalized fields), **zero new console/page errors**, screenshots within `maxDiffPixelRatio` ([Playwright screenshots](https://playwright.dev/docs/test-snapshots), [traces](https://playwright.dev/docs/trace-viewer)). Native/CLI: DIFFER-style output comparison ([DIFFER](https://github.com/trailofbits/differ), AGPL-3.0) plus OBsmith-style reference-oracle vectors for obfuscator correctness ([OBsmith](https://arxiv.org/abs/2510.10066)). Desktop: Playwright `_electron.launch` for Electron; `tauri-driver` + WebDriver for Tauri ([Tauri](https://v2.tauri.app/develop/tests/webdriver/)).

**Gate D — packaging/ops.** Test the packaged artifact (asar/DMG/MSI), not the source build. Confirm crash reporting still symbolises (upload symbols first), health/startup works, and no debug endpoints/secrets remain.

**Rule:** any Gate A–D failure → revert that technique's commit, keep the rest, mark it "not verified" in the report. No badge without a pass.

## Measure protocol (honest numbers)

- **Ground truth:** from the repo, not the artifact. Sensitive identifiers (auth, pricing, licensing, API orchestration) ranked by call-graph centrality; business strings (endpoints, SQL, errors, keys) length ≥6, excluding strings already present in a dependencies-only baseline — Carbon's existing subtraction is the right instinct.
- **Harness:** plain vs hardened artifacts from the same commit. Fixed prompt ("reconstruct module X from this artifact; output code only"), pinned model/version, temperature 0, token cap, N=5–10 per side. Raw-LLM run is the lower bound; beautifier + CASCADE-style tool-assisted run is the upper bound. Store every run; mark capped runs as "≥".
- **Metrics:** identifier recall = recovered ∩ ground truth / ground truth; string recall likewise (normalized); behavior pass = held-out vectors executed in a sandbox (Carbon's goja harness generalises; Node/`goja` for JS, real test binary for Go, `cargo test` for Rust); attacker cost = tokens and wall-clock to first passing reconstruction; defender cost = build time ([hyperfine](https://github.com/sharkdp/hyperfine)), artifact size, cold start, p50/p95 latency, memory ([Lighthouse](https://developer.chrome.com/docs/lighthouse/overview)).
- **Two indices, not one:** *comprehension resistance* = 1 − (0.6·name recall + 0.4·string recall); *reconstruction resistance* = 1 − behavior pass. Report both; a clone needs behaviour, not names.
- **Honesty controls:** rerun the plain baseline in every batch; never pool models/tool versions; report median and min–max, not just means; check contamination (ask the model to identify the project, use private/canary identifiers — JsDeObsBench deliberately avoids public code for this reason); re-baseline when models change and show the trend.

## Presenting it to normal users

**Headline = one factual before→after number, not an absolute score:** "An AI recovered **82% → 14%** of this app's sensitive logic." Under it, three components (names recovered, strings recovered, rebuild attempts that worked) and three cost chips (+MB, build time, p95). Add a **"Verified"** row: `412/412 tests · 18/18 flows · 0 new console errors · screenshots matched`. Add **"What this doesn't cover"**: server-side code, third-party libraries, a determined human, a source leak.

If a single 0–100 score is required, use **bands** (Low <25, Moderate 25–60, High 60–85, Very high >85) with the factors and confidence interval exposed, Snyk/Socket-style; never show "99% protected". Round to 5 and show the range. State plainly: *"This raises the cost of copying; it does not make the app uncopyable."* That framing is supported by the obfuscators' own docs and is the only claim the measurements can defend.