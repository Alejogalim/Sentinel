# Perimeter: what the market does, what owners need, and what to build

Research date: 2026-12-09. Read-only: no repo edits, no git writes, no changes to the running stack.
Sources: vendor docs, IETF drafts, court orders and law-firm analyses, HN threads, and this repo.
Every repo claim carries `file:line`; every web claim carries a link.

---

## 0. The short answer

The Perimeter screen is not showing "crap" because the gateway detects badly. It is showing the wrong
object. It lists **sessions** (an internal key) with a risk number and a truncated id
(`Monitor.tsx:683`, `Monitor.tsx:424-428`). Site owners do not have sessions; they have **counterparties**
(OpenAI, Anthropic, Perplexity, a competitor's scraper, a browser agent acting for a logged-in customer,
or a human). Every mature product in this market is organised around that counterparty, what it did,
what it took, whether it obeyed the stated policy, and what evidence exists. Perimeter has the raw
material for all of that (a chained ledger with exact bytes and record counts, decoy hits, canaries,
a per-address record budget) but exposes almost none of it.

The second half of the complaint, "nothing is actually attacking right now", is a product-design
failure, not a detection failure. A security screen that looks empty when the site is quiet is
indistinguishable from a broken sensor. The screen must always answer three questions:

1. **Coverage** - is Perimeter actually in the path, on which apps, and how many requests did it see?
2. **Composition** - of that traffic, how much is human, verified agent, unverified automation, or unknown?
3. **Outcome** - what did each counterparty take, and did any stated policy get violated?

If all three are green, "nothing is attacking" becomes a confident, evidenced result instead of a blank page.

---

## 1. What the screen shows today (code-grounded)

### 1.1 The data the gateway has

- One session: id, first/last seen, requests, risk, level, reason, latency, UA, history, features,
  signals, and a distinct-record count (`internal/perimeter/gateway.go:145-181`). The record count is
  deliberately copied out by the admin API (`gateway.go:159`, `admin.go:62-86`).
- Per-session facts the UI never sees: `robots` (was robots.txt fetched), `canaries` served, `pages`,
  `html`, `beacon`/`webdriver`/automation facts, `ip`, `tarpits` (`gateway.go:165-180`).
- The detector's 10 features are behavioural plus header hints:
  `rpm, unique_route_ratio, route_entropy, interarrival_cv, backtrack_ratio, seq_enum, asset_ratio,
  no_js, decoy_hits, headless_hints` (`detector.go:31-34`). The model is a logistic regression whose
  output is P(agent), with any decoy hit floored at 0.95 (`model.go:36-45`).
- Header hints are UA substring checks (`headlesschrome, python, curl, ...`) plus missing
  `Accept-Language`/`Sec-CH-UA` (`detector.go:262-283`). There is no bot-name classification, no
  verified-bot check, no robots.txt parser, and no Web Bot Auth verification anywhere in the package
  (`grep` over `internal/perimeter/*.go` finds none; the only "robots" state is the boolean that the
  session fetched the honest file, `gateway.go:371`).
- A chained evidence ledger already exists: lines carry `type` (`order`/`mark`/`served`), `served`
  identity, `mark`, `canary`, `ip_hash`, `ua`, `path`, `status`, `body_sha`, `records`, and a `prev`
  chain (`ledger.go:64-91`); `writeServed` is explicitly "these bytes left the server"
  (`ledger.go:150-162`).
- A per-address record budget exists (`coverage.go:5-50`), with a measured default of 600 distinct
  records/hour for protect mode and a measurement note "2000 records to about 1080" (`genconfig.go:20-25`).

### 1.2 What the admin API and UI do with it

- `GET /sessions` returns absorbed, blocked, tarpit_seconds and at most **100** sessions, newest first
  (`admin.go:56-86`, cap `gateway.go:37-38`). A busy site silently loses older sessions.
- The UI headline is `Sessions`, `Agents caught`, `Requests absorbed`, `Attacks blocked`,
  `Fastest detection` (`Monitor.tsx:424-428`). "Agents caught" is `level >= 2`
  (`Monitor.tsx:371`), while the Maze stats endpoint counts `level >= 1` as an agent
  (`core.go:1484-1496`) - two definitions of the same word in one product.
- Each row is: a truncated random id, a risk bar, the risk number, request count, "ago", up to two
  signal chips, and the reason string (`Monitor.tsx:683-714`). Grouping is by ladder level
  (`Monitor.tsx:377-393`, `621-660`), not by counterparty.
- The frontend type has no `records` field at all (`api.ts:1179-1192`), even though the Go JSON has
  one. So "what they took" is literally not displayable today.
- "Fastest detection" is `min(latency_ms)` over all sessions (`Monitor.tsx:106-116`) - a minimum over
  a noisy set, presented as a headline.

### 1.3 Observed live state (2026-12-09, read-only GETs)

`http://127.0.0.1:7701/sessions` answered with one session: UA `opencode/latest/2.4.6/cli`,
`requests: 1`, `risk: 0.999`, `level: 2`, reason "cookie-less request flood from this address",
signals `["reputation","cookieless_flood"]`, `records: 0`. One request from a CLI is presented as a
level-2 "Agent". Reputation floors levels before behaviour is observed (`reputation.go:149-190`) and
the cookie-less address counter feeds the same path (`gateway.go:867-900`). That is defensible
security behaviour, but it is not a counterparty and it is not an "attack"; on the current screen it
is indistinguishable from one. This is exactly the "lots of agents, nothing attacking" experience.

### 1.4 Five structural gaps

| Gap | Current state | Consequence on screen |
|---|---|---|
| Identity | UA string only; no classify/verify | "opencode CLI" and "GPTBot" look the same: a row |
| Outcome | records exist in JSON, dropped in TS | no "took 1,240 records / 8 MB / 37 pages" |
| Policy | allow/block lives in Shield rules and budgets, not per counterparty | no "OpenAI: allowed except /api; Perplexity: blocked" |
| Evidence | ledger has chain + body hashes; no UI, no export | cannot answer "prove it" |
| Coverage/health | only an "offline" banner (`Monitor.tsx:459-467`) | quiet site looks broken |

---

## 2. The products

### 2.1 Cloudflare - Bot Management, AI Crawl Control (ex-AI Audit), Pay per Crawl, Web Bot Auth, AI Labyrinth

**Signals.** Four engines: heuristics (deterministic fingerprints), JavaScript detections (headless
browser fingerprinting), Adaptive Intelligence (supervised ML over headers/session/browser signals
across the network), and an anomaly engine being deprecated
([detection engines](https://developers.cloudflare.com/bots/concepts/bot-detection-engines/)).
The output is a 1-99 bot score, with `__cf_bm` smoothing a session's score. Available fields include
bot score, verified bot, JA3/JA4, detection IDs, tags, signed agent, verified-bot category
([bot management variables](https://developers.cloudflare.com/bots/reference/bot-management-variables/)).
The free AI Crawl Control tier names crawlers **from the User-Agent only**; detection IDs (Bot
Management) are the paid upgrade
([manage AI crawlers](https://developers.cloudflare.com/ai-crawl-control/features/manage-ai-crawlers/)).

**What the owner sees.** Three tabs
([analyze AI traffic](https://developers.cloudflare.com/ai-crawl-control/features/analyze-ai-traffic/)):
an executive summary (total requests, change, common status, popular path, high-volume crawler);
a crawlers table (crawler, operator, **data transfer**, requests, allow/block/charge); and metrics
(requests over time by crawler/category/operator/host; status distribution; content format requested
vs served; top referrers; popular paths with 2-level pattern grouping). CSV export and a GraphQL API
with the same dimensions, including `sum { edgeResponseBytes }` per crawler
([GraphQL reference](https://developers.cloudflare.com/ai-crawl-control/reference/graphql-api/)).
The **Directives** tab adds robots.txt availability, whether Content Signals are present, a violations
table, and an "Agent Readiness" scan
([Directives](https://developers.cloudflare.com/ai-crawl-control/features/track-robots-txt/)).

**Actions.** Allow, block, or charge per crawler. Block responses are configurable: 403, or 402
Payment Required with a body that tells the crawler how to license
([manage AI crawlers](https://developers.cloudflare.com/ai-crawl-control/features/manage-ai-crawlers/)).
Pay per crawl is a closed beta, merchant-of-record model, 402 for non-payers
([what is pay per crawl](https://developers.cloudflare.com/ai-crawl-control/features/pay-per-crawl/what-is-pay-per-crawl/)).

**Deployment.** Zone-level edge, zero config; Workers read the same fields from
`request.cf.botManagement.*`. AI Labyrinth is a one-toggle opt-in that injects links to pre-generated,
factual decoy pages, hides them from humans, adds noindex, and only shows them to suspected AI
scrapers; following them is high-confidence bot evidence fed back into the ML
([AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/)).

**Caveats worth stealing.** Cloudflare's own docs annotate UA filtering as "Can be spoofed", and an
independent 24-hour audit found the free tier's labels prove only that "a header matched a pattern",
that rolling windows make two screenshots incomparable, and that 5xx buckets hide the actual code
([Future Stack Reviews, 2026-08-18](https://future-stack-reviews.com/cloudflare-ai-crawl-control-free-plan/)).
Robots "violations" are computed against the *current* robots.txt, so adding a Disallow retroactively
labels past requests as violations
([Directives](https://developers.cloudflare.com/ai-crawl-control/features/track-robots-txt/)).

### 2.2 DataDome

**Signals.** Four model families: signature-based (TLS and browser fingerprints, headers),
behavioural, reputational (data-centre, residential proxy, free proxy), and vulnerability-scanner
([Threats Detection](https://docs.datadome.co/docs/threat-detection)). Models are endpoint-specific,
including a set for "agentic protocols" (login, signup, cart, payment, API).

**What the owner sees.** An Explore view over **16 dimensions** (IP, AS, country, response, URL,
referer, UA, endpoint, rule, rule type, session id, UTM, status) with traffic-type filters (AI threat,
verified bots, custom rules, human, uncategorised) and per-request drill-down including headers, AS,
reverse DNS, the model that matched, and the response
([Explore your data](https://docs.datadome.co/docs/how-to-explore-your-data)). Agentic Trust adds a
traffic summary **grouped by agent and intent**, a pie/timeline split, and per-agent policy at three
levels: agent default, per-endpoint, and unlimited custom rules built from 60+ characteristics
([Access Control](https://docs.datadome.co/docs/agentic-trust-dashboard-access-control)).

**Policies that matter.** Intent-based (only block what the model calls fraudulent), Allow, Block,
Rate Limit, Time-Box (weekly schedule), Monetize. The agent detail view keeps the last 1,000 requests.
This is the clearest published model of "per-counterparty, per-action policy".

**Deployment.** A protection module at the edge/origin plus SaaS dashboard; endpoints are configured
per application ([endpoints](https://docs.datadome.co/docs/endpoints)).

### 2.3 HUMAN Security (Sightline, AgenticTrust)

**Signals.** AgenticTrust verifies known agents and rates each **Trust: High / Medium / Low**, computed
from how verified the agent is *and how spoofable it is* ("Medium: semi-verified, partially declared";
"Low: unverified, easily spoofable")
([AI agent permissions](https://docs.humansecurity.com/applications/manage-ai-agent-permissions)).

**What the owner sees and controls.** A permissions table per application: agent name, provider, type,
trust, 7-day request volume, and per-permission toggles: Content & Products, Engage, Account Creation,
Login, Change Account, Checkout, plus a per-minute rate limit. Default permissions are derived from
trust and typical activity; user changes persist. The "agentic activity priority" rule shows the most
sensitive activity as the agent's primary activity in dashboards
([agentic activity priority](https://docs.humansecurity.com/applications/agentic-activity-priority)).

**Deployment.** An "Enforcer" component (Sightline) in front of the application, versioned in the docs.

**Lesson.** Permissions, not just block/allow. "Read content" being the default and checkout/login
being explicit grants is exactly the distinction a site owner needs.

### 2.4 Arcjet

**Signals and evidence.** A `detectBot` rule runs inside the application. It matches a maintained list
of 850+ bots in 24 categories (including `CATEGORY:AI` and `CATEGORY:AI_AGENT`), verifies IP ranges and
reverse DNS, verifies Web Bot Auth signatures, and optionally runs browser checks; each decision
reports one identity plus an **evidence level**, strongest first
([bot protection](https://docs.arcjet.com/bot-protection/)):

| Evidence | Proves | Does not prove |
|---|---|---|
| `SIGNATURE` | holder of a key published on the operator's domain | which end user; not replay-proof without nonce/short expiry |
| `IP` | network origin matches published ranges or reverse DNS | who chose the URL |
| `FINGERPRINT` | the browser check failed (automation) | which program |
| `UNVERIFIED` | UA or IP reputation only | anything |

A claimed identity whose IP is outside the operator's ranges is reported as **spoofed**, with
`UNVERIFIED` evidence ([AI agents](https://docs.arcjet.com/bot-protection/ai-agents)).
Modes are `DRY_RUN` vs `LIVE`; rules can allow by ID or category; rate limits can be keyed on `botId`;
remote rules and an MCP server expose `analyze-traffic`, `get-anomalies`, and `get-security-briefing`
([bot protection](https://docs.arcjet.com/bot-protection/)).

**What the owner gets.** Decisions in code/logs with an evidence string, not a separate dashboard.
The 2026 guidance is also the most honest about what cannot be identified: local browser agents
(Claude in Chrome, Comet) carry the person's cookies, IP, and fingerprint, and neither vendor
documents a token, signature, or IP range, so "no server-side rule can name them"; the recommended
policy is to treat the request as the person's, rate-limit sensitive actions, and confirm irreversible
ones ([browser agents](https://arcjet.com/learn/detect-browser-ai-agents)).

**Deployment.** SDK middleware (Node, Python, Go) inside the app; the dashboard is secondary.

### 2.5 Vercel (BotID, Firewall) and Kasada

**BotID.** An invisible client-side challenge; the server calls `checkBotId()`; Basic validates the
challenge, Deep Analysis (powered by Kasada) runs ML over thousands of client-side signals. Charged per
1,000 Deep Analysis calls. Observability is the Firewall tab; local development always returns
`isBot: false` unless configured
([BotID](https://vercel.com/docs/botid), [get started](https://vercel.com/docs/botid/get-started)).
A route that calls `checkBotId()` without being listed in the client's `protect` array returns
`isBot: true` for everyone - a documented footgun.

**Managed rules.** Bot Protection challenges non-browser traffic and auto-excludes verified bots;
AI Bots has log/deny modes and is off by default; verified bots are a maintained directory with three
verification methods: IP ranges, reverse DNS, and cryptographic Web Bot Auth
([bot management](https://vercel.com/docs/bot-management)).

**Critical deployment fact.** Vercel states Bot Protection "doesn't work when a reverse proxy is placed
in front of your Vercel deployment", because the proxy obscures detection signals and rotating exit IPs
force re-challenges ([bot management](https://vercel.com/docs/bot-management)). A local-first product
that tells users to put a proxy in front of Vercel would silently degrade Vercel's own protection.
WAF custom rules can match `Signature-Agent` directly.

**Kasada.** Hardened VM collection of browser/OS/device data, a binary yes/no instead of a score, no
CAPTCHA, monitor mode first, ~40 ms overhead, edge SDK or reverse proxy, a reason shown for each
classification, and AI Agent Trust with per-agent **allow / read-only / block**
([bot defense](https://www.kasada.io/bot-defense)).

### 2.6 Fastly

**Signals.** ContentGuard at the edge: client fingerprinting with JA3/JA4, verified bots, and four AI
signals split into *verified/suspected* x *AI crawler/AI fetcher*. Client challenges can be dynamic,
interactive CAPTCHA, or non-interactive JavaScript proof-of-work; Private Access Tokens prove a real
Apple device; advanced client-side detection needs a JS snippet and a completion cookie
([bot management](https://docs.fastly.com/products/bot-management),
[AI bot management](https://community.fastly.com/t/now-available-fastly-ai-bot-management/3985)).

**What the owner sees.** Bot traffic visibility, rules, challenge outcomes; enforcement via VCL
pre-cache or Next-Gen WAF post-cache. Billed per volume.

**Lesson.** Crawler vs fetcher is the same split as Arcjet/Cloudflare: training crawlers and
user-triggered fetchers deserve different policies.

### 2.7 Akamai

**Signals.** Bot Manager's detection methods plus a Bot Directory with categories for training
crawlers, search bots, and "fetchers/agents"
([more granular AI controls](https://www.akamai.com/blog/security/introducing-more-granular-controls-ai-bot-traffic)).
Their 2026 research on agentic browsers is the best public measurement of the telemetry problem:
63.2% of agentic requests had **zero** mouse events, 35.8% were below the model's minimum, only 1.0%
were evaluable, so the existing model flagged <1% of agent traffic. A masked-autoencoder transformer
over mouse sequences plus a shallow MLP reached ROC-AUC 0.981 but PR-AUC 0.661 (85:1 class imbalance),
and the authors note agentic behaviour is not an outlier from sparse human sessions - it overlaps
([Identifying agentic automation](https://www.akamai.com/blog/security-research/identifying-agentic-automation-behavioral-telemetry)).

**Lesson.** "No mouse movement" is not a usable signal at scale; recall on rare agents is the hard part.
Any Perimeter model must report precision/recall at an operating point, not just AUC.

### 2.8 Anubis (proof-of-work reverse proxy)

**How it works.** A reverse proxy in front of the origin; per-rule policy matched on path, UA, headers,
or remote address; actions ALLOW / DENY / CHALLENGE / WEIGH. DENY sends an error page "in such a way
that makes scrapers think they have correctly loaded the webpage". CHALLENGE can set difficulty and a
"slow" algorithm per rule. Metrics are Prometheus, labeled by rule name; storage can be memory, bbolt,
S3, or Valkey ([policy definitions](https://raw.githubusercontent.com/TecharoHQ/anubis/main/docs/docs/admin/policies.mdx)).
The README is candid: it is "a bit of a nuclear response", may block smaller scrapers and inhibit good
bots like the Internet Archive, and most sites should use Cloudflare first
([README](https://raw.githubusercontent.com/TecharoHQ/anubis/main/README.md)).

**Lesson.** Per-rule challenge cost and a disguised DENY are cheap, honest levers. But a UA-only
"Mozilla -> challenge" default is exactly the false-positive machine Perimeter must avoid.

### 2.9 Tarpits: Nepenthes, Iocaine, Cloudflare AI Labyrinth

- **Nepenthes**: an infinite deterministic maze; every page 10-40 links; Markov babble; drip-feed
  10-65 s per response; redirect chains; per-silo config; a stats API with hits, bytes, delay, agents,
  addresses, CPU. README warnings: "deliberately malicious software", high CPU, and **search-engine
  de-indexing** because it cannot distinguish AI crawlers from search bots; `proxy_buffering off` is
  mandatory or the drip-feed is defeated
  ([README](https://raw.githubusercontent.com/NEPENTHESWEB/nepenthes-py/main/README.md)).
- **Iocaine**: a reverse proxy that serves garbage and tries to poison, explicitly "does not make the
  bots go away"; designed to be cheap for the defender
  ([project site](https://iocaine.madhouse-project.org/)).
- **AI Labyrinth**: the careful version. Pre-generated factual decoy pages (to avoid spreading
  misinformation), hidden from humans, noindex, shown only to *suspected* scrapers, and the follow
  event feeds bot detection. Motivation: blocking tells the attacker and starts an arms race
  ([blog](https://blog.cloudflare.com/ai-labyrinth/)).

**Lesson for Perimeter.** Sentinel's own evaluation already found the failure mode: an L1 decoy link
visible in HTML meant one human click produced a permanent L3
(`plans/lead/01-perimeter.md:41`, "Dec 6 - first evaluation failed"). Cloudflare's constraint - decoys
only for suspected clients, never for everyone - is the fix.

### 2.10 TollBit

**Model.** Server-side logs (Cloudflare, AWS ALB/S3, Fastly, Akamai, Vercel log drains, GCP, Azure,
Imperva), plus a `tollbit.yourdomain.com` subdomain. The CDN/edge redirects known bot UAs to that
subdomain; TollBit shows a paywall to unauthenticated bots, and with a valid token fetches the content
and returns clean structured content
([architecture](https://docs.tollbit.com/docs/platform-architecture)). Analytics: scrapes vs visits,
traffic by agent, referrals - explicitly because "most bots don't execute JavaScript, so client-side
tracking misses the majority of AI crawler activity"
([enable analytics](https://docs.tollbit.com/docs/step-2-enable-analytics)).
They are candid that they mostly identify the big self-identified bots and partner with DataDome/HUMAN
for stealthy ones, and that they are monetization, not bot protection
([bot management](https://docs.tollbit.com/docs/bot-management)).

**Lesson.** Log ingestion is a first-class deployment mode, and "scrapes vs visits" is a metric owners
understand better than "risk score".

### 2.11 Product comparison (what the owner can actually see)

| Product | Named identity | Evidence level | Volume | Bytes/records | Paths | Robots compliance | Per-identity policy | Money | Deployment |
|---|---|---|---|---|---|---|---|---|---|
| Cloudflare | yes (operator/crawler) | detection IDs (paid); UA (free) | yes | bytes | yes + patterns | violations + Content Signals | allow/block/charge | pay per crawl beta | edge zone |
| DataDome | yes (agent) | model + request detail | yes | response size in request detail | yes | via rules | intent/allow/block/rate/time-box/monetize | via partner | module + SaaS |
| HUMAN | yes (agent) | trust H/M/L (verified + spoofability) | 7d | - | via activity | - | permissions + rate limit | - | Enforcer |
| Arcjet | yes (bot id) | SIGNATURE/IP/FINGERPRINT/UNVERIFIED | via logs | - | via logs | - | allow/deny by id/category, DRY_RUN | - | in-app SDK |
| Vercel/Kasada | yes (agent/bot) | challenge + ML; verified bots | yes | - | - | - | log/deny, WAF, per-agent | BotID per call | edge |
| Fastly | yes (crawler/fetcher) | verified/suspected + JA3/JA4 | yes | - | - | - | VCL/WAF | - | edge |
| Akamai | yes (category) | detection methods + ML | yes | - | - | - | Bot & Agent Control | - | edge |
| Anubis | UA/rule bucket | none | Prometheus hits | - | rules by path | - | rules by UA/path/header | - | reverse proxy |
| TollBit | yes (big bots) | UA list | yes | - | yes | - | paywall/licence | core | logs + subdomain |
| Perimeter today | no | none | requests | records (API only) | no | fetched flag only | ladder toggles | - | reverse proxy |

---

## 3. Agent identification in 2026: standards and practice

### 3.1 The written rules

- **RFC 9309** is the robots.txt standard; crawling rules and crawl-delay are conventions, not
  enforcement.
- **Content Signals** (Cloudflare's implementation of the IETF AI Preferences work) adds
  `Content-Signal: ai-train=no, search=yes, ai-input=no` to robots.txt, per UA and per path, and its
  own text reserves rights under **EU DSM Article 4** for TDM
  ([contentsignals.org](https://contentsignals.org/)).
- **draft-ietf-aipref-vocab** (Nov 2026) defines the vocabulary (`train-ai`, `ai-use`, `search`, values
  `y`/`n`), a combination rule (any "no" wins), and explicitly says it does **not** ensure preferences
  are followed or define what a recipient must do
  ([draft](https://ietf-wg-aipref.github.io/drafts/draft-ietf-aipref-vocab.html)).
- **Web Bot Auth**: requests are signed with RFC 9421 HTTP Message Signatures under a key whose public
  JWK is published at `/.well-known/http-message-signatures-directory`; `Signature-Input` must carry
  `tag="web-bot-auth"`, a JWK thumbprint `keyid`, `created`, `expires`, and the signed `@authority`;
  `Signature-Agent` is a **quoted** URL that must itself be signed. Cloudflare verifies it and maps it
  to a verified bot/agent; it does not validate nonces, so short expiry is the replay defence
  ([Cloudflare Web Bot Auth](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/),
  [architecture draft](https://datatracker.ietf.org/doc/html/draft-meunier-web-bot-auth-architecture-02)).
- **Verified bots** now require two things: honest self-identification (signature, published IP list +
  stable UA, or reverse DNS) *and* non-abusive behaviour (obeys robots and crawl-delay, reasonable
  rate) ([verified bots](https://developers.cloudflare.com/bots/concepts/bot/verified-bots/)).
  Cloudflare also splits **Direct** vs **Intermediary** operators and is experimenting with
  `Forwarded: for="openai";use="reference"` for transitive trust.

### 3.2 Crawler and fetcher identities (documented)

| Agent | Token / header | Purpose | Published addresses | Robots notes |
|---|---|---|---|---|
| GPTBot | `compatible; GPTBot/1.4; +https://openai.com/gptbot` | training | `openai.com/gptbot.json` | may add `robots.txt` marker to UA |
| OAI-SearchBot | `compatible; OAI-SearchBot/1.4; +.../searchbot` | search index | `openai.com/searchbot.json` | recommended allow |
| ChatGPT-User | `compatible; ChatGPT-User/1.0; +.../bot` | user-triggered fetch | `openai.com/chatgpt-user.json` | "robots.txt rules may not apply" |
| OAI-AdsBot | `compatible; OAI-AdsBot/1.0` | ad landing-page check | `openai.com/adsbot.json` | only ad pages |
| ClaudeBot | `ClaudeBot` | training | `claude.com/crawling/bots.json` | honours `Crawl-delay`; names ClaudeBot take priority over AIPREF signal |
| Claude-User / Claude-SearchBot | tokens | user fetch / search | same list | independent settings |
| Claude-Agent | UA token `Claude-Agent/1.0` on a real browser UA | Anthropic-hosted browser (Claude Duet) | `claude.com/.well-known/sail` | not a crawler; match token, verify IP |
| PerplexityBot | `compatible; PerplexityBot/1.0` | search index | `perplexity.ai/perplexitybot.json` | says not training |
| Perplexity-User | `compatible; Perplexity-User/1.0` | user fetch | `perplexity.ai/perplexity-user.json` | "generally ignores robots.txt" |
| Googlebot / GoogleOther / user-triggered | various | search / other / user | three JSON sets + reverse DNS | common crawlers respect robots; user-triggered do not |
| Manus | `Manus-User/1.0` + `Signature-Agent: "https://api.manus.im"` | cloud browser | signature | signed |
| ChatGPT cloud browser | Web Bot Auth, `Signature-Agent: "https://chatgpt.com"` | user task in a cloud browser | `chatgpt.com/.well-known/http-message-signatures-directory` | separate from crawlers; allowlist by signature |
| Meta Muse | signature on `muse.ai`, Personal Agent Protocol | cloud agent | per Arcjet | reported as `META_MUSE` |

Sources: [OpenAI crawlers](https://developers.openai.com/api/docs/bots),
[OpenAI agent access](https://developers.openai.com/commerce/agent-access),
[Anthropic crawlers](https://support.claude.com/en/articles/8896518-does-anthropic-crawl-data-from-the-web-and-how-can-site-owners-block-the-crawler),
[Anthropic hosted browsers](https://support.claude.com/en/articles/18234133-how-do-anthropic-hosted-browsers-identify-themselves-when-they-browse-the-web-on-a-user-s-behalf),
[Perplexity crawlers](https://docs.perplexity.ai/docs/resources/perplexity-crawlers),
[Google verification](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests),
[privatrak test](https://privatrak.com/blog/ai-agents-in-analytics).

**Verified-bot lists in practice.** Cloudflare's directory is shared through
[Radar's bots and agents directory](https://radar.cloudflare.com/verified-bots) and encodes behaviour
(search, agent, training, transact, data collection, security testing, SEO, ads verification, social
preview, feed fetching, monitoring) plus Direct vs Intermediary operation
([verified bots](https://developers.cloudflare.com/bots/concepts/bot/verified-bots/)). Vercel maintains
[bots.fyi](https://bots.fyi/); Arcjet maintains an open, categorised list of 850+ bots
([arcjet/well-known-bots](https://github.com/arcjet/well-known-bots)); the community
[ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) list is what many site owners paste into
nginx. None of them is authoritative: they are inputs to an identity decision, not the decision.

### 3.3 Agentic browsers: the hard half

Context first: ChatGPT Atlas was retired in July 2026 and OpenAI moved browser-based agent work into
ChatGPT itself (a cloud browser and the desktop app), so 2026 traffic is "ChatGPT Work" and the cloud
browser, not Atlas ([OpenAI retirement notice](https://help.openai.com/en/articles/20001371-chatgpt-atlas-retirement)).
That matters because the cloud browser signs (Web Bot Auth) while the desktop/Work browser observed in
tests did not.

An empirical test of 23 agents (49 runs, October 2026) found:

- Most browser agents look exactly like the person: ChatGPT Work's browser, Claude in Chrome, Comet in
  the user's browser, Grok, Browser Use and Playwright MCP all sent a normal Chrome UA, `webdriver:
  false`, the user's IP, and ran the page's scripts. All 15 analytics tools tested counted the Claude in
  Chrome visit as an ordinary visitor.
- Only Claude Cowork (HeadlessChrome), Vercel's agent-browser, Chrome DevTools MCP and a plain
  Playwright script (`webdriver`), and Manus (UA token + signature) identified themselves. Manus was
  the only one that signed.
- The click *timing* was not reliable (two agents wait like a person; accessibility tools click faster
  than any agent). The pointer *path* was: agents placed the cursor on the target in one 200-840 px
  jump with 0-2 other moves, people arrived in 0-2 px steps with 11-642 moves. Even that flagged only
  15 of 21 clicking runs, and a naive version mislabels Voice Control users.
  ([privatrak](https://privatrak.com/blog/ai-agents-in-analytics))
- Anthropic documents `Claude-Agent` for its *hosted* browser and warns to verify the IP from the SAIL
  file, because "anyone can send the same User-Agent header"
  ([Anthropic](https://support.claude.com/en/articles/18234133-how-do-anthropic-hosted-browsers-identify-themselves-when-they-browse-the-web-on-a-user-s-behalf)).
  Arcjet's read is blunt: local browser agents carry the person's identity; no server-side rule can
  name them, and a signature from a local key would prove nothing because the key is extractable
  ([Arcjet](https://arcjet.com/learn/detect-browser-ai-agents)).

### 3.4 The reliability ladder

| Signal | Strength | Spoofable? | What it cannot tell you |
|---|---|---|---|
| Web Bot Auth signature | strongest identity | no (key compromise aside) | which end user; replay if no nonce |
| IP in published range + forward-confirmed reverse DNS | strong network origin | ranges can be stale/shared; cloud IPs are re-published | who chose the URL |
| ASN / hosting / proxy reputation | medium | residential proxies defeat it | identity |
| UA token | weak | trivially | anything |
| Behaviour (rate, route, timing) | medium for automation, weak for identity | yes, and sparse agents evade it | who |
| In-page telemetry (webdriver, pointer) | medium | yes, and accessibility tools false-positive | identity |
| Account/session context | strongest for *actions* | no | whether an agent is driving |

Design consequence: every row in Perimeter must carry an evidence label, and the UI must never present
a UA match as "who". Cloudflare's free tier is the cautionary example: a label from a spoofable header
is a lead, not a finding
([Future Stack Reviews](https://future-stack-reviews.com/cloudflare-ai-crawl-control-free-plan/)).

---

## 4. What site owners actually need (and what they call noise)

### 4.1 The questions, in their words

From vendor docs and owner threads, the recurring questions are:

1. **Who is crawling me?** Named operator if possible; "unknown automation" if not.
2. **How much?** Requests, bytes, pages, share of total traffic, trend.
3. **What did they take?** Which paths/patterns/records, and whether it was the valuable stuff.
4. **Are they obeying my rules?** Did they fetch robots.txt, did they hit disallowed paths, do they
   honour crawl-delay, do they respect Content Signals?
5. **Can I do something per counterparty?** Allow, block, challenge, rate-limit, charge, schedule,
   limit to read-only.
6. **Tell me when it changes.** New agent, 10x spike, verified agent violating policy, canary trip.
7. **Prove it.** Request-level evidence I can export, with bytes/hashes and timestamps.

The robots.nxt launch post is a compact statement of the same list: how many bots, which, what they
cost, what content they crawl; per-bot/category/content rules; price per page; serve a dead page;
strip forms; see exploit attempts
([HN comment](https://news.ycombinator.com/item?id=42309805)).

Concentration matters for the design: HAProxy measured AI crawlers at nearly 1% of its total traffic,
with close to 90% of that from ByteDance's Bytespider - and noted that the top crawler changes over time
([HAProxy, Oct 2024](https://www.haproxy.com/blog/nearly-90-of-our-ai-crawler-traffic-is-from-tiktok-parent-bytedance-lessons-learned)).
A dashboard that hardcodes a handful of vendors will be wrong next quarter; one that ranks identities
by volume and shows "other/unknown" will not.

The pain is operational, not abstract: in the Ars Technica/HN thread on crawler traffic, owners report a
single bot hitting a site 700,000 times in a month and tripping a hosting bandwidth limit, and blocking
entire countries to recover
([HN discussion](https://news.ycombinator.com/item?id=43476337),
[Ars Technica](https://arstechnica.com/ai/2025/03/devs-say-ai-crawlers-dominate-traffic-forcing-blocks-on-entire-countries/)).
That is why "how much, from whom, doing what" beats a risk score.

### 4.2 What the dashboards actually deliver

- Cloudflare: operator-level volume, **data transfer**, status, paths/patterns, robots violations,
  Content Signals, CSV/GraphQL - but labels are UA-only on free, windows roll, and a 5xx bucket is not
  a diagnosis ([Future Stack](https://future-stack-reviews.com/cloudflare-ai-crawl-control-free-plan/)).
- DataDome: 16-dimension drill-down and per-request detail, plus per-agent/endpoint policy.
- HUMAN: permission matrix and 7-day volume per agent.
- TollBit: scrapes vs visits, traffic by agent, referrals.
- Arcjet/Kasada: an explicit evidence level or reason per decision.
- Vercel: top IPs/UAs/paths and WAF actions; "a request being logged doesn't always mean it is
  illegitimate" ([Vercel guide](https://vercel.com/kb/guide/how-to-utilize-vercels-bot-management-features)).

### 4.3 What they call noise

- **A number with no counterparty and no action.** A risk score list with random ids is not a report.
- **Counts that cannot be compared.** Rolling windows, abbreviated numbers, sampled datasets, mixed
  edge/origin status - the Future Stack audit's core complaint.
- **"Agents caught" that includes every cookie-less request.** It inflates the headline and destroys
  trust the first time someone checks a row.
- **Vanity minima.** "Fastest detection" over all sessions says nothing about whether the current
  policy is working.
- **Dashboards that never say "nothing happened".** A quiet screen must show coverage and last-seen
  evidence, or it reads as broken.
- **Blocking advice with no preview.** Owners want a dry-run count ("this rule would have blocked 412
  requests from 3 identities") before enforcing; Arcjet ships `DRY_RUN` for exactly this, Vercel ships
  log mode, Kasada ships monitor mode.
- **Alerts that fire on humans.** OWASP: "do not block users solely because their browser is hardened";
  prefer challenge to block, provide accessible alternatives
  ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html)).

### 4.4 The quiet-state requirement

The screen must render a positive "all clear" from facts:

- "Perimeter saw 12,480 requests from 1,930 clients in the last 24h across 3 apps."
- "No verified agent violated policy. 2 unverified clients tried 3 disallowed paths (blocked)."
- "0 canaries served to unflagged clients. Ledger chain verified at 14:02."

That converts "nothing is happening" into "the sensor works and the answer is no". This is the single
biggest fix for the user's complaint.

---

## 5. Deployment patterns for a local-first desktop product

Sentinel's users host on Vercel, Netlify, Cloudflare, Fly, a VPS, or their own desktop. No single data
path covers all of them. The realistic answer is one analysis core with several ingestion modes.

| Mode | What it sees | Pros | Cons | Evidence |
|---|---|---|---|---|
| **Reverse proxy** (today: `sentinel-perimeter serve`, `:8000` -> upstream, admin `:7701`) | full request/response, bodies, records, can tarpit/decoy/withhold | language-agnostic; real enforcement; records/bytes exact | needs DNS/traffic change; TLS termination for JA3; extra hop; breaks Vercel Bot Protection; cannot run on Vercel/Netlify; per-IP keys need `trusted_proxies` | `cmd/sentinel-perimeter/main.go:40-100`, `package.go:23-53`, [Vercel caveat](https://vercel.com/docs/bot-management) |
| **Framework middleware** (Next `proxy.ts`, Express/Hono, Go) | request earlier than route code; can call platform bot signals | same deploy target; sees session/user; cheap; works on Vercel | per-framework SDKs; Server Functions can bypass a proxy matcher; body/stream limits; tarpitting awkward | [Next proxy](https://nextjs.org/docs/app/api-reference/file-conventions/proxy), [Arcjet Next](https://docs.arcjet.com/sdk/next/bot-protection/quick-start) |
| **Edge worker** (Cloudflare Worker; Vercel/Netlify functions) | request + platform fields (`botManagement.score`, JA3/JA4, detection IDs) | global, no origin change, can serve 402/403/tarpit streams; sees Cloudflare's own verdict | vendor-specific; Free CPU 10 ms; no local persistence; no body insight; policy limited to headers/UA/path | [CF fields](https://developers.cloudflare.com/bots/reference/bot-management-variables/), [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) |
| **Log ingestion** (Cloudflare Logpush, Vercel Log Drains, nginx/Apache, S3) | request metadata offline | zero data-path risk; works everywhere; includes JA3/JA4, WAF action, response bytes, client IP, UA; historical backfill | read-only (no blocking); latency; PII handling; no bodies/records unless the app logs them | [Vercel drain schema](https://vercel.com/docs/drains/reference/logs), [Cloudflare Logpush fields](https://developers.cloudflare.com/bots/reference/bot-management-variables/), [nginx log_format](https://nginx.org/en/docs/http/ngx_http_log_module.html) |
| **Policy export** (robots.txt/Content Signals, CF WAF rule, `vercel.json` mitigate, nginx map) | nothing; it changes enforcement elsewhere | works with every host; owner keeps control; auditable | rule drift; no tarpit; cannot verify without a feedback loop | [Cloudflare WAF rules](https://developers.cloudflare.com/ai-crawl-control/configuration/ai-crawl-control-with-waf/), [Vercel custom rules](https://vercel.com/docs/vercel-firewall/vercel-waf/custom-rules) |

**Recommended shape**

1. **Log ingestion first** as the universal mode. It is the only mode that works for every host, needs
   no traffic change, and already contains the fields owners care about (bytes, IP, UA, JA3/JA4, WAF
   action). TollBit built its analytics business on exactly this argument: server logs see the bots
   that never run JavaScript ([TollBit](https://docs.tollbit.com/docs/step-2-enable-analytics)).
2. **Keep the reverse proxy** as the enforcement mode for VPS/desktop/Fly, where the owner controls the
   edge. It is the only mode that can honestly measure records and bytes taken, because it sees bodies
   (`gateway.go:1559-1590`) and can write `body_sha`/`records` to the ledger (`ledger.go:150-162`).
3. **Add a Cloudflare Worker template** that reads `request.cf.botManagement.*` and either enforces a
   signed policy or forwards the fields to the local core. HTTP-triggered Workers have no duration
   limit, so a streaming tarpit is technically possible; CPU is 10 ms free / 30 s default paid
   ([limits](https://developers.cloudflare.com/workers/platform/limits/)).
4. **Add a Next.js `proxy.ts` snippet** for Vercel users, and explicitly warn that a reverse proxy in
   front of Vercel degrades Vercel's own bot detection. The Next proxy runs before routes, defaults to
   the Node runtime, and a matcher can accidentally skip Server Functions - document both.
5. **Emit policy, not just verdicts.** Generate robots.txt rules, a Cloudflare WAF expression, a
   `vercel.json` mitigate block, and an nginx map. Then verify the deployed rule by ingesting logs
   again. This closes the loop without pretending Sentinel can enforce on a host it cannot reach.

**Identity signals by mode**

| Signal | Proxy | Middleware | Worker | Logs |
|---|---|---|---|---|
| UA | yes | yes | yes | yes |
| IP + ASN + reverse DNS | yes | yes | yes | yes (if logged) |
| JA3/JA4 | only if TLS terminates at Perimeter | no | yes (platform) | yes (Vercel/CF) |
| Web Bot Auth signature | yes (needs HTTP Message Signatures implementation) | yes | yes | no (header usually not logged) |
| cookies/beacon/webdriver | yes | yes | limited | no |
| request/response bodies, records | yes | limited | limited | no |
| canary/decoy hits | yes | yes | yes | no |
| platform bot score | no | via headers if exposed | yes | yes |

This table is the honest product story: no mode is complete, so the UI must say which mode produced a
row and what that mode cannot see.

---

## 6. Legal and ethical limits of active responses

### 6.1 What the law actually says

- **robots.txt is not an access-control technology.** In *Ziff Davis v. OpenAI* (S.D.N.Y., Dec 15,
  2025), the court dismissed the DMCA 1201 claim: robots.txt directives are "merely requests" and do
  not "effectively control access" - "no more than a sign requesting that visitors 'keep off the grass'
  effectively controls access to a lawn"
  ([opinion PDF, pp. 6-7](https://cdn.openai.com/pdf/2025-12-15-opinion-and-order-dckt-968-0.pdf)).
  The Nepenthes README's stronger claim that robots.txt is "legally unenforceable" overstates the
  holding: the court decided DMCA anti-circumvention, not contract or trespass.
- **Terms of service bind users, not the public.** *Meta v. Bright Data* (N.D. Cal., Jan 2024) held
  that Meta's terms could not be read to prohibit logged-off scraping of public data, that a perpetual
  scraping clause was unenforceable, and that a CAPTCHA does not turn public data private; "those who
  do not subscribe to Meta services do not see the Terms and cannot be bound thereby"
  ([Quinn Emanuel summary](https://www.quinnemanuel.com/the-firm/news-events/client-alert-what-does-the-meta-v-bright-data-summary-judgment-ruling-mean-for-web-scraping)).
- **But a stated agent policy can support CFAA claims.** In *Amazon v. Perplexity* (N.D. Cal., Mar 9,
  2026), the court granted a preliminary injunction finding Amazon likely to prevail under the CFAA and
  California's CDAFA because Comet accessed logged-in accounts without identifying as an agent,
  contrary to Amazon's terms; user consent did not authorize it, and a cease-and-desist strengthened
  the record. The case is on appeal, so this is persuasive, not settled
  ([Cooley analysis](https://www.cooley.com/news/insight/2026/2026-03-17-court-finds-ai-agent-may-violate-state-federal-law-by-accessing-amazon-accounts-without-authorization)).
- **In the EU, the hook is Article 4 DSM.** Content Signals' text is drafted as an "express reservation
  of rights" under Art. 4 of Directive 2019/790; the AIPREF draft deliberately stays neutral on whether
  preferences create obligations
  ([contentsignals.org](https://contentsignals.org/),
  [AIPREF](https://ietf-wg-aipref.github.io/drafts/draft-ietf-aipref-vocab.html)).
- **Privacy law applies to the defence.** Fingerprinting and long-lived IP storage need a lawful basis,
  disclosure, minimisation, and short retention; the ICO has warned that legitimate interests cannot
  replace consent where consent is required
  ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html),
  [ICO](https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/09/fact-vs-fiction-ico-debunks-myths-on-storage-and-access-technologies/)).
  Perimeter is already aligned: the ledger stores a keyed IP hash, never the raw address, and the
  session store's raw addresses are swept by the retention policy (`ledger.go:42-60`,
  `config.go:44-49`).

**What this means for product copy.** Do not sell "they violated robots.txt, so it is illegal". Sell:
"you stated a policy; here is the notice; here is the evidence that this counterparty saw the policy
and did X". That is the stack that survived *Amazon v. Perplexity*, and it does not depend on the
DMCA theory *Ziff Davis* rejected.

### 6.2 Active responses: where the lines are

| Response | Acceptable when | Avoid |
|---|---|---|
| 403/402 with a licensing body | always; it is your server | pretending it is a technical error |
| Rate limit / slow response (tarpit) | suspected automation, bounded concurrency and time | unbounded holds that exhaust your own workers; hiding it from your own logs |
| Decoy pages/links | only for suspected clients; noindex; no personal data; factual content; no malware | links visible to all users; hidden Unicode/a11y traps (Sentinel already forbids this in `AGENTS.md`); misinformation; impersonation |
| Plausible-but-wrong data | low-stakes catalog/pricing, disclosed in policy | safety, health, financial, or legal information; anything a human might rely on |
| Proof-of-work / challenge | with an accessible alternative and a low difficulty | punishing all `Mozilla` UAs; unaffordable CPU on mobile |
| Blocking by country/ASN | last resort, documented | collateral blocking of legitimate users (HN is full of regret) |
| "Poisoning" training data | legally and ethically contested | claiming it works; it may be filtered, and it can harm third parties who rely on the content |

EFF's position is the best ethical north star: scraping is a legitimate technique used by archives and
research; the problem is destructive scale; CDNs, static generation, and targeted rate limits come
before CAPTCHAs/fingerprinting, which "carry privacy and usability trade-offs"
([EFF](https://www.eff.org/deeplinks/2025/06/keeping-web-under-weight-ai-crawlers)). OWASP's ladder is
the operational version: log low confidence, step up medium, tarpit high, soft-block very high, manual
review confirmed abuse; never hard-block on a single signal; never block hardened browsers outright
([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html)).

Cloudflare's AI Labyrinth is the reference design for doing this without becoming the bad actor:
pre-generated factual pages, invisible to humans, noindex, only shown to suspected scrapers, no
misinformation, and the follow event used as evidence
([blog](https://blog.cloudflare.com/ai-labyrinth/)).

Nepenthes is the counter-example: its own README calls it "deliberately malicious", warns of high CPU
and search de-indexing, and cannot distinguish a search engine from an AI crawler. A desktop product
that ships that by default is shipping a footgun.

---

## 7. Capability analysis: the 10, in detail

Ranked by (owner value x differentiation) / effort, and constrained by what the repo can already do.
Each item names the evidence and the code hook.

### 1. Identity resolution with an evidence level, and one row per counterparty
Resolve a session to an operator/crawler using, in order: Web Bot Auth signature, IP range +
forward-confirmed reverse DNS, UA token, behaviour, unknown. Show the evidence next to the name, and
show "unknown automation" as a first-class bucket. This is the difference between a lead and a finding.
- Market: Arcjet's SIGNATURE/IP/FINGERPRINT/UNVERIFIED ladder; Cloudflare verified-bot rules;
  Google's forward/reverse DNS procedure; the Future Stack audit showing UA labels prove nothing.
- Code: sessions already carry UA and IP (`gateway.go:145-181`); nothing classifies them today
  (`detector.go:262-283` is the only UA logic). The admin API must expose `bot`, `operator`,
  `category`, `evidence`, `spoofed`.

### 2. Per-identity policy: allow / block / rate-limit / challenge / charge, with a dry-run preview
One policy per counterparty, optionally per path pattern; preview "would have blocked N requests from
M identities in the last 7 days" before enforcing. Persist policy and show it on every row.
- Market: DataDome (intent/allow/block/rate/time-box/monetize at agent, endpoint, custom-rule levels);
  HUMAN (content/engage/account/login/change/checkout + per-minute rate limit); Cloudflare
  (allow/block/charge); Arcjet `DRY_RUN`; Kasada monitor mode; Vercel log mode.
- Code: the ladder toggles are global (`Monitor.tsx:465-500`); Shield rules and budgets are global
  too (`internal/perimeter/shield.go`, `config.go:60-100`). Add a policy map and make it the source
  of truth for the ladder.

### 3. "What they took": bytes, records, pages, paths, share, per identity
Replace "agents caught" with a factual ledger: requests, bytes served, distinct records, top paths and
patterns, first/last seen, share of total traffic, trend. Export CSV.
- Market: Cloudflare's data-transfer column and `sum { edgeResponseBytes }`; its popular-paths/pattern
  view; TollBit's "scrapes vs visits"; Vercel drains carry `responseByteSize`.
- Code: the gateway already counts distinct records per session and per IP (`gateway.go:1559-1590`,
  `coverage.go`), the ledger already stores exact `body_sha` + `records` (`ledger.go:150-162`), and the
  UI type just omits `records` (`api.ts:1179-1192`). Bytes are not counted yet; add a counting writer
  next to `countStream`.

### 4. Robots and preference compliance as a first-class panel
For each named agent: did it fetch robots.txt, when, which disallowed paths did it hit, does it honour
crawl-delay, does it understand Content Signals/AIPREF. Label retroactive artefacts honestly.
- Market: Cloudflare's Directives tab (availability, Content Signals presence, violations, readiness);
  its docs' own warning that violations are computed against the current file; the AIPREF vocabulary
  and Content Signals.
- Code: the session has only a `robots` boolean (`gateway.go:170`); `referenceHonestFile` already
  rewrites honest-file references (`gateway.go:2130`). Parse and store the fetched robots.txt, then
  compare paths against the rules that were live at request time.

### 5. Evidence view and export from the existing ledger
A per-identity evidence pack: first/last seen, UA and IP hash, pages and records served, canary/decoy
hits, exact body hashes, chain verification, and a one-click JSON/PDF export. This is the feature that
makes a block defensible.
- Market: Cloudflare's per-request drill-down and detection IDs; DataDome's request detail (headers,
  AS, reverse DNS, model, response); Kasada's reason per decision; OWASP's canary-content advice.
- Code: everything is already written (`ledger.go:64-162`; the chain fields at `ledger.go:60-84` and
  `217-233`), Witness already renders a chain OK/FAIL in its evidence pack
  (`cmd/sentinel-vantage/witness_evidence_cli.go:137`), and the repo has an evidence-route test with
  ledger lines containing `ip`, `ua`, `path`, `status`, `body_sha`, `records`
  (`cmd/sentinel-vantage/evidence_route_test.go:40`). No new detection needed.

### 6. Web Bot Auth verification, and a "signed by" badge
Verify `Signature` / `Signature-Input` (`tag=web-bot-auth`) against the operator's published JWKS,
require a signed `Signature-Agent`, enforce short `expires`, and show "signed: chatgpt.com" or
"signed: unknown key". Cache keys; expose the operator in the identity row.
- Market: Cloudflare's verification rules and limitations; OpenAI's cloud browser signs with
  `https://chatgpt.com`; Manus signs with `api.manus.im`; Arcjet reports SIGNATURE evidence; the
  Web Bot Auth draft defines exactly what to verify.
- Code: no signature code exists today (confirmed by grep). It is a bounded, testable addition
  (RFC 9421 subset) and a genuine differentiator for a local-first product.

### 7. Log ingestion mode (Vercel drains, Cloudflare Logpush, nginx) with a parser and a coverage banner
Accept NDJSON/JSON, map fields to the same session model, and show what the mode cannot see. This is
what makes Sentinel usable for the majority of users who will never move their DNS.
- Market: Vercel's drain schema includes `clientIp`, `userAgent`, `ja3Digest`, `ja4Digest`,
  `wafAction`, `statusCode`, `responseByteSize`; Cloudflare's Logpush carries BotScore/DetectionIDs;
  nginx can log `$remote_addr`, `$request`, `$status`, `$bytes_sent`, `$http_user_agent`,
  `$request_time`; TollBit built analytics on this exact premise.
- Code: the admin API is already an HTTP service (`admin.go:17-37`); add `POST /ingest` and a mode
  field, and make the UI say "ingested logs: no bodies, no decoys".

### 8. Change detection and alerts that name the counterparty
Alert on: a new named agent, a 10x volume change, a verified agent hitting a disallowed path, a
signature claim that fails verification, a canary trip, and a coverage gap (no requests for N minutes).
One alert should carry the identity, the evidence, and the policy that fired.
- Market: Arcjet `get-anomalies`/`get-security-briefing`; OWASP's 3-sigma dashboard guidance; Vercel
  Firewall Alerts; Cloudflare's volume-change summary.
- Code: the event bus already emits request/score/ladder/decoy_hit/canary_served/tarpit/attack
  (`internal/events/events.go:16-22`), and `core.go` already consumes Perimeter for Maze stats
  (`core.go:1477-1496`). Alerts are a projection of events plus identity, not new detection.

### 9. A response ladder that is per-identity, logged, bounded, and fair
Keep decoys/tarpits, but only for clients with sufficient evidence; cap concurrency and duration;
never inject decoy links visible to humans; noindex; log every action and its reason; provide an
allow path for verified agents and an appeal/contact path for the rest.
- Market: AI Labyrinth (only suspected scrapers, noindex, factual); Anubis (per-rule difficulty,
  disguised DENY, but "nuclear" caveat); OWASP (graduated response, don't block hardened browsers);
  EFF (targeted rate limits before CAPTCHA/fingerprinting); Nepenthes' own warnings (de-indexing).
- Code: the ladder is global today (`Monitor.tsx:465-500`), decoy links are injected into HTML
  (`gateway.go:1487`), and tarpits are capped globally at 50 / 2 per session
  (`gateway.go:31-34`). The Dec 6 evaluation already proved global injection harms humans
  (`plans/lead/01-perimeter.md:41`).

### 10. Treat unidentifiable browser agents as the account holder, and give agents a good path
For clients that look human but act at machine speed: rate-limit sensitive actions per account, require
confirmation for irreversible ones, and offer Markdown/API endpoints so agents need not drive forms.
Show them as "human session with automation signals", never as a fake named bot.
- Market: Arcjet's policy for Comet/Claude in Chrome; privatrak's finding that all 15 analytics tools
  tested counted a Claude in Chrome visit as an ordinary visitor; HUMAN's action permissions; OpenAI's
  guidance to allowlist its agent and keep page-level controls; Amazon v. Perplexity showing terms can
  require agent self-identification.
- Code: Perimeter has no account notion (the proxy is anonymous), but Vouch already provides a
  verified-client tier (`config.go:23-25`, `gateway.go:348-370`) and can be the basis for an
  "identified customer" lane. Be explicit that identity beyond the session is out of scope for the
  proxy-only mode.

### The screen this implies (information architecture)

If the top-10 is the "what", this is the "where". Six blocks, in this order, all driven by facts the
gateway already has or can cheaply add:

1. **Status strip** - "Watching Tradequote · 12,480 requests / 1,930 clients / 24h · mode: proxy ·
   ledger chain OK · last event 14:02". Answers "is it on and is it working". Today only an "offline"
   banner exists (`Monitor.tsx:459-467`).
2. **Composition bar** - humans / verified agents / unverified automation / unknown, each with
   requests and bytes. Answers "who is my traffic". Replaces the "Sessions" headline
   (`Monitor.tsx:424`).
3. **Counterparty table** - one row per identity (named agents first, then "unknown automation"
   clusters, humans collapsed), sorted by bytes or requests: name + operator, category, evidence badge
   (signature / IP / UA / behaviour / unknown), requests, pages, bytes, records, policy, last seen, top
   path. This is the table operators actually want; DataDome's agent view and HUMAN's permission table
   are the reference.
4. **Detail drawer** - four tabs for the selected identity: **Outcome** (bytes, records, top paths and
   patterns, first/last seen), **Compliance** (robots fetched, disallowed hits, crawl-delay),
   **Evidence** (IP hash, UA, canary/decoy hits, ledger lines, body hashes, export), **Policy**
   (allow/block/rate/challenge/charge with a dry-run count and an apply button).
5. **Changes / alerts** - new identity, volume spike, verified agent violating policy, failed signature,
   canary trip, coverage gap. Each carries name + evidence + policy.
6. **Coverage card** - deployment mode, apps covered, what this mode cannot see (bodies, JA3,
   signatures), ingestion health. This is the honesty layer that makes the product trustworthy.

Empty state: instead of "No sessions yet. Start Perimeter with make dev" (`Monitor.tsx:534`), render
the status strip plus "No unauthorized activity in the last 24h" and the coverage facts. Quiet is a
result, not an absence.

### Also ship (small, high leverage)

- **A real quiet state**: coverage (apps, requests, clients, last event, chain OK) + "no policy
  violations" as a first-class panel.
- **Counterparty search/filter** by name, operator, category, evidence, policy, and "unknown".
- **A mode/coverage badge** on every number ("proxy: full"; "logs: no bodies"; "worker: no JA3").
- **A "why" panel** that shows the top three contributions from `Model.Contributions`
  (`model.go:49-57`) in words, plus the evidence level - not just a probability.
- **Consistent vocabulary**: one definition of "agent" across Monitor and Maze stats
  (`Monitor.tsx:371` vs `core.go:1490-1495`).

### Remove or demote

- The truncated session id as the primary key (`Monitor.tsx:683`); use it only in a detail drawer.
- "Agents caught" as a headline when it counts `level >= 2` sessions, including one-request CLIs
  (observed live; see 1.3).
- "Fastest detection" as a top-five metric (`Monitor.tsx:106-116`, `428`); it is a minimum over a
  noisy set and invites gaming.
- Global ladder switches without a preview (`Monitor.tsx:465-500`).
- Per-session risk sparklines for every visitor; risk belongs on the identity row, with evidence.
- Separate "Maze" and "Perimeter" counters for the same events (`core.go:1477-1496` already re-derives
  Maze stats from Perimeter, which is a sign the split is artificial).

---

## 8. What to verify before building (cheap, decisive)

1. **Does the demo app have named agents at all?** Point Perimeter at Tradequote and run GPTBot-,
   ClaudeBot-, and PerplexityBot-shaped requests from the published ranges (or a local stand-in) and
   confirm the identity resolver lights up. If the only traffic is browser-use, the identity feature
   will look empty in the demo - so the demo needs at least one named crawler and one signed agent.
2. **Can the proxy see bytes without copying bodies?** `countStream` already tees into a pipe
   (`gateway.go:1559-1590`); add a byte counter and confirm it matches `body_sha` line counts.
3. **What does the ledger cost at demo volume?** One `served` line per distinct body per session is
   already deduped (`ledger.go:150-162`); measure with the demo's page/record counts.
4. **Can Web Bot Auth be verified offline?** Fetch `chatgpt.com/.well-known/http-message-signatures-directory`
   and `api.manus.im` once, cache the JWKS, and verify a recorded signed request in a test. If the
   directory is unreachable, show "signed: unverified key" rather than failing the request.
5. **What is the false-positive rate of a "verified agent" rule?** Replay the repo's labeled
   `data/sessions.jsonl` (if present) and the Dec 6 evaluation runs; a policy layer that misfires on
   humans is worse than no policy.
6. **Which deployment mode can the demo honestly show?** Proxy is the only one with bodies/records;
   if the demo is on Vercel, use log ingestion and say so in the UI.

---

## 9. Source notes and corrections

- The Nepenthes README says robots.txt is "legally unenforceable" citing *Ziff Davis v. OpenAI*. The
  actual holding is narrower: robots.txt is not a DMCA 1201 "technological measure", and ignoring it
  is not "circumvention". Do not repeat the stronger claim.
- Cloudflare's own docs annotate UA-based AI crawler filtering as spoofable; its paid detection IDs
  are "reliably verified" but still do not establish intent. Treat every label as a lead with an
  evidence level.
- Vercel explicitly warns that a reverse proxy in front of Vercel degrades its bot detection. This is
  a product constraint for Sentinel, not a footnote.
- Most AI browser agents are invisible to server-side identity today; the honest product position is
  "we can see the automation sometimes, and we can limit the action always".
- Amazon v. Perplexity is a preliminary injunction on appeal; use it as support for "state a policy
  and require identification", not as settled law.

---

## 10. Bottom line: the ranked 10

Ordered by owner value x differentiation / effort. Detail and citations are in section 7.

1. **Identity + evidence per counterparty** - name the operator or say "unknown", and show
   signature/IP/UA/behaviour evidence. (Arcjet's ladder; Cloudflare's free-plan label critique;
   `gateway.go:145-181` already has UA+IP.)
2. **Per-identity policy with dry-run preview** - allow/block/rate/challenge/charge per agent and
   route, previewed before enforcing. (DataDome's six policies; HUMAN's permissions; Arcjet `DRY_RUN`;
   current ladder is global, `Monitor.tsx:465-500`.)
3. **"What they took": bytes, records, pages, paths, share** - the number owners actually want.
   (Cloudflare's data-transfer column; TollBit's scrapes-vs-visits; `ledger.go:150-162` already stores
   body hashes and record counts; `api.ts:1179-1192` drops them.)
4. **Robots/Content Signals compliance panel** - fetched? disallowed hits? crawl-delay? honest about
   retroactive violations. (Cloudflare Directives; AIPREF; current state is one boolean,
   `gateway.go:170`.)
5. **Evidence pack + export from the existing ledger** - chain, body hashes, canaries, timestamps.
   (DataDome per-request detail; Kasada's reason; `ledger.go:64-162`; Witness already verifies a chain.)
6. **Web Bot Auth verification and a "signed by" badge** - the only strong identity signal available
   to a self-hosted product. (Cloudflare/OpenAI/Manus; no signature code exists in the repo today.)
7. **Log ingestion mode** (Vercel drains, Cloudflare Logpush, nginx) with a coverage banner - the only
   mode that works for every hosting target. (Vercel drain schema has JA3/JA4 + bytes; TollBit built on
   server logs; `admin.go:17-37` is already an HTTP service.)
8. **Counterparty-level change alerts** - new agent, 10x spike, policy violation, failed signature,
   canary, coverage gap. (Arcjet anomalies; OWASP 3-sigma; events already exist,
   `internal/events/events.go:16-22`.)
9. **A bounded, per-identity response ladder** - decoys only for suspected clients, noindex, logged,
   capped. (AI Labyrinth's constraints; Anubis' "nuclear" caveat; the Dec 6 evaluation failure,
   `plans/lead/01-perimeter.md:41`.)
10. **Treat unidentifiable browser agents as the account holder** - rate-limit and confirm actions,
    offer Markdown/API, never fake a name. (Arcjet on Comet/Claude in Chrome; privatrak's 15/15 tools
    blind spot; HUMAN's action permissions.)

The screen that follows from this is in section 7 ("The screen this implies"): status strip,
composition, counterparty table, four-tab detail, changes, coverage - with a real quiet state.

