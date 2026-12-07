# L9 — Red Team: a real agent team, not a pipeline

Branch: `lead/red-team` · Engine: `internal/adversary` · Screen: Vantage → Red Team

Owner's verdict on the current state, and it is correct: *"it doesn't attack anything, it has no
effect, and there is no difference between Vantage and Sentinel."* The engine is a **fixed
pipeline**: `recon → surface → probe → static → deep → breach → judge`, each stage running once, in
order, unable to ask another a question. A lead found in `deep` can never send `recon` back for
context. That is a scanner with a transcript, not a team.

This plan replaces the pipeline with a **lead queue and six named agents with independent roles**,
and makes three things true that are not true today:

1. **It attacks.** Attacking is the default, not a checkbox: the run logs in, registers a second
   account, and reads the owner's objects as someone else. Depth is measured, not asserted.
2. **It proves.** Every finding carries a differential (baseline vs. payload) and a replay. A
   finding the run cannot replay is `tentative`, and a `tentative` finding never reaches the fix
   plan.
3. **It hands over a fix plan**, not prose: a machine-readable contract a future MCP server exposes
   as tools to the operator's own coding agent.

Research behind this plan: `docs/research/2026-12-07-agentic-pentest-architecture.md` (how the strong
agentic pentest systems are wired, with sources) and `docs/research/2026-12-07-auth-probes.md` (the
authenticated probe sequences, class by class).

## 1. Why the current engine cannot get deeper (diagnosis, not opinion)

| What exists | Why it caps depth |
|---|---|
| Seven stages, fixed order, one pass each | A stage cannot re-run with new context. `/admin` discovered during exploitation can never be crawled for forms. |
| `s.requests >= s.max` per run, no per-agent share | The loudest check spends the budget; the validator and reporter get whatever is left. |
| `checkIDOR` reads anonymous JSON samples | It proves *anonymous* access to a record. It cannot prove the interesting case: **B reads A's record**. |
| `checkCSRF` reads forms from crawled pages | It never posts. A form is reported as "no token" without proving the state changed. |
| JWT check is `alg:none` + a 14-word secret list | No `kid`, no `jku`, no claim confusion, no expiry handling, and it never resends a token to a protected route to see if the response differs. |
| One identity: anonymous, or the operator's cookie | The single highest-yield test on your own app — two accounts, A's object read by B — is impossible to express. |
| No coverage ledger | "14 findings" is indistinguishable from "14 findings because 300 routes were never reached". |

## 2. The new shape

### 2.1 The lead queue replaces the stage list

A **lead** is one hypothesis worth spending requests on. It is created by any agent, claimed by any
agent, and closed with a verdict. Everything the engine learns becomes a lead, and every lead ends
in a terminal state, or it is named in the report as unfinished.

```
                     ┌──────────────────────────────┐
                     │        Coordinator           │  scope, budget, ledger
                     │  never sends a request       │  decides when the run is done
                     └───────────┬──────────────────┘
                                 │ leads
   ┌─────────┬──────────┬────────┴────────┬──────────┬───────────┐
   │         │          │                 │          │           │
┌──▼───┐ ┌───▼────┐ ┌───▼─────┐ ┌─────────▼──┐ ┌─────▼────┐ ┌────▼─────┐
│Scout │ │Profiler│ │Breaker  │ │ Flow       │ │Cartograph│ │Judge     │
│recon │ │surface │ │injection│ │ auth, two  │ │ authz    │ │report +  │
│crawl │ │headers │ │SSRF,    │ │ accounts,  │ │ matrix   │ │fix plan  │
│      │ │cookies │ │traversal│ │ sessions   │ │          │ │          │
└──────┘ └────────┘ └─────────┘ └────────────┘ └──────────┘ └──────────┘
                                 │
                          ┌──────▼──────┐
                          │  Verifier   │  deterministic replay only:
                          │             │  confirm or downgrade. Never invents.
                          └─────────────┘
```

The screen already shows six; the roster below gives each a person. **Exploiter splits into Breaker
and Flow and Cartographer**, because injection, stateful auth and the authz matrix are three different
jobs and running them as one is how they all stay shallow. Prober becomes Breaker, so the name says
what the work is.

| Agent | Owns | Produces leads of class |
|---|---|---|
| **Scout** | crawl, JS, browser, tech fingerprint, robots/sitemap, route inventory | `route`, `form`, `script`, `endpoint` |
| **Profiler** | headers, TLS, cookies, CORS, methods, banner, error verbosity | `config` |
| **Breaker** | parameter fuzzing: reflection, SQL, traversal, SSRF, open redirect, XXE | `inject` |
| **Flow** | login discovery, session, JWT, replay, CSRF, rate limit, default creds | `auth`, `session`, `csrf` |
| **Cartographer** | the authz matrix: route × identity × object | `idor`, `escalation` |
| **Judge** | ranks proven findings, writes the narrative and the fix plan | — (consumes) |
| **Verifier** | replays each finding, then confirms or downgrades it | — (gates) |

### 2.2 Lead classes (the vocabulary every other section uses)

A lead class is both the thing being tested and the unit of ownership: exactly one operator owns each
class, so a lead can never be orphaned by accident.

| Class | Owner | The hypothesis in one line |
|---|---|---|
| `route` | Scout | a page or path exists that nothing links to |
| `form` | Scout | a form exists and its fields are worth exercising |
| `script` | Scout | shipped JavaScript names an endpoint |
| `endpoint` | Scout | a route takes parameters |
| `config` | Profiler | a header, cookie, TLS setting or method is wrong |
| `inject` | Breaker | an input reaches a sink unescaped or unsafely |
| `redirect` | Breaker | an address comes back as a destination |
| `traversal` | Breaker | a name is joined onto a path without confinement |
| `auth` | Flow | a login exists and accepts a credential |
| `session` | Flow | a session token is weak, fixed, or outlives its logout |
| `jwt` | Flow | a token's signature, claims or lifetime can be abused |
| `csrf` | Flow | a state change is accepted from another origin |
| `idor` | Cartographer | identity B reads an object identity A owns |
| `escalation` | Cartographer | identity A reaches what only a privileged identity may |

Sixteen classes, seven owners, one rule: a lead whose class has no owner is a coordinator bug, and the
queue refuses to close the run while one exists.

### 2.3 Coverage ledger: what "done" means

No run finishes while a lead is `needs_follow_up`. Every lead has a terminal state:

```
new → claimed → probing → {reported | ruled_out | no_issue | needs_follow_up | budget_exhausted}
```

The report prints the ledger: routes discovered, routes reached, parameters exercised, identities
used, leads open, and the reason for each unfinished one. "Nothing found" becomes a claim you can
check, which it is not today.

### 2.4 Three budgets, not one

| Budget | Why |
|---|---|
| Global request cap (the existing `s.max`) | The whole run stays bounded. |
| Per-agent share (Scout 25%, Breaker 35%, Flow 20%, Cartographer 15%, reserve 5%) | A parameter fuzzer cannot eat the auth work. |
| Per-lead cap (default 12 requests) | One lead cannot become an afternoon. |
| **Reserve, untouched** | The Verifier and Judge always have budget to finish; without this a run can end with findings it cannot replay. |

Spent against a mutex-guarded ledger, exactly like the current `charge()`, so parallel agents stay
correct.

### 2.5 The evidence contract (this is what makes it a tool)

```go
type Evidence struct {
    Baseline  Exchanges  // identity, request, response (status, hash, excerpt)
    Payload   Exchanges  // same, with the probe
    Delta     string     // the attributable difference, in words
    Replay    string     // one command or one internal call that reproduces it
    Replayed  bool       // set by the Verifier, not by the agent
}
```

Confidence becomes a typed tier, and the tier is what gates everything downstream:

| Tier | Meaning | Reaches the report | Reaches the fix plan |
|---|---|---|---|
| `proven` | differential + replay succeeded | yes, as a vulnerability | yes |
| `firm` | differential, replay not run or budget-exhausted | yes, marked | no |
| `tentative` | a single observation, or an absence (`no CSP`) | yes, in an appendix | no |

The current `Confirmed`/`likely` strings map onto this, so the store and screen keep working.

## 3. What each agent actually does

### 3.1 Scout — 25% of budget

Keeps the existing crawl, browser discovery, and static bridge. Adds:

- **Route inventory from source**: when a folder is given, parse routes from Go `http.HandleFunc`,
  Express `app.get/post`, FastAPI `@app.get`, Django `urls.py`, Rails `routes.rb`, Next.js
  `app/**/page.tsx`. A route the app registers and never links is exactly what an attacker tries
  first, and today it is invisible in folder mode.
- **Soft-404 calibration** before entering any path space (the engine has `fallbackBody`; make it
  mandatory for every exposure lead).

### 3.2 Profiler — 10%

The current `surface` checks, unchanged in substance, now emitting leads instead of findings so a
`config` lead can be closed by a later, deeper pass (a header the proxy adds on one route only).

### 3.3 Breaker — 35%

The current `probe`/`deep` parameter checks, converted to differential form:

- Every probe gets a **baseline** first (same request, benign value) and only a *delta* is a lead.
- Reflection: the marker must appear **unescaped in an HTML context**, judged by content type and a
  parse, not by `strings.Contains`.
- SQL: error-based (existing) plus **boolean-blind on stable pages** (existing) plus **time-based**
  behind a flag, because a slow target makes it noise.
- SSRF: loopback callback (existing), extended to a DNS callback when the operator's network allows.
- Traversal: existing path probes plus encoded variants and a Windows-targeted set.

### 3.4 Flow — 20%: the authenticated half

This is the biggest gap and the highest-value work. Full probe sequences, each with its own budget
line, are specified in `docs/research/2026-12-07-auth-probes.md`. The essentials:

1. **Login discovery**: parse the real form (action, method, fields); if none, try `/login`,
   `/signin`, `/auth/login`, `/api/login`, `/session`. For JSON APIs, read the 422 body for field
   names; for GraphQL, introspection first, then a probe mutation.
2. **Two identities.** Either the operator supplies A and B, or the app self-registers: Flow
   registers `a+<run>@…` and `b+<run>@…`, verifies by reading a page only a logged-in user sees.
   Without a second identity, the authz work cannot happen and the report says so.
3. **Session hygiene**: cookie flags, value rotation on login, pre-login cookie replay, post-logout
   replay. Each compared against a protected marker page, never against a status code.
4. **JWT**: `alg:none`, weak HMAC from a 20-word list seeded with the app's own name, `kid`
   traversal, `jku` to a loopback JWKS, claim swap (`role`, `isAdmin`, `sub`), expired token. Every
   one is one request against a **protected** route with the token as the only difference.
5. **CSRF**: submit each state-changing form with no token, a wrong token, and a foreign `Origin`;
   prove it by reading the changed state back, then restore it.
6. **Rate limit / lockout** on a throwaway account only, spaced 300 ms, capped at 20 attempts.

### 3.5 Cartographer — 15%: the authz matrix

Builds the table that no pipeline can build:

| route | anonymous | A | B | verdict |
|---|---|---|---|---|
| `GET /api/notes/1` | 401 | 200 | **200** | IDOR, proven |

Rules that keep it honest:
- B sees A's object **with A's marker or A's identity fields**, and B's own collection does not list
  it, and anonymous is denied. All three, or it is not a finding.
- A public catalogue voids the test (anonymous control 200) — the existing `wasPublished` rule.
- Escalation: A reads an admin-only route while anonymous is denied and an admin identity is not
  available; reported as `firm`, not `proven`, unless the response carries an admin marker.

### 3.6 Verifier — reserve only

Takes a finding's `Replay` and runs it: same identity, same request, once. Success keeps `proven`;
failure downgrades to `tentative` and the finding says why. It never explores, never sends a request
that was not already sent, and cannot create a finding. This is the component that makes the
difference between the 5%-valid slop HackerOne measured and a report a developer acts on.

### 3.7 Judge

Ranks only `proven` and `firm` rows, writes the executive summary, and emits the **fix plan**. The
model, when configured, may write prose; it may not add, remove, or re-rank a finding. Rules-only
runs produce the same structure.

### 3.8 The team, by name

A half-dozen agents with roles is a diagram. Seven **operators** with names, handles, specialities, a
live console and a record is something a person can watch, trust, and pay for. Five of them claim
leads from the queue; the Verifier and the Judge work only on what the others produced, which is what
keeps them from exploring. Same engine, one identity layer on top: the names are display, and
everything underneath — who holds which lead, how many requests, what they proved, what they could not
— is read from the queue, not invented for the screen.

#### The roster

| Handle | Name | Role | Speciality | What a run sounds like |
|---|---|---|---|---|
| `@scout` | **Steve** | Scout | route and surface discovery | *"Surface mapped: 41 routes, 8 of them unlinked. Six take parameters."* |
| `@profiler` | **Dana** | Profiler | configuration and transport | *"The session cookie is readable by script. No CSP on any route."* |
| `@breaker` | **Peter** | Breaker | injection, SSRF, traversal | *"`q` changes the answer with the truth of a condition I wrote."* |
| `@flow` | **Marcus** | Flow | authentication and session state | *"I am in as two users. The token survives logout."* |
| `@cartographer` | **Alice** | Cartographer | authorization matrix | *"User B read user A's note. Twice, to be sure."* |
| `@verifier` | **Raj** | Verifier | replay and truth | *"Confirmed: 11 of my 13 attempts replay. Two were noise; they are out."* |
| `@judge` | **Nora** | Judge | report and fix plan | *"Ordered by what a copier would hit first. Here is the plan."* |

Short, ordinary names on purpose: a report that says *"Alice proved it"* is instantly readable, and a
name is easier to say on a call than a role. The handle stays because it is what the wire carries.

Why a name and a handle instead of "Agent 3": when a report says *"Alice proved it"*, the operator is
reading a claim about a check that has an owner, a budget and a replay — and can go and read that
operator's console. A numbered stage cannot be trusted this way, because a stage has no accountability.

#### What each operator has in the product

1. **A console** (Vantage → Red Team → Team → click a handle). Live, per run:
   - their **current lead**, in plain language (`GET /api/notes/1 as user B`);
   - their **queue depth** and what they have closed, by verdict;
   - their **request meter** against their own budget share, so "who is eating the run" is visible;
   - their **findings**, each with the tier the Verifier gave it;
   - their **messages**: every step the engine already records, but attributed to a person instead of
     a stage, and filterable.
2. **A record across runs**: leads claimed and closed, findings proven, findings downgraded by the
   Verifier, requests spent, average time per lead, and their "hit rate" — proven findings per hundred
   requests. This is the number that makes the feature worth paying for: it grows as the team learns
   the app.
3. **A state**, shown on the team strip: `idle`, `working`, `waiting on <handle>` (a lead blocked by
   another operator's result), `done`, `budget-exhausted`.

#### The part that is not decoration

A name on a card is worth nothing unless the card reports something the engine actually did. So:

- **Every lead is claimed by exactly one operator**, and the claim is a row with a lease. The console
  shows the row, not a copy of it.
- **The hit rate is computed from the ledger**, never from the model. `proven findings / requests
  spent`, per operator, per run and lifetime.
- **A message is a step**, and steps already exist and are already streamed. The only new thing is the
  `operator` column and the phrasing.
- **"Waiting on"** is derived: a Flow lead for `POST /api/notes` cannot be worked before Scout has
  recorded the form. The dependency is real, so the UI shows a real wait instead of a spinner.

#### One innovation that costs almost nothing and changes the feel

**The operator's own words, from rules.** Each agent gets a small phrasebook — a dozen templates
keyed by the lead class and its verdict — so the transcript reads like a person reporting, with no
model in the loop:

```go
// internal/adversary/voice.go
{cls: ClassIDOR, verdict: VerdictProven}: "{{.Identity}} read {{.Owner}}'s {{.Noun}} ({{.Path}}). " +
    "Anonymous is refused, and it is not in {{.Identity}}'s own list.",
{cls: ClassJWT, verdict: VerdictProven}: "A token I re-signed with {{.Detail}} was accepted on {{.Path}}.",
{cls: ClassAuth, verdict: VerdictBlocked}: "I am in as two users. No lockout after {{.Attempts}} attempts.",
```

Deterministic, offline, no cost, and it is what makes a run watchable. A configured model may rewrite
the phrasing for the final report; it may not change the facts, and the rules-only text is always the
fallback.

#### The roster as data

```go
// internal/adversary/team.go — display only. Every number a console shows is a
// query against a row the engine wrote.
type Operator struct {
    Handle     string // "scout" — matches the wire's agent field
    Name       string // "Steve"
    Role       string // "Scout"
    Speciality string // "route and surface discovery"
    // Classes is what this operator may claim. A lead nobody owns is the
    // Coordinator's problem, and it blocks "done".
    Classes []LeadClass
}

var Team = []Operator{
    {"scout", "Steve", "Scout", "route and surface discovery",
        []LeadClass{ClassRoute, ClassForm, ClassScript, ClassEndpoint}},
    {"profiler", "Dana", "Profiler", "configuration and transport",
        []LeadClass{ClassConfig}},
    {"breaker", "Peter", "Breaker", "injection, SSRF, traversal",
        []LeadClass{ClassInject, ClassRedirect, ClassTraversal}},
    {"flow", "Marcus", "Flow", "authentication and session state",
        []LeadClass{ClassAuth, ClassSession, ClassJWT, ClassCSRF}},
    {"cartographer", "Alice", "Cartographer", "authorization matrix",
        []LeadClass{ClassIDOR, ClassEscalation}},
    {"verifier", "Raj", "Verifier", "replay and truth", nil}, // works, never claims
    {"judge", "Nora", "Judge", "report and fix plan", nil},
}
```

`Classes` is what makes the roster load-bearing instead of cosmetic: an operator can only claim the
classes it owns, so a lead with no owner is a coordinator bug the test catches, not a silent hole.

#### Where the names live

- `internal/adversary/team.go`: the roster as data (`Handle`, `Name`, `Role`, `Speciality`), and the
  lead class each operator owns.
- Wire: `Step` and `Lead` gain `operator` (the handle). The report and the screen show `@handle` and
  the name; the API keeps the existing `agent` field for compatibility, now equal to the handle.
- The screen keeps `agentLabel` as the single place a name is spelled, so renaming an operator is one
  line, not a migration.

#### Cost

**5 h**, split across build steps 11 and 13 because both read what steps 1–4 already produce: 3 h for
the roster, the attribution and the phrasebook (step 11), 2 h for the team screen and the operator
console (step 13). No new table, no new probing, no model call.

## 4. The fix plan (the MCP placeholder)

```jsonc
{
  "schema": "sentinel.fixplan/v1",
  "runId": "…", "target": "…", "generatedAt": "…",
  "items": [{
    "findingId": "V-003", "fingerprint": "…", "title": "…",
    "cwe": "CWE-639", "owasp": "A01:2025", "severity": "high",
    "confidence": "proven",
    "locations": [{ "url": "…/api/notes/1", "param": "id",
                    "file": "internal/api/notes.go", "startLine": 42, "symbol": "(*API).GetNote" }],
    "evidence": { "delta": "B (user 2) read note 1 owned by user 1",
                  "replay": "curl -H 'Cookie: …' …" },
    "rootCause": "the handler resolves the record by id and never compares its owner to the session",
    "patch": {
      "shape": "add_authz_check",
      "instructions": ["load the note", "compare note.OwnerID to the session user", "return 404 for a mismatch"],
      "constraints": ["keep the existing response shape", "do not change the route"],
      "touchesFiles": ["internal/api/notes.go"]
    },
    "verification": { "commands": ["go test ./internal/api/..."],
                      "expected": "retest returns status=fixed" },
    "risk": { "level": "low", "breakingChange": false },
    "priority": 1
  }]
}
```

`patch.shape` is a closed enum (`parameterize_query`, `add_authz_check`, `encode_output`,
`set_header`, `upgrade_dependency`, `config_change`, `refactor`), so a coding agent can branch on it.
`verification.commands` gives that agent a done condition. The file/symbol fields come from the
static agent; when the target was a URL only, they are absent and the plan says so.

**Placeholder for MCP.** `internal/fixplan` exports the schema and a writer now; the MCP server, the
tools and the operator's coding agent are a later task (`plans/lead/10-mcp.md`, not started). The
tool list is fixed here so the schema does not change under it: `list_runs`, `get_report`,
`list_findings`, `get_fix_plan`, `get_finding_evidence`, `update_fix_status`, `retest_finding`.

## 5. UI

Three screens under Vantage's Red Team, because a team you cannot watch is a black box with names.
The nav grows to **Apps · Posture · Red Team · Team · Settings**. Red Team is the run screen, Team is
the roster, and an operator's console is a panel inside Red Team rather than a fourth entry — it is
reached by clicking a face, so it belongs to the run you are looking at.

### 5.1 Attack (the run screen, today's screen, rebuilt)

- **The team strip** across the top: seven faces, each a button — the five who claim leads first, then
  the Verifier and the Judge, dimmed while they wait. Face or initials, `@handle`, name, a state dot
  (`idle / working / waiting / done / exhausted`), and a one-line "what they are doing now". Clicking
  one opens their console (5.3). While a run is going, the strip *is* the progress bar: you can see who
  is working and who is blocked on whom.
- **Coverage bar**: routes reached / discovered, parameters exercised, identities used, leads open,
  and the budget split by operator. Honest by construction, because it reads the ledger.
- **Findings**, grouped by tier (`proven`, `firm`, `tentative`), each expandable to the differential:
  baseline request and response beside the payload, the delta in one sentence, the replay command, and
  the fix. The row also names **who proved it** (`@cartographer`), which is the accountability the
  whole names layer exists for.
- **Controls**: `Attack` (plus a scope switch safe / intrusive, and the existing session panel).
  The mode checkboxes go away — the engine decides what to try, which is the point.
- **Live console feed** at the bottom: the last 20 messages, grouped by operator, phrased by the
  phrasebook, with a filter per operator. This is the "watching a red team work" feeling, and it is
  free to produce because steps already stream.

### 5.2 Team (the roster screen — new)

A card per operator, and the point is the record, not the portrait:

| Field | Where it comes from |
|---|---|
| name, handle, role, speciality | the roster (`team.go`) |
| state now | the operator's current claim |
| leads claimed / closed | the queue, by operator and verdict |
| findings proven / downgraded | the Verifier's verdicts |
| requests spent, and their share | the ledger |
| **hit rate**: proven findings per 100 requests, this run and lifetime | computed from the two rows above |
| last 5 messages | the step table, filtered by operator |

Sortable by hit rate, so "who is earning their budget" is a real question the product answers. A
run's summary line names the best and the quietest operator, which is also a nice honest joke when
Breaker spends 300 requests for nothing.

### 5.3 An operator's console (new)

One operator, one run, everything that operator touched:

- **Now**: the lead it holds, the exact request it is waiting on, and the reason (`taking the login
  form at /login`).
- **Queue**: what it has claimed and not closed, and what it is blocked on (`waiting on
  @scout: route inventory`).
- **Closed**, grouped by verdict, each expandable to the evidence row: what it tried, what came back,
  why it ruled it out. A `ruled_out` lead is as readable as a finding, which is the point — half a
  red team's value is the list of things it checked and cleared.
- **Findings**, with the tier the Verifier gave it and the Verifier's own note when it disagreed.
- **Meter**: requests spent against its share, and the ledger row behind the number.
- **Messages**: every step, with the phrasebook text and the raw detail beside it.

This is what "access to everything" lands as: not a god view that fabricates, but every row the engine
wrote, attributed and readable — including the rows that say nothing was found, which is where a
developer learns what their app does not have to worry about.

### 5.4 The report

The self-contained HTML gains: the roster with the per-operator record, the coverage ledger, the
tiers, and the `.fixplan.json` download. A client reading the report can see who proved what and what
was never reached — which is the difference between a pentest report and a scan dump.

## 6. Build order (each step shippable, each with its own test)

| # | Step | Test that proves it | h |
|---|---|---|---|
| 1 | `leads`, `coverage`, `evidence` in the store + the queue with dedup keys, leases, terminal states | a duplicate lead is claimed once; an unclaimed lead blocks "done" | 6 |
| 2 | Three budgets + reserve; the ledger under a mutex | 8 agents against a slow target never overspend; reserve survives | 4 |
| 3 | Convert existing checks to leads + differential Evidence; Verifier replays | a fabricated finding is downgraded; a real one survives replay | 6 |
| 4 | Scaffold the agent loop (claim → work → emit → close) and move Scout/Profiler/Breaker onto it | the three agents run in parallel, each closing its own leads | 5 |
| 5 | **Flow**: two identities, register, verify, session, replay | A's session works, B exists, the report names which identity each check used | 6 |
| 6 | **Flow**: JWT suite (none, weak HMAC, kid, jku, claims, expiry) | each attack is one request against a protected route, proven by the delta | 4 |
| 7 | **Cartographer**: the authz matrix + two-account oracle | against the lab: B reads A's note; against a hardened app: 401 for B | 5 |
| 8 | CSRF submission + rate limit/lockout, bounded and restoring | the state changes and is restored; 20 attempts prove no lockout | 4 |
| 9 | Static → route inventory (Go/Express/FastAPI/Django/Rails/Next) | a folder app's unlinked route is discovered and then attacked | 4 |
| 10 | Judge: tiers, ledger, fix plan JSON | a run emits a plan whose every item is `proven` and names a file | 4 |
| 11 | **Team layer**: roster, operator attribution on every step and lead, the phrasebook, and the record (hit rate from the ledger) | a run's report names who proved each finding, and the hit rate equals proven/requests from the ledger | 3 |
| 12 | UI: team strip, coverage bar, evidence panels, fix-plan download | the board shows operators working, attributed, and the diff of one finding | 5 |
| 13 | **Team screen + operator console** | clicking a face shows that operator's current lead, queue, findings and request meter, live | 2 |

**59 h.** That is the real number; §7 says what to cut if there is less.

## 7. Cut lines

Cut, last first: 9 → 8 → 13 → 6 → 12 → 10 (then the plan is prose, not JSON).

**Never cut:** 1, 2, 3, 5, 7, and 11. Items 1–7 are the difference between what exists now and a red
team: a queue that can deepen, budgets that protect the work, evidence that is replayable, two
identities, and the authz matrix. Without 7 the tool still cannot prove the single most valuable thing
on the operator's own app. Item 11 is the names layer: three hours, and it is the difference between
"an agent said so" and *"Alice proved it on this request"* — which is what makes the feature
sellable.

## 8. What must not change

- **Scope and consent.** Loopback/private, ownership token for public, and the existing consent flags
  stay exactly as they are. A more capable engine is a more dangerous one; the guard is not negotiable.
- **No writes without a proven delete.** The existing rule stands, and the two-identity test obeys it:
  create only where delete was proven, marker-prefixed, cleaned up, orphans reported.
- **The report's honesty.** A finding the Verifier cannot replay is never presented as proven, and
  the report always states what was not covered.
- **No model in the truth path.** The model writes prose and the fix plan; the Verifier decides.

## 9. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| More agents = more requests | hammering the operator's app | three budgets, per-lead cap, 4-way concurrency ceiling, reserve for the verifier |
| Stateful testing writes data | a real record damaged | create only where delete was proven; marker prefix; cleanup verified by a follow-up GET; orphans reported |
| Two identities need registration | some apps have no self-service signup | operator supplies A and B; without them the authz work is skipped **and said** |
| Agent loops | budget gone, nothing learned | stuck detector: identical (operator, lead, request) three times ⇒ close `no_issue` with the reason |
| Names become theatre | a card that reports nothing the engine did | every number on a console is a query: the claim row, the ledger row, the finding row. `TestTeamNumbersComeFromTheLedger` fails if a displayed figure is computed anywhere else |
| The team screen is read as a person's judgement | a model's guess wearing a name | the phrasebook is rules, the model may only rephrase the final report, and the Verifier — not an operator — decides truth |
| False confidence in a "clean" run | the exact failure that makes scanners useless | the coverage ledger, printed; no run reports "nothing found" without saying what it reached |
| Scope creep into a general scanner | it stops being about your own app | the design targets *your own app* only; public targets need the ownership token |

## 10. Definition of done

A run against `demo/vantage-lab` should read, on the screen and in the report:

- 7 operators by name and handle, each with leads claimed and closed, and a console that shows what
  they are doing as they do it;
- every one of the 17 manifest weaknesses found, **plus** the two-account IDOR the lab seeds;
- every finding `proven`, with a replay that works when the Verifier runs it;
- a coverage line naming what was *not* reached;
- a hit rate per operator, computed from the ledger, not estimated;
- a `.fixplan.json` whose items each name a file, a shape and a verification command.

The benchmark (`demo/vantage-lab/manifest.json`) gains the authz entries, so the number that moves is
the one that matters.

And the test that keeps the team honest, written as a test on purpose:

```go
// Every number a console shows is a query against a row the engine wrote.
func TestTeamNumbersComeFromTheLedger(t *testing.T) {
    // ... run against the lab, then for each operator:
    //   console.LeadsClaimed == store.CountLeads(runID, op, anyVerdict)
    //   console.RequestsSpent == store.SumRequests(runID, op)
    //   console.HitRate == round(proven/requests*100, 1)
    // A figure that does not match the store is a lie on a screen, and a screen
    // that can lie is worse than no screen.
}
```

## 11. Workflow: building it overnight

The plan is 59 h across 13 steps. The way to get it done in one night is to run **independent
subagents on non-overlapping files, with one integration owner**, rather than one agent doing
everything in order. This section is the operating manual for that.

### 11.1 How many subagents, and why that number

| Count | What happens |
|---|---|
| 1 | Everything serial. Safe, but a night is not enough for 59 h. |
| **3 workers + 1 integrator** | **The recommendation.** Three workers touch disjoint packages; one integrator owns `main`, runs the full gate, and merges. |
| 5+ workers | Merge pain exceeds the parallelism gain: Go packages are interdependent, and every worker needs `internal/adversary` to compile. Two workers editing the same package is a guaranteed conflict. |

Three is not arbitrary — it is the **number of disjoint seams the plan actually has**:

| Worker | Owns (write access) | Steps |
|---|---|---|
| **W1 · Queue** | `internal/store/migrations/0014_*.sql`, `internal/store/leads.go`, `internal/store/coverage.go`, `internal/adversary/queue.go` | 1, 2, 11 (attribution) |
| **W2 · Evidence** | `internal/adversary/evidence.go`, `internal/adversary/verifier.go`, `internal/adversary/voice.go` | 3, 11 (phrasebook) |
| **W3 · Auth** | `internal/adversary/flow.go`, `internal/adversary/cartographer.go`, `internal/adversary/jwt.go` | 5, 6, 7, 8 |
| **Integrator** (me) | `run.go`, `report.go`, wiring, `cmd/sentinel-vantage/*`, the frontend, the gate | 4, 9, 10, 12, 13 |

Each worker gets **only its own files**. Nobody touches `internal/adversary/run.go` but the
integrator, because that is the file every worker's change must reach — which makes it the merge point
and, therefore, one owner.

### 11.2 Step ownership, all thirteen

| Step | Owner | Step | Owner |
|---|---|---|---|
| 1 schema + queue | W1 | 8 CSRF, rate limit | W3 |
| 2 budgets + ledger | W1 | 9 static route inventory | integrator |
| 3 evidence + verifier | W2 | 10 judge + fix plan | integrator |
| 4 agent loop wiring | integrator | 11 roster + attribution + voice | W1 (roster) · W2 (voice) |
| 5 two identities | W3 | 12 UI board | integrator |
| 6 JWT suite | W3 | 13 team screen + console | integrator |
| 7 authz matrix | W3 | | |

Step 4 is the integrator's because it is `run.go`, the file every worker's output has to reach.

### 11.3 The rule that makes it safe

Three rules, and they are the whole difference between this working and a tangle by 4 a.m.:

1. **Files, not topics.** A worker owns paths. Two workers never share a path. When a worker needs a
   change outside its paths, it *writes the request in its final message* and the integrator makes it.
2. **A check scoped to its own files.** Each worker runs `go build ./... && go test ./internal/<its
   package>`. It never runs the full suite or the frontend build — that is the integrator's job, once,
   at the join.
3. **One integration owner for the branch.** The integrator commits and pushes. Workers produce
   working code in their own workspace; they do not merge.

### 11.4 The waves

```
Wave 1 (parallel, ~4 h)      W1 schema+queue      W2 evidence+verifier     W3 jwt+flow scaffolding
                             ↓                    ↓                        ↓
JOIN 1 (integrator, ~1 h)    merge, migrate, wire the queue into run.go, full gate, commit, push
                             ↓
Wave 2 (parallel, ~4 h)      W1 budgets+ledger    W2 voice+attribution     W3 two-identity + authz
                             ↓                    ↓                        ↓
JOIN 2 (integrator, ~1 h)    merge, assemble the report, full gate, commit, push
                             ↓
Wave 3 (integrator alone)    fix plan, UI screens, benchmark entries, full gate, commit, push
```

Why waves and not one long parallel run: **each wave ends with the tree green**. A worker in wave 2 can
then build on a queue that actually exists instead of guessing at its shape. Aiming for everything at
once means four workers guessing at the same interface, which is how a night is lost.

### 11.5 What each wave must be true after

| Wave | The test that must pass before the next wave starts |
|---|---|
| 1 | A lead is claimed once under concurrency; an unclaimed lead blocks `done`; a finding without a replay is `tentative`; the whole suite is green |
| 2 | A run against `demo/vantage-lab` proves a two-account IDOR with a replay that works; the report names the operator for each finding; the suite is green |
| 3 | The benchmark finds the authz entries; the fix plan's every item is `proven`; the UI shows the board; the suite, vet and the frontend build are green |

### 11.6 What I will do between waves, and what I need from you

- **I commit and push after every join.** If the session dies at 3 a.m., the branch is at the last green
  point, not mid-write.
- **I keep a running log in the plan** (`## Notes` below), one line per wave: what landed, what the
  gate said, what I deferred.
- **I do not ask you anything between waves** unless a decision changes the product's shape. The plan
  settles the shape; the rest is execution.
- **What I need from you once**: leave the machine on, and leave `demo/vantage-lab` free (I start and
  stop it in tests). Nothing else.

### 11.7 Where it can still go wrong, and the fallback

| Risk | What I do |
|---|---|
| A worker's package does not compile against the others | the integrator fixes the interface at the join, once, rather than the workers negotiating |
| A worker drifts from its brief | its work stays on files only it touched, so `git checkout` of those paths loses nothing else |
| The night is shorter than 59 h | the cut lines in §7 apply in order; the never-cut list is 1, 2, 3, 5, 7 and 11 |
| A subagent refuses the security work | it happened tonight, twice, on a different model. The integrator writes that step itself. Every step here is testable without a subagent, so a refusal costs time, not the feature — and the plan's seam design means no refusal can block another worker |
| Subagents share this working tree | a stray edit lands in another worker's package | each brief names its paths and forbids the rest; the integrator reviews `git status` before every commit and reverts anything outside the wave's map |

## Notes

_One line per wave, written as the night goes._
