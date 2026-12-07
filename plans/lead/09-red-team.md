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
│Scout │ │Profiler│ │Prober   │ │ Flow       │ │Cartograph│ │Judge     │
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

The seven names the screen already shows (Scout, Profiler, Prober, Cartographer, Exploiter, Judge)
stay; **Exploiter splits into Flow and Cartographer**, because stateful auth and the authz matrix are
two different jobs and running them as one is how they both stay shallow.

| Agent | Owns | Produces leads of class |
|---|---|---|
| **Scout** | crawl, JS, browser, tech fingerprint, robots/sitemap, route inventory | `route`, `form`, `script`, `endpoint` |
| **Profiler** | headers, TLS, cookies, CORS, methods, banner, error verbosity | `config` |
| **Prober** | parameter fuzzing: reflection, SQL, traversal, SSRF, open redirect, XXE | `inject` |
| **Flow** | login discovery, session, JWT, replay, CSRF, rate limit, default creds | `auth`, `session`, `csrf` |
| **Cartographer** | the authz matrix: route × identity × object | `idor`, `escalation` |
| **Judge** | ranks proven findings, writes the narrative and the fix plan | — (consumes) |
| **Verifier** | replays each finding, then confirms or downgrades it | — (gates) |

### 2.2 Coverage ledger: what "done" means

No run finishes while a lead is `needs_follow_up`. Every lead has a terminal state:

```
new → claimed → probing → {reported | ruled_out | no_issue | needs_follow_up | budget_exhausted}
```

The report prints the ledger: routes discovered, routes reached, parameters exercised, identities
used, leads open, and the reason for each unfinished one. "Nothing found" becomes a claim you can
check, which it is not today.

### 2.3 Three budgets, not one

| Budget | Why |
|---|---|
| Global request cap (the existing `s.max`) | The whole run stays bounded. |
| Per-agent share (Scout 25%, Prober 35%, Flow 20%, Cartographer 15%, reserve 5%) | A parameter fuzzer cannot eat the auth work. |
| Per-lead cap (default 12 requests) | One lead cannot become an afternoon. |
| **Reserve, untouched** | The Verifier and Judge always have budget to finish; without this a run can end with findings it cannot replay. |

Spent against a mutex-guarded ledger, exactly like the current `charge()`, so parallel agents stay
correct.

### 2.4 The evidence contract (this is what makes it a tool)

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

### 3.3 Prober — 35%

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

The Red Team screen becomes a live board (the transcript stays, but it is no longer the point):

- **Team strip**: the six agents, each with state (`idle / working / done`), leads claimed, findings.
- **Coverage bar**: routes reached / discovered, parameters exercised, identities used, leads open.
- **Findings**: grouped by confidence tier, each expandable to the differential (baseline request and
  response beside the payload), the replay command, and the fix.
- **Report**: the existing self-contained HTML gains the ledger, the tiers and the fix plan download
  (`.fixplan.json`).
- One control: **Attack** (plus a scope switch: safe / intrusive, and the session panel that already
  exists). The mode checkboxes go away — the engine decides what to try, which is the whole point.

## 6. Build order (each step shippable, each with its own test)

| # | Step | Test that proves it | h |
|---|---|---|---|
| 1 | `leads`, `coverage`, `evidence` in the store + the queue with dedup keys, leases, terminal states | a duplicate lead is claimed once; an unclaimed lead blocks "done" | 6 |
| 2 | Three budgets + reserve; the ledger under a mutex | 8 agents against a slow target never overspend; reserve survives | 4 |
| 3 | Convert existing checks to leads + differential Evidence; Verifier replays | a fabricated finding is downgraded; a real one survives replay | 6 |
| 4 | Scaffold the agent loop (claim → work → emit → close) and move Scout/Profiler/Prober onto it | the three agents run in parallel, each closing its own leads | 5 |
| 5 | **Flow**: two identities, register, verify, session, replay | A's session works, B exists, the report names which identity each check used | 6 |
| 6 | **Flow**: JWT suite (none, weak HMAC, kid, jku, claims, expiry) | each attack is one request against a protected route, proven by the delta | 4 |
| 7 | **Cartographer**: the authz matrix + two-account oracle | against the lab: B reads A's note; against a hardened app: 401 for B | 5 |
| 8 | CSRF submission + rate limit/lockout, bounded and restoring | the state changes and is restored; 20 attempts prove no lockout | 4 |
| 9 | Static → route inventory (Go/Express/FastAPI/Django/Rails/Next) | a folder app's unlinked route is discovered and then attacked | 4 |
| 10 | Judge: tiers, ledger, fix plan JSON | a run emits a plan whose every item is `proven` and names a file | 4 |
| 11 | UI: team strip, coverage bar, evidence panels, fix-plan download | the board shows agents working and the diff of one finding | 5 |

**54 h.** That is the real number; §7 says what to cut if there is less.

## 7. Cut lines

Cut, last first: 9 → 8 → 11 → 6 → 10 (then the plan is prose, not JSON).

**Never cut:** 1, 2, 3, 5, 7. Those five are the difference between what exists now and a red team: a
queue that can deepen, budgets that protect the work, evidence that is replayable, two identities, and
the authz matrix. Without 7 the tool still cannot prove the single most valuable thing on the
operator's own app.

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
| Agent loops | budget gone, nothing learned | stuck detector: identical (agent, lead, request) three times ⇒ close `no_issue` with the reason |
| False confidence in a "clean" run | the exact failure that makes scanners useless | the coverage ledger, printed; no run reports "nothing found" without saying what it reached |
| Scope creep into a general scanner | it stops being about your own app | the design targets *your own app* only; public targets need the ownership token |

## 10. Definition of done

A run against `demo/vantage-lab` should read, on the screen and in the report:

- 6 agents, each with leads claimed and closed;
- every one of the 17 manifest weaknesses found, **plus** the two-account IDOR the lab seeds;
- every finding `proven`, with a replay that works when the Verifier runs it;
- a coverage line naming what was *not* reached;
- a `.fixplan.json` whose items each name a file, a shape and a verification command.

The benchmark (`demo/vantage-lab/manifest.json`) gains the authz entries, so the number that moves is
the one that matters.
