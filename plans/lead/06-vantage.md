# L6 — Vantage: attack simulation with one-click fixes

Branch: `lead/vantage` · Screen: **Vantage → Attack simulation** · Engine: `internal/adversary`

## Goal

The desktop app carries two features. **Sentinel** is the defense suite (Dragnet → Carbon).
**Vantage** is the attacker's view: a bounded simulation that maps the app, probes it, proves
what it can, and hands back a fix — with a button that applies every patch a source folder can
take.

This is authorized testing, not a weapon: loopback and private targets only, read-only requests,
a fixed request budget, and a public target needs both `SENTINEL_VANTAGE_ALLOW_REMOTE=1` and a
per-run consent flag.

## Steps

1. **Engine** (`internal/adversary`) — agents as stages with fixed probes:
   - `recon`: page, same-origin links, forms, scripts, robots.txt, sitemap, route map.
   - `surface`: hardening headers, cookie flags, banners, TLS, OPTIONS/TRACE, well-known files
     (`/.git/HEAD`, `/.env`, `/debug/pprof/`, `/actuator/env`, …), CORS reflection, verbose errors,
     a short rate-limit burst.
   - `probe`: discovered parameters, read-only GET — reflected markup, SQL error, open redirect,
     traversal.
   - `static`: bridge Dragnet's rules (secrets, source maps, debug leftovers, prompts, endpoint maps).
   - `judge`: the plan; rules-only by default, a model may rewrite it from ids/titles only.
2. **Store** — migration `0011_vantage.sql`, `vantage_runs` with report JSON plus score/findings.
3. **Core** — `/api/vantage/{run,runs,fix/preview,fix/apply}`, async run + polling transcript,
   all-or-nothing fix batches on the branch `sentinel/fix-vantage` by default.
4. **Screen** — live transcript, score, finding cards, fix review with diffs, history.
5. **CLI** — `sentinel-vantage vantage run --app <id|name> [--ai] [--consent] [--json] [--fix-all [--branch]]`.

## Deep mode (m6.1)

A standard run reads the surface; a hack starts acting. Deep mode adds forced browsing,
object enumeration (IDOR), an SSRF callback, boolean SQL injection, Host / X-Forwarded-Host
reflection, CRLF, JWT secrets, GraphQL introspection and token-less forms. It is still
read-only — no writes, no brute force, no load — and every new finding carries the response
that proved it. The budget doubles to 220 requests and the mode is a separate, explicit
consent.

## Intrusive mode (m6.2)

The narrow consent under deep: mass assignment, stored XSS and a login rate-limit probe.
Mass assignment and stored XSS create a record through the app's own create route, verify,
and delete it. A write is attempted only where a DELETE route was proven first, so a run
cannot dirty an app that has no way to clean up. The login probe sends five wrong
credentials, never a real password. Budget: 320 requests.

## Pass test

- `sentinel-vantage vantage run --app Tradequote` against `:8080` prints a score and at least one
  finding, in under 100 requests.
- Against a copy of StudyForge: run → `--fix-all` → the re-run loses the secret, source-map and
  `console.log` findings; `git diff` (with `--branch`) shows only the batch.
- The screen runs the same simulation, streams the agent steps, shows every finding with evidence
  and fix, reviews the diffs, applies them, and a re-run confirms the score rose.
- A public target without the env opt-in answers 400 with a sentence naming the scope.
- Intrusive mode on the write fixture proves mass assignment, stored XSS and the missing
  login limit, and leaves zero records behind; a deep-only run writes nothing.
- Deep mode on the fixture app (forced-browsable admin, user records, a URL fetcher, weak
  JWT, GraphQL, blind SQL, token-less form) proves all seven classes; a standard run proves
  none of them.

## Notes

- 2026-12-06 — built and verified:
  - Tradequote (`:8080`): 45/100, 5 findings (client logic, source map, endpoint map, headers,
    rate limit) in 30 requests.
  - StudyForge source: 7/100, 7 findings; fix-all patched 5 files and the re-run left only the two
    design-level findings (64/100).
  - UI verified in a real Chromium tab: run, transcript, diff review, apply, re-run.
  - `go test ./...` green; `internal/adversary` covers the probes against a fixture app, the scope
    guard, and the all-or-nothing apply.
- 2026-12-06 (deep): the fixture proved JWT (guessable `secret`), forced-browsable
  `/admin`, unauthenticated `/api/users`, IDOR at `/api/users/2`, SSRF on `?url=`,
  boolean SQLi on `?q=`, GraphQL introspection, Host reflection and a token-less POST form.
  Tradequote deep: 85 requests in 1.6 s and no false positive over the standard findings.
- Deliberate line: deep mode does not write to the target. Mass assignment, stored XSS and
  privilege escalation need a controlled create/delete, which belongs behind a different,
  narrower consent.
- Coverage is a fixed list, not "all vulnerabilities": header/cookie/TLS/CORS/method/rate checks,
  well-known file exposure, verbose errors, reflected XSS, error-based SQLi, open redirect and
  traversal, plus Dragnet's static rules. Blind/boolean SQLi, stored XSS, authz/IDOR and business
  logic need a human (or a later agent) — the summary says the run is evidence, not a verdict.
- The fixer patches what it can prove: a Go handler wrap for missing headers, and Dragnet's proven
  patches for secrets, source maps and debug leftovers. Other findings stay advisory, and the
  screen says so instead of offering a button that cannot work.

## Defects found in review and fixed (2026-12-06)

An independent review plus a runtime pass found real bugs; each has a regression test.

| Defect | Fix |
|---|---|
| A deep run panicked on a bare `host:port` target (nil base URL) and killed the core | `Run` normalizes the URL with `CheckURL` and uses it; `deep` also guards a nil base |
| A deep run also panicked through the UI, where the URL is stored unvalidated | same normalization, plus `POST /api/vantage/run` refuses a target with no url or root |
| Cleanup could DELETE a pre-existing record (any `*Id` field was read as the new id) | only an exact `id`/`<singular>Id` on the same origin is accepted; otherwise the record is reported as unidentifiable |
| An absolute `Location` on another host was fetched and deleted | `deleteURL` resolves it and requires the target's scheme and host |
| Intrusive silently left records when no id came back, and any 2xx counted as a delete | the orphan is reported; cleanup only trusts 2xx from the derived URL |
| The header fix could generate `SecurityHeaders(nil)`, which panics at runtime | a nil handler is written as `http.DefaultServeMux` |
| Reflected XSS fired on JSON echoes | the marker must land in an HTML response |
| Forced browsing fired on an SPA shell or a JSON catch-all | one probe of a path nothing serves; a matching 200 is the fallback, compared by body and tag skeleton |
| Open redirect fired on a same-origin login redirect that carried the value | the resolved `Location` host is compared, not a substring |
| IDOR fired on a public catalogue with an address/role field | identity fields only, and the neighbour must not already appear in the anonymous list |
| A CSRF-token login form produced a false "no throttle" finding | the probe skips a form with a token field and says so |
| The static scan followed an off-origin redirect, bypassing the scope guard | it checks the destination first and skips with a note |
| The banner finding fired on `Server: nginx` | a version token is required |
| Up to four records were created although two is the documented bound | one mass-assignment record and one stored-XSS record per run |
| Fix preview/apply accepted a `runId` from another app | the run's owner must match the app |
