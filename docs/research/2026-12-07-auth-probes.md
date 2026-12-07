# Auth probes — the Flow and Cartographer spec

2026-12-07 · research + design · accompanies `plans/lead/09-red-team.md`

The authenticated half of a red team, specified as probe sequences a Go program can run. This is what
replaces the current JWT check (a 14-word list) and the current CSRF check (which never posts).

**Preconditions.** Ownership proven (public target) or loopback/private, and the operator's consent.
Two identities: **A** (the owner) and **B** (a second low-privilege account), either supplied or
self-registered. **M** is a per-run marker like `snx-7f3a`; every record this document creates carries
it. A response alone is never evidence — the *difference* between two responses is.

## 1. Login discovery

| | |
|---|---|
| **Sequence** | `GET /` → parse `<form action method enctype>` and inputs, require a field whose `type=password` or name matches `pass\|pwd\|secret`. If none: `GET` up to five of `/login /signin /auth/login /api/login /session`. Probe the action with an empty body. JSON APIs: send `{}` and read a 422/400 naming the fields. GraphQL: introspection for mutations whose args include a password-like name; if introspection is off, send one `mutation{__typename}` and read the error. |
| **Proof** | The driver answers 200/422 **naming its fields** — not 404, not the SPA shell. For a JSON API, the field names are in the error body. |
| **Traps** | SPA catch-all answering 200 with the same body: compare the body skeleton against `/`. A search box is not a login form. A honeypot field must be left empty. |
| **CWE** | — (CWE-287 umbrella) |

## 2. Session cookie analysis

| | |
|---|---|
| **Sequence** | `GET /login` and `POST /login` as A; capture both `Set-Cookie`. Replay the pre-login cookie against a page only a session sees. `GET /logout`, then replay the old cookie. Request a path outside the cookie's `Path`. |
| **Proof** | (a) the `Set-Cookie` lacks `HttpOnly`, `Secure` or `SameSite`; (b) the pre-login value still returns A's marked page after logout; (c) the session value is identical before and after login (no rotation); (d) `Domain` covers a parent host. |
| **Traps** | Theme/locale/CSRF cookies are not sessions — restrict to names matching `sess\|sid\|auth\|token`, or to values that change on login. `Secure` missing on `http://127.0.0.1` is a config note, and the report says so. A logout that answers 200 is not a logout: the replay is the test. |
| **CWE** | 1004, 614, 1275, 384 |

## 3. JWT

| | |
|---|---|
| **Sequence** | Decode header and payload without verifying, from a cookie or an `Authorization` header. Then, one variant per request, each against the **same protected route** and with the token as the only difference: (a) `{"alg":"none"}` with the signature stripped; (b) if HS*, re-sign with up to 20 fixed secrets, seeded with the app's own name and hostname; (c) `kid` set to `../../../../etc/passwd` and `/dev/null`; (d) `jku` pointing at a JWKS served by a loopback listener this run controls; (e) claim swap `role: admin`, `isAdmin: true`, `sub` = B's id; (f) `exp` set an hour in the past, and `exp` removed entirely. |
| **Proof** | The baseline (real token) answers 200 with A's protected marker, and the mutated token answers 200 with the **same protected body** — or, for (e), an admin-only or B-principal marker. For (f), a fresh token works and the expired one still does. |
| **Traps** | The app may rotate the token in every response: compare the resource, not the token. `alg:none` returning 500 is not proof. A weak-secret hit must reproduce on a **second** endpoint. `kid` returning 404 proves nothing. For `jku`, the JWKS fetch must be **observed** on the listener, or the error must be JWKS-specific. A public route that answers 200 to everything is not evidence — always require a protected marker. Never forge claims without a proven key. |
| **CWE** | 347, 326, 22, 918, 863, 613 |

## 4. Session replay and rotation

| | |
|---|---|
| **Sequence** | Login A → `S_A`, read `/api/me`. Login B → `S_B`. Log out A in the app. Replay `S_A`. Log in again → `S_A2`, replay `S_A`. |
| **Proof** | `S_A` after logout returns A-only data (email, id, or the run's marker) — a 200 alone is not a finding. `S_A2` differs from `S_A` and `S_A` now answers 401: rotation works, and that is a **pass**, recorded as such. |
| **Traps** | SPAs that log out on the client only: still a finding, but verify through the app's own route. Middleware that re-issues a cookie on every response: compare the protected body. A documented grace window (a minute) is not a finding. |
| **CWE** | 613, 384, 294 |

## 5. IDOR / BOLA — the highest-value test

| | |
|---|---|
| **Sequence** | (1) Confirm a create route and a delete route exist. No delete ⇒ create nothing. (2) A creates one or two records carrying M. (3) A reads its record: save status, content type, body hash, and the offset of M (positive control). (4) Anonymous reads the same id (negative control). (5) B reads it, and lists its own collection asserting A's id and M are absent. (6) GraphQL: B queries A's id via `node(id:)` and an aliased batch. (7) A deletes both records, verified by a follow-up GET answering 404. |
| **Proof** | The triple: B gets 200 **with M**, anonymous is denied, and B's own list does not contain it. Drop any one and there is no finding. |
| **Traps** | A team workspace shares by design: read the owner/membership field before calling it. A public feed voids the test (the anonymous control answers 200) — the existing `wasPublished` rule. An error JSON with status 200 is not a record. A cache keyed without the id returns one body to everyone. B may itself be privileged: read its role first. Never brute-force a UUID. |
| **CWE** | 639, 863 |

## 6. Vertical privilege escalation

| | |
|---|---|
| **Sequence** | As A, request the routes an admin uses (`/admin`, `/api/admin/users`, `/api/users?role=admin`). Repeat anonymously. Then up to six bypass variants on a route that refused: `X-Original-URL`, `X-Rewrite-URL`, case change, `;/`, `%2e`, trailing slash. |
| **Proof** | A sees an admin-only marker, while anonymous is redirected or denied, while an admin identity (if the operator supplied one) sees the same marker. |
| **Traps** | A SPA guard returning `index.html` with 200: check content type and JSON shape. A role field that is accepted and then ignored: read the record back. A login redirect rendered as 200: compare the final URL and body. |
| **CWE** | 269, 863, 425 |

## 7. CSRF

| | |
|---|---|
| **Sequence** | For each state-changing form or endpoint: (1) replay with A's cookie, **no** token, with `Origin: https://sentinel.invalid`; (2) a wrong token M; (3) the correct token with a foreign `Origin`; (4) a JSON endpoint sent as `Content-Type: text/plain` (a "simple" request that skips preflight). |
| **Proof** | The protected state actually changes (a read-back shows M) while the correct-token same-origin control succeeds. For (4), the server accepting `text/plain` is the finding; 415 is a pass. |
| **Traps** | The token may be checked *after* the action: verify state, not status. Double-submit cookies carry the token in both places. `SameSite=Lax` blocks cross-site POST — only test GET if a GET mutates. Never target a real record; use one created for the run and delete it. |
| **CWE** | 352 |

## 8. Rate limit and lockout

| | |
|---|---|
| **Sequence** | Five failed logins for a throwaway `snx-rl-<run>@invalid`, 300 ms apart, then continue to a maximum of 20. Afterwards, log in as A to see whether the limiter is keyed per account or per address. Trigger lockout only on the throwaway; one valid attempt reads the reset window. |
| **Proof** | At some point between the 6th and the 20th attempt the app answers 429/403/423, a captcha, or a stable lockout message. A finding is 20 identical 401s at ≥5/s, with stable latency, no challenge, and A still able to log in. |
| **Traps** | An edge WAF's 429 is a gateway finding, not the app's. A login CSRF token means the attempt never reached the check: skip and say so. A single 429 on a shared address is not a lockout. `200 {"ok":false}` must be read as a failure. |
| **CWE** | 307 |

## 9. Default credentials

| | |
|---|---|
| **Sequence** | Only with an operator-supplied list of ≤10 pairs (`admin/admin`, `demo/demo`, app-name variants). One attempt per pair, one account, stop at the first success. Never against A or B. Never after a lockout signal. |
| **Proof** | 200 **and** a second request with the returned cookie reaches an authenticated-only marker (`/api/me`, a logout link). |
| **Traps** | A 200 login page with "invalid" text. A `/dashboard` that redirects back to login: follow once and check the final URL and body. A captcha interstitial. A "verify your email" shell: confirm through `/api/me`. |
| **CWE** | 1392, 798 |

## Safety, cleanup, budget

- **Read-only by default.** Sections 1–6, 8 and 9 send GET/HEAD and login POSTs. Sections 5 and 7 write
  only records the run created, only after a DELETE route returned 2xx, and only with the marker.
- **Marker-based.** A mutation writes M into a user-visible field; the proof is a later GET that
  returns M. Cleanup requires a 404; an orphan is reported, never hidden.
- **Bounded.** ≤20 login attempts, ≤20 JWT secrets, ≤10 default pairs, 300 ms spacing, no concurrent
  logins, credentials held in memory only, tokens redacted to their last four characters everywhere.
- **Never.** Password-reset abuse, spraying a user list, DoS, UUID brute force, third-party OAuth
  providers, or a real customer record.
- **Budget.** One ledger, decremented before each request. The auth tier is 130 on top of the
  existing deep budget: 60 discovery and session, 40 two-account differential, 20 credentials, 10
  slack. Exhaustion stops cleanly and marks the unfinished class `budget_exhausted`.
- **Evidence.** Each finding carries both requests (headers minus secrets), both response hashes, and
  the differing field — the same rule the rest of the engine already follows.

## References

- OWASP WSTG — [Authentication](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/), [Authorization](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/), [Session management](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) — V2 Authentication, V3.5 token-based sessions, V4 Access Control
- [OWASP API Security Top 10 2023 — API1 BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- PortSwigger Web Security Academy — [JWT](https://portswigger.net/web-security/jwt), [CSRF](https://portswigger.net/web-security/csrf), [IDOR](https://portswigger.net/web-security/access-control/idor), [Authentication](https://portswigger.net/web-security/authentication)
- RFC 7519 (JWT); RFC 9700 (OAuth 2.0 Security BCP)
