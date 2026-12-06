# Vantage Lab — intentionally vulnerable demo target

**This is a deliberate insecure demo target. Do not deploy it, do not copy any
of it into a real service, and do not expose it beyond this machine.**

`vantage-lab` is a single-binary Go HTTP server that is vulnerable in exactly
the ways Vantage's attack simulation looks for. It exists so the Vantage demo
has something real on loopback to probe: every finding the demo shows comes from
a real request and a real response, not from a fixture.

It is safe to run because of what it *does not* do:

- it binds `127.0.0.1:8091` and refuses any non-loopback address unless
  `-allow-remote` is passed;
- it keeps all state in one in-memory map (no database, no files written);
- it makes no outbound request except the one `/api/fetch` is explicitly asked
  to make, with a 2 s timeout and a 64 KiB read cap;
- it has no dependency outside the Go standard library;
- it serves no TLS and no authentication, by design.

## Run it

```sh
make vantage-lab          # go run ./demo/vantage-lab  → http://127.0.0.1:8091
```

or directly, with a different port:

```sh
go run ./demo/vantage-lab -addr 127.0.0.1:8099
```

Run the tests (they assert each deliberate weakness, so they also document it):

```sh
go test ./demo/vantage-lab
```

## Endpoints → what Vantage check each one trips

| Route | Deliberate weakness | Vantage check |
|---|---|---|
| every response | no CSP, no `X-Content-Type-Options`, no `X-Frame-Options`, no `Referrer-Policy`, no `Permissions-Policy` | **surface / headers** (Medium) |
| every response | `Server: VantageLab/1.0` — the exact build, volunteered | **surface / banner** (Low) |
| every response | `lab_session` cookie: no `HttpOnly`, no `Secure`, no `SameSite`, value is a real HS256 JWT signed with `secret` | **surface / cookies** (High) + **exploit / JWT secret is guessable** (Critical) |
| `GET /` | `Host:` and `X-Forwarded-Host:` are embedded in `<link rel="canonical" href="http://<host>/">` | **exploit / Host header** (Medium) |
| `GET /` | POST forms with no anti-CSRF token, on a server that sets a cookie with no `SameSite` | **exploit / CSRF** (Low) |
| `GET /admin` | real admin HTML page served with no session check | **exploit / forced browsing** (High) |
| `GET /api/users` | three fabricated users (`@example.invalid`) with `id`, `email`, `role`, readable without a session | **exploit / forced browsing** (High) |
| `GET /api/users/{id}` | any id is readable with no session; ids 1..3 walk one by one | **exploit / IDOR** (High) |
| `GET /api/fetch?url=…` | real `http.Get` of the caller's URL — loopback and metadata addresses are *not* refused (2 s timeout, 64 KiB cap) | **exploit / SSRF** (High) |
| `GET /search?q=…` | body branches on `'1'='1` / `'2'='2` (true) vs `'1'='2` / `'2'='1` (false); no SQL engine, the branch is naive string matching | **exploit / boolean-blind SQLi** (High) |
| `POST /graphql` `{__schema…}` | introspection answers with a schema, no auth | **exploit / GraphQL introspection** (Medium) |
| `POST /api/notes` | stores **every** field it is handed (`role: "admin"`, `isAdmin: true`, …) and echoes it; `201` + `Location: /api/notes/{id}` | **breach / mass assignment** (Critical) |
| `GET /api/notes/{id}` | renders the stored `content` into HTML **unescaped**, `Content-Type: text/html` | **breach / stored XSS** (High) |
| `OPTIONS /api/notes/{id}` | `Allow: GET, DELETE, OPTIONS` — what lets Vantage clean up after writing | prerequisite for **breach** |
| `DELETE /api/notes/{id}` | removes the record — the cleanup the demo relies on | — |
| `POST /api/login` | always `401 {"error":"invalid credentials"}`, no password check, no delay, no lockout, never `429` | **breach / login rate limit** (Medium) |
| any read route | no rate limiting; a burst of GETs all succeed | **surface / no rate limit** (Low) |

Deliberately *not* vulnerabilities here, so the demo does not over-report: no
`CORS` header, no `TRACE` echo, no stack traces, no `.git`/`.env`/pprof, no
OpenAPI document, and unknown paths answer `404` with a distinct page, so forced
browsing cannot mistake the fallback for a route.

## Data and cleanup

The server seeds **one** note, id 1, content `Welcome to the lab`, and logs the
count at startup. The demo's promise is that pre-existing data is never
touched: Vantage only writes where it can delete again, so after an intrusive
run the note count is back to one.

```sh
curl -s localhost:8091/api/notes
curl -s -X POST localhost:8091/api/notes -d '{"content":"temp"}'
curl -s -i -X OPTIONS localhost:8091/api/notes/2 | grep -i allow
curl -s -i -X DELETE localhost:8091/api/notes/2 | head -1
```
