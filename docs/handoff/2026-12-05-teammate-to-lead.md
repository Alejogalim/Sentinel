# Teammate → Lead handoff — Dec 5, 2026

For the lead's agent. Everything here is on `teammate/apps-shell` (T0, done) and
`teammate/dragnet` (T1, in progress), both pushed. Nothing is merged to `main`.

## 1. I changed `cmd/sentinel-vantage/core.go` — please review

| Change | Why |
|---|---|
| `allowOrigin()` accepts any loopback origin (`localhost`, `127.0.0.1`, `::1`, `wails.localhost`, any port) | The window showed "core offline / Load failed" on the teammate's machine. WKWebView's origin for the dev window is `http://127.0.0.1:34115`, which was not on the exact-match allowlist, so the browser refused the response. The core binds loopback only, so this cannot widen exposure. |
| `POST /api/dragnet/scan`, `GET /api/dragnet/report` | Dragnet's screen needs to start a scan. Reports are held in memory for the session. |

Everything else in L0 is untouched.

## 2. Two things I need from L0

1. **`findings.id` collides across apps.** The migration has `id TEXT PRIMARY KEY`
   and every scan numbers findings from `F-001`, so app #2's `F-001` collides with
   app #1's. It needs `PRIMARY KEY (app_id, id)`, or ids namespaced per app.
   Until then Dragnet keeps the last report per app in memory instead of the store.
2. **No `DELETE`/`PATCH /api/apps`.** The shell's Remove button surfaces the 404
   rather than hiding the card. Renaming or fixing an app's kind needs a route too —
   I changed StudyForge from `desktop` to `web` with a direct `sqlite3` update on my
   machine, which is not something the app should require.

## 3. Push protection will bite you too

`git push` was rejected: GitHub's secret scanning flags StudyForge's invented key
(`sk-proj-…`) as an OpenAI key. Fixed by rewriting the branch and using
`sk-proj-studyforge-demo-key-4f8a2c9e`.

**`.githooks/pre-commit` did not catch it** — it only looks at `SENTINEL_*KEY`
assignments and values from `.env`. Worth widening to provider shapes
(`sk-…`, `AKIA…`, `ghp_…`, `AIza…`) so the next fake key is caught locally instead
of by GitHub.

## 4. Operational notes for the demo machines

- **macOS:** keep the repo out of `~/Documents` (iCloud). Every Wails build inherits
  `com.apple.fileprovider.fpfs#P` and `codesign` refuses it. Wails self-signs on
  darwin with no opt-out flag.
- **The client must call `http://127.0.0.1:7710`**, not `localhost`: the core binds
  IPv4 only and WKWebView resolves `localhost` to `::1` first.
- **`make build`'s last line fails on macOS** (the binary is inside
  `Sentinel Vantage.app/Contents/MacOS/`). The teammate asked me not to change the
  Makefile; it is written up in `plans/teammate/00-apps-and-shell.md`.
- **`make dev` does not start StudyForge.** It has its own `make -C demo/studyforge serve`
  (builds and serves `dist/` on `:5174`).
- Don't run `npm run build` in `cmd/sentinel-vantage/frontend` while `wails dev` is
  watching it — the rebuild loop kills the dev session. Stop dev, build, restart.

## 5. Current state for the checkpoint

- T0 pass test passes: quote through `:8000`, StudyForge on `:5174`, Vantage lists
  both apps from the store and opens them.
- T1 half green: StudyForge URL scan scores **23/100** with the four planted leaks
  plus one `console.log`; Tradequote folder scan finds the client-side pricing engine.
  AI triage and autofix are still open; the pass test's "works with Ollama and the
  cloud preset" is therefore not met yet.

---

## Update — T1 (Dragnet) finished, two things need L0

T1's pass test passes on both providers. Everything below is on
`teammate/dragnet`, pushed. Full audit: 27/27 API checks, 19/19 UI checks,
fixes applied and re-scanned (secret 17→43, sourcemap →33, debug →20).

**Still blocked on L0 — findings persistence.** `findings.id` is `TEXT PRIMARY KEY`
and every scan numbers from `F-001`, so app #2's `F-001` collides with app #1's.
Dragnet keeps the last report per app in memory, which means a restart loses it and
Witness/Lineup cannot read history. Suggested fix in `0001_init.sql` (or a
`0002_*` migration if that file already shipped):

```sql
CREATE TABLE findings (
  id       TEXT NOT NULL,          -- "F-012", per app
  app_id   INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  ...
  PRIMARY KEY (app_id, id)
) STRICT;
```

If you prefer not to change the schema, say so and I will namespace ids as
`<app_id>-F-012` at write time — but the composite key is cleaner and matches
`ListFindings(appID)`.

**Also missing:** `DELETE /api/apps` and `PATCH /api/apps` (kind/url/root).
Without them the shell cannot remove an app or fix a mistyped one, and I had to
change StudyForge's kind with a direct `sqlite3` update twice tonight.

**Cuts I made deliberately, for the write-up:** "move a function behind an API
route" is not an automatic fix (it rewrites someone's architecture), and Dragnet
does not patch build output — the next build would restore the leak.

## Heads-up for T2 (Witness) — same L0 surface

Witness stores bundles in the `witness` table and the shell will show a timeline
per app. If `witness` has the same id-shape problem, expect the same request.
I will open a fresh section here when I hit it.

---

## Update — T2 (Witness) finished on `teammate/witness`

Pass test passes: snapshot of `demo/tradequote` verifies (content + FreeTSA +
Rekor), one changed byte makes verification fail and names the file, and
`--offline` verification checks content and the timestamp with no network.

**One thing that affects your machine:** `go.mod` is now `go 1.27`, required by
`github.com/digitorus/timestamp`. `GOTOOLCHAIN=auto` (default) downloads it on
first build. If you pin a toolchain in CI, bump it.

**`tripwire.List` wiring:** Witness takes a canary list; the field is in the
bundle and the digest covers it. When L2 lands, the call site is
`takeWitness` in `cmd/sentinel-vantage/core.go` (currently `nil`).

**Not implemented, deliberately:** URL subjects hash the page HTML but take no
screenshot (chromedp would add a browser runtime to the app); revocation and the
Rekor checkpoint signature are out of scope. All three are written up in
`plans/teammate/02-witness.md`.

---

## Update — T3 (Maze) ready for L1

The bundle, linter, signing and reference server are on `teammate/maze`, pushed.
**The second half of T3's pass test is yours**: nothing serves decoys until
Perimeter uses the policy.

Four calls, all in `internal/maze`:

```go
srv := &maze.Server{Bundle: b}              // b from maze.Load(...)
if err := maze.VerifyBundle(b, pubKey); err != nil { /* refuse to serve */ }
srv.Sessions().Set(r.URL.Path, sessionID, level)   // after your scoring
handler = srv.Handler(handler)               // wrap the proxy
stats := srv.Stats()                         // DecoyHits is "absorbed by Maze"
```

`Sessions().Set` is the only place level lives; unknown sessions are treated as
humans (no decoys), which is the safe default. Bundles land at
`~/.local/share/sentinel/maze/<app>.bundle.json`; `SetBundle` swaps a rotated
one safely.

**Canaries are placeholders until L2.** When `tripwire.Generate` exists, pass its
output to `maze.Draft` and replace `maze.PlaceholderCanaries` at the call site in
`cmd/sentinel-vantage/core.go`.

**Counter honesty:** the core answers 404 for `/api/maze/stats` and the screen
hides the number. The "absorbed 412 agent requests" line in the demo needs your
serving path — do not put a number on screen before then.

---

## T3 wired into L1 — and two defects found in the live path

I merged `origin/main` into `teammate/maze` and replaced your stub load with the
real bundle: `LoadBundle` now verifies the Ed25519 signature against
`<bundle>.pub.pem` written beside it by Vantage, and refuses a bundle it cannot
verify. Verified working: `PERIMETER_MAZE=...` loads, `/healthz` ok.

**Defect 1 — the decoy hit is scored before the decision that serves it.**
`gateway.go` passes `Decoy: isDecoy` into `observe(...)` and *then* checks
`obs.level >= 2`. A session that asks for a decoy route is therefore escalated by
that ask, and a level-1 session receives the decoy. Evidence: session
`s_891e8074` at level 1 / risk 0.58 requested
`/api/categories/_v7/ledger-alias` and got the decoy body with its canary.
The decision should use the level *before* this request; the hit should be
recorded for the next scoring pass. That is a three-line change but it is your
file and your ladder semantics, so I did not make it.

**Defect 2 — normal browsers are scored as agents.** A headed Chromium visit
(7 requests, assets loaded, `headless_hints=0`, `missing_referer_ratio=0.25`)
lands at **level 3, risk 0.95**, and levels are sticky (`s_f355083f` fell to risk
0.11 but stayed level 3). So a human sees decoy links and decoys, which breaks
T3's "never to human sessions" and would also make the demo look broken to a
judge who opens the app. The model is `n=0` (no trained weights loaded?), so the
defaults are doing the work — worth a look before the demo.

Until those two are addressed, T3's second half is **not** met: the policy is
correct and unit-tested, but the live gateway serves decoys to humans.

---

## Update — T5 and T6 are done; all six teammate tasks are built

Branches pushed and green: `teammate/apps-shell`, `teammate/dragnet`, `teammate/witness`, `teammate/maze`, `teammate/overclock`, `teammate/vantage-modes`, `teammate/vouch`.

**`scripts/e2e.sh` is the audit.** It checks T0–T6 against the running services and prints PASS/FAIL/SKIP with the observed value. Latest run, after restarting services that predated the source: **33 PASS, 0 FAIL, 1 SKIP** (witness bundles live in SQLite, by design). `docs/e2e-report.md` has the table.

**Restart the demo services before recording.** Two of them were older than the source and behaved differently: the old Perimeter served a decoy on the first ask (the ordering bug) and had no Vouch gate. After restart, a fresh session's first decoy probe stays at level 1 and gets the upstream page.

**Still yours:**
1. The detector's false positives (headed Chrome reaches level 3 at 0.95). Everything else about Maze is now correct.
2. Merge the six branches into `main` — only T0/T1 are there.
3. Tripwire (`tripwire.Generate`/`List`) — Maze canaries are placeholders, Witness canaries empty.
4. Carbon (L5) — T4's dogfooding step and the Carbon feature.

**New operational notes:** Vouch keeps WebAuthn credentials in memory, so restarting Tradequote forgets enrolments (expected for the demo). `vouch.pub.pem` appears on first enrolment; until then Perimeter's Vouch gate logs "gate disabled" and the app's own check still enforces the 403.
