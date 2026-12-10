# L4 — Nightscope (clone radar)

**Owner:** Lead · **When:** Day 2, 13:00–17:00 · **Branch:** `lead/nightscope` · **Depends on:** L2, L3 · **Runs in:** Nucleus

## Why it matters
Nobody watches the internet for copies of their app by hand. Nightscope does it on a schedule and tells you the moment a Tripwire mark shows up somewhere.

## Steps
- [x] Scheduler in Nucleus: per app every 6h, plus "Run now".
- [x] Sources: GitHub code search for canary strings (token in env), iTunes Search API by app name/keywords, a web search API if a free key exists. No logins, respect robots.txt.
- [x] Hits → stored, shown in Vantage, sent to a webhook URL (Discord/Slack).
- [x] Each hit has "Open in Lineup".

## Pass test
Push a canary to a throwaway public GitHub repo → one Nightscope run finds it, shows it in Vantage and posts to a test Discord webhook.

## Notes

Built on `lead/nightscope`:

- `internal/nightscope`: `Source` interface (`Name`, `Search`), `github` (Code Search, text-match,
  token from env, paced ~10 req/min, one retry on 429/403 honouring Retry-After / X-RateLimit-Reset,
  ignore list incl. `Alejogalim/sentinel`), `itunes` (lookalike by normalized token overlap or
  Levenshtein ratio >= 0.55), `web` (Brave, disabled without a key). `Run` dedupes by
  (app, source, url, canary), stores new hits, posts only new ones, records the run row.
  Webhook: Discord `{content, embeds}` vs Slack `{text}` by host; 10 s timeout, one retry on 429.
- Store: `0008_nightscope.sql` (`nightscope_hits` unique(app, source, url, canary),
  `nightscope_runs`, `nightscope_settings` one row) + `internal/store/nightscope.go`.
- Nucleus (:7700): scheduler checks every 5 min, sweeps apps older than `intervalHours` (default 6)
  one at a time; `POST /nightscope/run`, `GET /nightscope/status`, loopback-only.
- Core (:7710): hits/runs from the shared store (work with Nucleus down), status/run proxied,
  settings never return the webhook URL (host + `hasWebhook` only), test-webhook, and
  open-in-lineup shallow-clones `owner/name` into `~/.local/share/sentinel/nightscope/clones/`
  after validating the name charset (no shell).
- Vantage `Nightscope.tsx`: canary hits first with the ember accent, lookalikes muted, source chips
  with disabled reasons, last sweep, Run now with progress, settings panel, Open in Lineup
  (prefills the Lineup suspect via `prefillLineupSuspect`).
- CLI: `sentinel-vantage nightscope run --app <id|name>` prints RunResult JSON.

Pass test (2026-12-06, real runs):

- Canaries exist for app 3 (Tradequote source): 6 active marks (values live only in SQLite; they
  are not repeated here because this repo is public and Nightscope ignores only its own hits).
- Throwaway public repo `Alejogalim/nightscope-canary-test` pushed with `copied.ts` carrying three
  of app 3's marks (no canary committed to Sentinel).
- `POST /api/nightscope/test-webhook` -> `{"ok":true,"webhookHost":"discord.com"}`.
- Run 7 (app 1 Tradequote, via the core): `newHits: 2`, `notified: true` (real Discord post),
  iTunes lookalikes "Tradequote" and "TradeQuote Pro" (score 1.0). Run 8 immediately after:
  `newHits: 0`, `notified: false` — dedupe holds.
- Apple's store really does have a `Tradequote` and a `TradeQuote Pro` listing, so the lookalike
  source found a real near-name product on its first live sweep.
- GitHub code search had not indexed the throwaway repo within 20 min of the push (11 bounded
  checks 14:52–15:11 UTC, all `total_count: 0`, and `repo:Alejogalim/nightscope-canary-test` -> 0;
  still 0 at 15:13, ~34 min after the push), so the
  canary-hit half of the pass test is pending GitHub's index. The real transport is proven against
  a common indexed string (30 hits with repo, path, html_url and a text-match fragment), and the
  rest of the path is proven end to end with a seeded hit through the real routes: `open-in-lineup` cloned
  `Alejogalim/nightscope-canary-test` into
  `~/.local/share/sentinel/nightscope/clones/Alejogalim__nightscope-canary-test` in 0.65 s and the
  Vantage button prefilled Lineup's suspect folder and original app.
- Lineup on that cloned root vs the original (`lineup run --app 3 --root <clone> --url
  http://127.0.0.1:8123/ --original http://localhost:8080/`, AI off): report 19, `copied: true`,
  5 Tripwire hits (three distinct marks), Home captured,
  the other four screens `missing_control` (the clone is one file), similarity 0.
- The seeded probe row was deleted after the clone test; the store now holds only real hits
  (Tradequote: 2 iTunes lookalikes; StudyForge: 6).
- Screenshots: `/tmp/l4/nightscope-empty.png`, `/tmp/l4/nightscope-canary.png`,
  `/tmp/l4/nightscope-runnow.png`, `/tmp/l4/lineup-prefill.png`.

### Review round (Sonnet review, 2026-12-06)

- Webhook errors never carry the URL: `*url.Error` is unwrapped to its cause and the secret is
  replaced, for transport and request-build failures alike (test asserts the path is absent).
- No lost alerts: `notified_at` on `nightscope_hits` (migration `0009`, since the local DB was
  already at `user_version` 8) + `notify_error` on runs + `own_listings` on settings. Each run
  alerts every canary hit with `notified_at IS NULL`, marks only the 10 a message listed, so the
  overflow goes out with the next run; a failed post marks nothing and the reason lands on the run
  row and the Nucleus log.
- `store.migrate` applies each file on its own connection under `BEGIN IMMEDIATE`, re-reading
  `user_version` inside the lock: the core and Nucleus can start together now. Nucleus keeps
  `/license` + `/healthz` when the store will not open and answers 503 on the radar routes.
- Brave results are kept only when title, description or URL contains the canary (case-sensitive).
- Nucleus takes the sweep lock before starting its timeout; hits and the run row persist under
  `context.WithoutCancel` + 30 s, so a timeout cannot drop what was found.
- Radar routes require loopback peer + `127.0.0.1:7700`/`localhost:7700` Host + no
  `X-Forwarded-For`/`Forwarded`, and `application/json` on writes.
- Clone: `GIT_LFS_SKIP_SMUDGE=1`, LFS filters disabled, `core.symlinks=false`,
  `--filter=blob:limit=5m`, one mutex per repo directory.
- GitHub hits dedupe on (repo, path, canary) and store `https://github.com/<repo>/blob/HEAD/<path>`
  so a moved branch does not duplicate the row or rot the link.
- Partial sources keep their hits and report `partial`; a run where no source could run is
  `skipped` and does not count as swept for `Due`.
- Payloads strip `@ < > |`, cap each label/URL at 300 chars and the embed description at 4000,
  and Discord gets `allowed_mentions:{parse:[]}`.
- iTunes skips the app's own listings (track id, track name or exact seller name) from the new
  `ownListings` setting, with a field in the settings panel.
- `intervalHours` is 1..8760 on PUT and clamped in `Due`.
- Redacted the one real mark left in a tracked file (`plans/lead/03-lineup.md`) and the
  illustrative `BM-7741-Q` examples in `WORKFLOW.md`; a scan of every tracked file against
  `select value from canaries` now finds nothing. Default ignore list is still
  `Alejogalim/sentinel`.

Live after the fixes: core + Nucleus restarted on the new binaries; `POST /api/nightscope/run
{"appId":3}` -> run **11**, `status: ok`, 0 new, 31.4 s; `test-webhook` -> `{"ok":true,
"webhookHost":"discord.com"}`. GitHub still has not indexed the throwaway repo at 15:25 UTC
(`total_count: 0`, `incomplete_results: false`), ~48 min after the push.


### github-repos source (follow-up, 2026-12-06)

Contract: source name **`github-repos`**; setting **`SENTINEL_NIGHTSCOPE_WATCH_REPOS`**
(comma-separated `owner/repo`, default empty). The source uses `SENTINEL_GITHUB_TOKEN` /
`GITHUB_TOKEN` like `github`, the same ignore list, and the same ~10 req/min pacing and
one-retry-on-rate-limit rule for API calls. Tarball downloads are not search calls and are not
paced.

- Why: GitHub's Code Search API never indexed the throwaway repo (34+ min, still `total_count:0`),
  so the code-search source can never carry the pass test; repository search finds it instantly.
- Candidates: `GET /search/repositories?q=<app name> in:name,description&sort=updated&per_page=10`
  plus `GET /repos/{o}/{r}/forks?per_page=10` for each watched repo. Repository search ANDs its
  terms, so an app label like "Tradequote source" also brought back unrelated repos and buried the
  throwaway one; the source follows the full label with a second search for its longest word. The
  canary scan is what decides a match. Candidates are deduped, ignore-listed (archived repos are
  still scanned: an archived copy is a copy) and capped at 10 downloads per run.
- Scan: `GET /repos/{o}/{r}/tarball`, redirects followed by the client, streamed gzip+tar in memory
  (nothing written to disk, so tar path traversal has nowhere to land). Regular files only, ≤512 KB,
  text = no NUL in the first 8 KB. Every canary (active and retired) is matched case-sensitively;
  one hit per (repo, path, canary). URL is `https://github.com/<repo>/blob/HEAD/<path>` (same
  canonical form as `github`), title is the repo, snippet is the matching line flattened to 200 runes.
- Bounds: 25 MB per tarball via `io.LimitReader`, 30 s client timeout. Past the cap the scan stops
  quietly — the cap is a budget, not a failure — keeping hits found before the cut. HTTP/network
  failures per repo are collected and returned with the hits, so the run is `partial`, never fatal.
- Core whitelists now accept the new name: settings PUT and open-in-lineup (planner-authorized
  two-line change in `cmd/sentinel-vantage/core.go`); the settings row's `sources` was updated to
  `github,github-repos,itunes,web` so existing installs run it.
- Tests: `internal/nightscope` covers a nested canary in a tarball behind a redirect (hit, URL,
  snippet), binary and oversize files skipped, forks scanned, ignore list honored (ignored tarball
  never fetched), 25 MB-class cap truncating safely, and the longest-word fallback.

Live (2026-12-06, binaries rebuilt to `/tmp/l4/nucleus` + `/tmp/l4/sv`, both services restarted):

- `Alejogalim/nightscope-canary-test` description is "Tradequote clone - quoting app for trades";
  app 3's stored canaries (3 of 6) still match its `copied.ts`.
- Run **19** (`POST /api/nightscope/run {"appId":3}`): `newHits: 3`, all from `github-repos` on
  `Alejogalim/nightscope-canary-test/copied.ts`, `notified: true` (real Discord post, no webhook
  error). Status was `partial` because one unrelated candidate tarball exceeded the 25 MB cap while
  the cap was still treated as an error.
- After making the cap a quiet stop: run **21**: `status: ok`, `github-repos` 3 hits, `newHits: 0`
  (dedupe held), `notified: false`; 47.5 s for all four sources.
- `POST /api/nightscope/open-in-lineup {"hitId":22}` on a `github-repos` hit returned
  `{"suspect":{"root":"~/.local/share/sentinel/nightscope/clones/Alejogalim__nightscope-canary-test"}}`
  in 0.7 s, so the clone half works for the new source too.
- No canary values or webhook URL recorded here.

## Product pass (2026-12-09)

Nightscope is now a screen an external user can configure without editing an environment.

- The duplicate APP pill row is gone. Nightscope uses the shell's shared
  `useAppSelection`; the header selector is the only app picker, and switching apps
  clears stale hits, runs, errors and the last-run banner.
- The source chips became four cards (GitHub code, GitHub repositories, App Store,
  Web pages) with a plain-language state: Watching, Needs a key, Needs a folder,
  Needs marks, Trial or licence, Paused, Off, Search failed. Each card carries the
  last sweep count, total found, an on/off switch and a setup action. A "Last sweep"
  panel shows every source's result, status, duration and recent runs.
- GitHub and Brave credentials are entered in a source dialog and stored in a 0600
  `nightscope-secrets.json` beside the SQLite store (shared by the core and Nucleus,
  env as the headless fallback). The settings API returns `hasGitHubToken` /
  `hasBraveKey` and `*FromEnv`, never the value. `watchRepos` is now stored in the
  settings row (migration `0022`).
- Source setup copy is current: GitHub fine-grained tokens with public-repo access
  (no permissions for public code), Brave's $5 monthly credit (card required, no
  card-free free tier), and Apple's iTunes Search API attribution.
- A local 14-day trial is available from the screen (`POST /api/nightscope/trial`).
  Both Run now and the Nucleus scheduler accept it, so the free/paid split is no
  longer "scheduled sweeps are free and the button is locked". Overclock remains the
  permanent path.
- The desktop app starts and supervises a sibling `sentinel-nucleus` on loopback,
  stops it on exit, and restarts it if it dies. `make build` puts Nucleus inside the
  macOS bundle; `make dist` produces a zip with the app and scheduler. A remote
  `SENTINEL_NUCLEUS_URL` disables autostart.
- GitHub 401/403 responses are now actionable auth errors and stop after one canary
  instead of repeating six times; rate-limit 403s are distinguished by the exhausted
  budget headers. Brave 401/403/404/402 errors map to setup/credit copy.
- Web is opt-in on new installs because Brave now needs a paid key.

Verified with real services on 2026-12-09:

- `go test ./internal/nightscope ./internal/store ./cmd/sentinel-nucleus ./cmd/sentinel-vantage` pass;
  `npm run build` passes; `make build` and `make dist` produce a macOS app with
  `Contents/MacOS/sentinel-nucleus`.
- A fresh temp store + app launched with `SENTINEL_CORE_ADDR=127.0.0.1:17720` and
  `SENTINEL_NUCLEUS_URL=127.0.0.1:17721` brought both health endpoints up without a
  pre-existing Nucleus; killing the app stopped the child.
- A seeded Tradequote app with 6 real Tripwire marks and a 14-day trial ran a live
  sweep (run 3). App Store returned the two real lookalikes already known
  (`TradeQuote Pro`, `Tradequote`); the fake GitHub token produced one actionable
  401 per GitHub source instead of six per mark. A second run deduped (0 new).
- Screenshots: `docs/results/nightscope/nightscope-sources.png` and
  `docs/results/nightscope/nightscope-github-dialog.png`.

UI pass on the product branch (2026-12-10, `teammate/nightscope-ui-on-lead`):

- Kept the lead's source cards, in-app GitHub/Brave setup, trial and scheduler lifecycle.
- Rebuilt the findings half in the planned style: an ember-ruled "Copies found" evidence
  card per canary hit, and a two-column "Similar apps" grid with host, seller · genre,
  name match, first/last seen, and `Open in Lineup` / `View on App Store`.
- Collapsed "Last sweep" and "Alerts and scope" by default; removed the duplicate
  "last sweep" and "ready" counts so the page reads top to bottom.
- `readyCount` now counts only sources in the `watching` state, not locked/paused ones.
- `npm run build` passes. Verified against the live core at 1440 with the trial started.
- Existing DB was already past this branch's migrations, so `0022_nightscope_product.sql`
  could not add its columns; `watch_repos` and `trial_started` were added by hand after a
  backup at `~/.local/share/sentinel/sentinel.db.before-lead-nightscope-*`. A rebase onto
  current `origin/main` will make this unnecessary.
