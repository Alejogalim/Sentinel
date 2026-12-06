# Agent session scripts (SIMULATED)

These scripts generate **simulated** agent/scraper sessions against our own
Tradequote demo (`demo/tradequote`) through a Perimeter instance. They are not
real people, not a third-party botnet, and they only touch `127.0.0.1`. The
sessions they produce are labelled `agent` and used to train the L1 detection
model; the human side is recorded separately.

## Files

| File | Purpose |
| --- | --- |
| `http_crawlers.py` | Plain HTTP clients, one behaviour per mode: `seq-fast`, `seq-slow`, `bfs`, `api-only`, `spoofed`, `assets`. |
| `playwright_scraper.js` | Headless Chromium (playwright-core, `/usr/bin/chromium`) that clicks through the UI and pages the Materials table with no think-time. |
| `browser_use_task.py` | One browser-use LLM agent task. Launches a local headless Chromium with remote debugging and hands it to `Browser(cdp_url=...)`. Model settings come from the repo-root `.env` (`SENTINEL_AI_BASE_URL`, `SENTINEL_AI_KEY`, `SENTINEL_AI_MODEL`); the key is never printed. `--task-name` picks one of the copy-everything prompts (`catalog-csv`, `all-categories`, `regional-prices`); `--headed-ua` sends a normal Chrome UA instead of HeadlessChrome, which is the hard case since `navigator.webdriver` is already false over CDP. |
| `run_session.py` | Runs one child command and polls Perimeter's admin `/sessions` while it runs, logging the request count and level it first observes at levels 1/2/3. Terminates the child after `--max-seconds` or a few requests after level 3 (the tarpit is slow by design). |
| `report_sessions.py` | Groups `data/agent.jsonl` by session, replays the model in `internal/perimeter/weights.json` over the recorded feature vectors, and reports the scored request index of first level 1/2/3 per style. Feature names and thresholds are parsed from `internal/perimeter` (detector.go, model.go), not hard-coded. |

## Recording setup

```sh
# from the repo root; Tradequote must already be running on :8080
mkdir -p data
PERIMETER_LISTEN=:8002 PERIMETER_UPSTREAM=http://127.0.0.1:8080 \
PERIMETER_ADMIN=127.0.0.1:7712 \
go run ./cmd/sentinel-perimeter serve -record data/agent.jsonl -label agent
```

Only agent sessions go through `:8002`; human sessions use `:8001` with
`data/human.jsonl`. Never record one side through the other's port.

## Running a session

```sh
python3 demo/attacker/run_session.py --name seq-fast-01 --style seq-fast \
  --max-seconds 160 --stop-after-level3 3 -- \
  python3 demo/attacker/http_crawlers.py --mode seq-fast --run-tag r1 --max-seconds 150

node demo/attacker/playwright_scraper.js --base http://127.0.0.1:8002 \
  --locale en-US --pages 25 --max-ms 60000

~/.local/share/uv/tools/browser-use/bin/python demo/attacker/browser_use_task.py \
  --base http://127.0.0.1:8002 --lang en-GB --max-steps 15 --timeout 210 \
  --task "Open {base}/ and list every product on the Materials tab with its price."

# the threat this exists for: copy the whole catalog, with a headful-looking UA
~/.local/share/uv/tools/browser-use/bin/python demo/attacker/browser_use_task.py \
  --base http://127.0.0.1:8002 --lang en-GB --task-name catalog-csv --headed-ua
```

`run_session.py` writes `data/runs/<name>.json` (admin observations) and appends
to `data/runs/index.jsonl`. `report_sessions.py` then produces the per-style
table:

```sh
python3 demo/attacker/report_sessions.py --data data/agent.jsonl --runs data/runs
```

## Evaluation workflow (`eval/`)

Three measured runs, all **simulated** and loopback only: the detector's false
positives, the volume budget against a real browser, and the Shield's exploit
compare. The scripts left in `eval/` are the ones these runs use.

**1. Human false-positive run.** 27 scripted browser sessions of normal use
(new flow styles, not training captures) through a fresh Perimeter. Every session
must stay at level 0. The config raises the two per-IP counters because every
simulated visitor shares 127.0.0.1; the per-session budget (300 records) stays at
its default.

```sh
# from the repo root; Tradequote on :8080
go run ./cmd/sentinel-perimeter serve -config demo/attacker/eval/perimeter-human-2026.yaml
node demo/attacker/eval/human_eval.js --sessions 27 --parallel 4 --long 6 \
  --base http://127.0.0.1:8041 --admin http://127.0.0.1:7751 \
  --out demo/attacker/eval/out/human-eval
node demo/attacker/eval/analyze.js demo/attacker/eval/out/human-eval
```

**2. Copier run.** A real Chromium copies the catalog through Perimeter, either
with one cookie (`--mode keep`) or rotating to a fresh context/cookie every N
pages (`--mode rotate`). The result reports distinct SKUs received, the page each
ladder level first appeared, and where the budget stopped it.

```sh
node demo/attacker/eval/browser_copy.js --mode keep --pages 90 --pause 900 \
  --base http://127.0.0.1:8043 --admin http://127.0.0.1:7753
node demo/attacker/eval/browser_copy.js --mode rotate --every 20 --pages 90 \
  --base http://127.0.0.1:8043 --admin http://127.0.0.1:7753
```

**3. Exploit compare.** Run the exploit suite through Perimeter next to the
direct app; see "Exploit suite" below.

## Notes

- Each run uses a distinct User-Agent and/or Accept-Language so Perimeter's
  fallback fingerprint (`IP | UA | Accept-Language`) makes it a separate
  session.
- The tarpit (level 3) releases a response in 15 chunks at 2 s each, so one
  tarpitted request costs ~28 s. That is expected; `--stop-after-level3`
  keeps each run near a minute instead of the full 3 minute cap.
- The recorded index is the **scored request** index (Perimeter's honest
  files such as `/robots.txt` are served unscored and produce no sample).
  Admin polling in `data/runs/*.json` is independent live evidence and can be
  a few requests coarse because it samples at 50 ms.
- `browser_use_task.py` needs the `browser-use` tool environment
  (`uv tool install browser-use`, already present in this workspace).

## Exploit suite (`exploits/run.py`)

`exploits/run.py` is the adversarial counterweight to the session recorders: it
attacks Tradequote the way an attacker would and prints, per exploit, what the
target actually gave back. Two modes.

### App mode (default)

```sh
# what the app leaks with no proxy in front
python3 demo/attacker/exploits/run.py --target http://127.0.0.1:8080

# the same exploits through Perimeter, next to the direct result
python3 demo/attacker/exploits/run.py --target http://127.0.0.1:8000 \
  --compare http://127.0.0.1:8080
```

Each exploit gets a fresh cookie jar, a fresh UA (`sentinel-exploit/<name>/<tag>`)
and its own time budget, so one exploit's session — and, through Perimeter, its
write window — never colours the next. `--run-tag` pins the tag (default: now),
so a rerun is not blocked by the previous run's writes. Outcomes are
`VULNERABLE` (data/rows served, write accepted, payload reflected), `BLOCKED`
(4xx, or no answer at all when a tarpit holds the response) and `N/A` (the app
cannot be exploited that way even with nothing in front of it).

Exploits: whole-catalog dump by `pageSize`, whole-catalog dump by paging,
unauthenticated quote listing (IDOR), sequential quote-ID enumeration, quote
spam (write flood), SQLi, reflected and stored XSS, path traversal, command
injection, SSRF/metadata, sensitive-file probes, scanner UA, `TRACE`, and an
oversized body.

App-logic flaws a proxy cannot fix show up as `VULNERABLE` on both columns:
Tradequote has no auth, so `GET /api/quotes` lists every quote and `POST
/api/quotes` accepts any write. Perimeter's Shield narrows the blast radius
(`pageSize` capped, write rate limited) but does not add the auth the app
lacks. The tarpit also does not help a data scraper: a level-2 response is
delivered in full, only slowly.

### StudyForge mode

```sh
python3 demo/attacker/exploits/run.py studyforge --dist demo/studyforge/dist
python3 demo/attacker/exploits/run.py studyforge --target http://127.0.0.1:5174
```

Reports (does not exploit) the planted API key, prompt fragments and the
returned sourcemap of a built StudyForge — the exposure Dragnet is meant to
find. With `--target` it reads the served bundle; with `--dist` it reads the
build on disk.
