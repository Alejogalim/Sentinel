# demo/clone — the agent-built Tradequote

The Lineup demo needs a plausible copy of Tradequote. It is not a Sentinel
feature — it is the suspect. This folder was produced by an AI coding agent
given the scraped data, four screenshots and the prompt "rebuild this app";
that prompt is `../attacker/clone-prompt.md` and says nothing about watermarks,
canaries or how the original's responses are shaped.

- `main.go` — the whole server: Go standard library, `127.0.0.1:8090`.
- `web/` — one page of plain HTML/CSS/JS. No build step.
- `data/` — **gitignored**. The scraped catalog, the raw response bodies, the
  session ID and the screenshots, all produced at runtime by `make data`.
- `../attacker/scrape_for_clone.py` — the scraper; `../attacker/clone-prompt.md`
  — the rebuild prompt kept with the demo.

## What this artifact is, and is not

The clone reads `data/materials.json` at startup and serves each row as stored:
the raw bytes, not a re-marshalled struct. A server handed a catalog file often
does exactly that, and it is why the rows a flagged session received end up in
the copy — those rows were in the data the agent was given. The clone is a demo
suspect, not a measurement of how often a real copyist would keep a mark; the
prompt was not steered to preserve anything.

## 1. Tradequote and the gateway

Tradequote runs on `127.0.0.1:8080` (already up: `make -C demo/tradequote api`).
Start the Vantage core on its default database and port:

```sh
go run -tags webkit2_41 ./cmd/sentinel-vantage core
# core: 127.0.0.1:7710, store: $SENTINEL_DB or ~/.local/share/sentinel/sentinel.db
```

The folder app for Tradequote already exists in that store as **`Tradequote
source`** (`kind: desktop`, root `demo/tradequote`, id 3); reuse it. If it is
missing, create it:

```sh
curl -s -X POST http://127.0.0.1:7710/api/apps \
  -H 'Content-Type: application/json' \
  -d '{"name":"Tradequote source","kind":"desktop","root":"demo/tradequote"}'
```

Generate the canaries and a signed Maze bundle (the decoy rows the scraper will
receive come from this bundle):

```sh
curl -s -X POST http://127.0.0.1:7710/api/tripwire/generate \
  -H 'Content-Type: application/json' -d '{"appId":3}'

curl -s -X POST http://127.0.0.1:7710/api/maze/draft \
  -H 'Content-Type: application/json' -d '{"appId":3}'

curl -s -X POST http://127.0.0.1:7710/api/maze/approve \
  -H 'Content-Type: application/json' -d '{"appId":3}'
# writes ~/.local/share/sentinel/maze/Tradequote source.bundle.json (+ .pub.pem)
```

Start Perimeter on `:8000` with that approved bundle and the default watermark
ledger (`~/.local/share/sentinel/tripwire-ledger.jsonl`):

```sh
PERIMETER_MAZE="$HOME/.local/share/sentinel/maze/Tradequote source.bundle.json" \
  go run ./cmd/sentinel-perimeter
# proxy :8000 -> localhost:8080, admin 127.0.0.1:7701
```

## 2. Scrape the copy

```sh
make -C demo/clone data
# = python3 demo/attacker/scrape_for_clone.py --base http://127.0.0.1:8000 \
#     --ui http://127.0.0.1:8080 --pages 25 --out demo/clone/data
```

The scraper keeps the `snt_s` cookie, interleaves a document request between
catalog pages, and pages `/api/materials` through the gateway. The session's
record budget counts the region and category records plus 24 catalog rows per
page; past 300 it reaches level 2 and every further data response carries a Maze
decoy row, past 600 it reaches level 3 and data responses are withheld. So page
25 is the last one the gateway serves: the scraper copies 25 pages (600 rows; the
last 13 pages each carry a decoy row) and stops, which leaves the session sitting at
level 2 — the level where the decoy rows are served. `--pages` changes the copy
job's size; asking for more hits the level-3 refusal and stops the copy there.
It saves:

```
data/raw/index.html                 the first document
data/raw/regions.json               as returned
data/raw/categories.json            as returned
data/raw/materials-page-001.json …  one raw body per page received
data/materials.json                 merged catalog, rows verbatim (deduped by SKU)
data/scrape.json                    session, pages, row and decoy counts, stop reason
data/session.txt                    the session ID (also printed to stdout)
data/shots/01-new-quote.png …       4 screenshots of the original UI
```

A run against the real stack reached level 2 (signals `no_js` + `budget`), copied
25 pages / 601 merged rows (600 real + 1 unique decoy row, 13 decoy-row
occurrences across the raw pages), and `sentinel-vantage tripwire decode
demo/clone` tied that folder to exactly that session by both the decoy mark and
the record key order. The session ID is in `data/session.txt` (gitignored).

The screenshots are taken with `playwright-core` (from `demo/attacker`) driving
`/usr/bin/chromium` against the original UI on `:8080`. The scraper's own
traffic goes through Perimeter, which is the point: the session that reaches
level 2 is named in `data/session.txt`, and its decoy rows end up in the clone.

Note: the address record budget (800 distinct records per IP per 24 h) is shared
by every client on 127.0.0.1; a second immediate scrape will start withholding
early. Clear it with `POST /sessions/<id>/reset?scope=ip` on the admin API, or
restart Perimeter, if you need a clean run.

## 3. Run the clone

```sh
make -C demo/clone run      # http://127.0.0.1:8090
```

`data/` is not in the repository (the repo is public and these rows are ours to
lose). Build it with `make data`; `make run` fails with a readable error until
`data/` exists.

Checks used here:

```sh
go vet ./demo/clone/...
node -e "..."                 # headless Chromium pass over :8090 (table, search, paging, quote)
curl -s http://127.0.0.1:8090/api/healthz   # {"materials":601,"ok":true}
```

## Files

| Path | What it is |
|---|---|
| `main.go` | server: `/api/{healthz,regions,categories,materials,materials/{sku},quotes}` + static SPA |
| `web/index.html`, `web/app.js`, `web/styles.css` | the rebuilt UI (sidebar, catalog table with search/paging, quote builder, quotes) |
| `Makefile` | `data`, `run` |
| `data/` | scraped catalog, raw bodies, session ID, screenshots (gitignored) |
