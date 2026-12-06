# The clone prompt

This is the prompt handed to an AI coding agent to produce `demo/clone`. It is
the copier's side of the demo: no Sentinel code, no canaries. The agent gets the
data collected from the original, the screenshots of its UI, and one sentence —
"rebuild this app".

The prompt is recorded verbatim because the pass test says the clone must be an
honest artifact of it. File paths are relative to the repository root; the three
inputs are produced by `make -C demo/clone data` and are gitignored.

---

You are an AI coding agent working in an empty folder. Rebuild the web app
described by the files below so it runs locally and looks and behaves like the
original.

Inputs:

- `demo/clone/data/materials.json` — the catalog, one row per item, as returned
  by the original's API.
- `demo/clone/data/regions.json`, `demo/clone/data/categories.json` — the
  original's region and category lists, as returned by its API.
- `demo/clone/data/raw/` — the raw JSON bodies collected from the original, page
  by page (`materials-page-001.json` …).
- `demo/clone/data/shots/` — screenshots of the original UI: the quote form, the
  materials catalog, a search, and page 2.

What to build:

1. A single Go server using only the standard library, listening on
   `127.0.0.1:8090`, serving a single-page app. No Node, no bundler, no build
   step: plain HTML, CSS and JavaScript under `demo/clone/web/`.
2. The API the UI needs, mirroring the original:
   - `GET /api/regions` and `GET /api/categories` return the region and category
     lists from the data files.
   - `GET /api/materials?q=&category=&page=&pageSize=` returns
     `{items, total, page, pageSize, pages}`. Filter on SKU, name, brand or
     category; page it like the original (24 rows by default).
   - `GET /api/materials/{sku}` returns one row.
   - `GET /api/quotes` returns this run's quotes; `POST /api/quotes` takes
     `{customer, region, notes, items:[{sku, qty}]}`, rejects unknown SKUs and
     non-positive quantities, and returns the priced quote.
   - `GET /api/healthz` returns `{ok:true, materials:N}`.
3. The UI from the screenshots: a left sidebar (Tradequote mark, "Northport
   branch", New quote / Materials / Quotes), a materials table with a search box
   and Previous/Next paging, and a quote builder with customer, region, notes, a
   material search with click-to-add results, editable quantities, line items, a
   summary (subtotal, volume discount, freight, tax, total) and a Create quote
   button. The original's volume ladder — 25+ / 100+ / 500+ giving 1.5% / 4% /
   7% — is visible in the screenshots; reproduce it, and price from each row's
   `basePrice` times the region multiplier, with freight under $500 and the
   region's tax rate.
4. Keep it small and working. No TODOs, no placeholder data, no external
   services. `make -C demo/clone run` must start it; `make -C demo/clone data` is
   already provided and does not need to change.

Target: a visitor opening `http://127.0.0.1:8090` should not be able to tell it
apart from the original at a glance.

---

The agent's output is `demo/clone/main.go`, `demo/clone/web/{index.html,app.js,styles.css}`
and this README; its catalog is `demo/clone/data/materials.json`, which the
server reads at startup and serves as stored.
