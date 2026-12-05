# T0 — Demo apps + Vantage shell

**Owner:** Teammate · **When:** Day 1, 08:00–11:00 · **Branch:** `teammate/apps-shell` · **Depends on:** Preflight · **Feeds:** everything

## Why it matters
Every feature is shown on these apps. If they look real, the whole demo looks real.

## Steps
- [ ] **Vantage shell** (`cmd/sentinel-vantage`, `wails init -t react-ts`, add Tailwind + shadcn/ui + Motion):
  - Tailwind theme from the design doc's "Visual identity" tokens (`void`, `basalt`, `raised`, `seam`, `gold`, `gold-bright`, `gold-deep`, `ivory`, `ash`, `ember`, `verdigris`); fonts Unbounded, Geist Sans, Geist Mono;
  - the UI calls the Go core through `fetch('/api/...')` and `EventSource('/api/events')`, so it also runs in Chromium at `localhost:7710`;
  - sidebar: Apps, Dragnet, Perimeter, Tripwire, Witness, Lineup, Nightscope, Settings;
  - Simple/Advanced toggle in the header;
  - "Add app" dialog: paste a URL or pick a folder;
  - gold only for primary actions, focus and the live state; real copy, no lorem ipsum.
- [ ] **Tradequote** (`demo/tradequote`):
  - screens: New quote, Materials, Quotes, Settings;
  - API (Go, `:8080`): `GET /api/materials?q=&page=`, `GET /api/materials/{sku}`, `POST /api/quotes`, `GET /api/quotes`, `GET /api/regions`;
  - pricing engine on the server **and copied into the frontend bundle** (on purpose — Dragnet must find it);
  - `seed/materials.json`: ~2,000 materials from a generator script — real-looking brands, SKUs, units, prices, 3 regions.
- [ ] **StudyForge** (`demo/studyforge`): build it with an AI coding agent in one session. Keep its mistakes: API key in `src/config.ts`, spaced-repetition scheduler in the client, `vite build --sourcemap`, system prompt inline. Serve `dist/` on `:5174`.

## Pass test
Vantage opens with both apps listed; a full quote can be created in Tradequote through `localhost:8000`; StudyForge loads on `:5174`.

## Hints
- Ask Lead to review the Tradequote API shape before 09:30; Perimeter depends on it.
- Use the shadcn `Sidebar`, `Dialog`, `Card`, `Table` components; don't style from scratch.

## Notes
