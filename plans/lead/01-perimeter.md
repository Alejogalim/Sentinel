# L1 — Perimeter (gateway + agent detection)

**Owner:** Lead · **When:** Day 1, 11:00–20:00 · **Branch:** `lead/perimeter` · **Depends on:** L0, T0 (Tradequote running) · **Uses:** Maze bundle from T3 (stub until 20:00) · **Feeds:** Tripwire, Vantage Monitor screen

## Why it matters
This is the live "we caught the agent" moment of the demo, and the only feature that acts while the copying is happening.

## Steps
- [x] **Session key:** signed cookie `snt_s`; fallback hash(IP, UA, Accept-Language, TLS ClientHello fingerprint when TLS ends at Perimeter).
- [x] **Features** over the last 60s per session: requests/min, unique-route ratio, route entropy, inter-arrival CV, backtrack ratio, sequential param enumeration (`page=`, IDs), static-asset ratio, missing-referer ratio, decoy hits, headless hints in headers.
- [ ] **Collect data first (by 13:00):** ≥15 human sessions (both of us using Tradequote normally) and ≥15 agent sessions (browser-use tasks + crawler from `demo/attacker/`) → `data/sessions.jsonl`.
- [ ] **Train in Go:** `sentinel-perimeter train --from data/sessions.jsonl` → logistic regression with plain gradient descent, held-out split, print AUC and n, write `weights.json`, embed it. *(command built + tested; real training waits on the data above)*
- [x] **Ladder:** 0 pass · 1 add `noindex` decoy links / decoy rows · 2 serve Maze decoy endpoints + flagged-only watermarks (from L2) · 3 tarpit (chunked, 1 row/2s, max 30s, max 50 concurrent). The LLM writes only the `reason` text, never the score.
- [x] **Maze stub** until T3 lands: hardcode two decoy routes in the same shape as the `maze.bundle.json` contract.
- [x] **Admin API** `:7701`: `/events` (SSE), `/sessions`, `/config` (thresholds, ladder toggles).
- [x] **Vantage Monitor screen:** live sessions table, risk sparkline, level badge, reason, "requests absorbed by Maze" counter, detection latency.
- [x] **Packaging:** Vantage writes `perimeter.yaml` + `docker-compose.yml` for advanced mode; Nucleus can run the same binary as the "hosted" Perimeter.

## Pass test
browser-use agent reaches level ≥2 within 20 requests; both humans stay at level 0 through 5 minutes of normal use; detection latency (first request → level ≥1) appears in Vantage.

## Demo moment
Split screen: agent browsing Tradequote on the left, Vantage Monitor on the right with the risk line climbing and the level badge turning red.

## Notes
- Dec 5 (branch `lead/perimeter`): everything except real data collection + training is built and verified. **Blocked on T0 (Tradequote)** for: recording ≥15 human + ≥15 agent sessions, `train`, and the official pass test.
- Smoke test on a stand-in app (HTML + assets + paginated `/api/materials?page=`), prior weights only (n=1 run each, not the pass test): real browser-use agent's browser session hit level ≥2 at request 19 by behavior alone (decoy hits excluded); its Python fetches at request 4; a `Python-urllib` crawler at request 1; a crawler spoofing `Sec-Fetch-Dest: image` → level 3 at request 1. A scripted page+assets "browser" stayed at level 0. Agent didn't finish its task within 240 s once tarpitted.
- First prior failed on API enumeration (risk ≤0.01 for 20 requests): route entropy/unique ratio/CV are ambiguous (crawlers hammer one route), rpm counted assets. Fixed: rpm = page requests only, entropy/unique/CV weight 0, bare-UA headless hint, b = −5.0.
- TLS ClientHello fingerprint: not applicable — Perimeter doesn't terminate TLS in this build.
- Recording: `sentinel-perimeter -record data/sessions.jsonl -label human|agent` (session IDs in the file are `<id>@<first_seen unix>` so runs never merge). Train: `sentinel-perimeter train -from data/sessions.jsonl -out internal/perimeter/weights.json`. Package: `sentinel-perimeter package -out DIR` or `POST /api/perimeter/package {dir, upstream}` (refuses to overwrite, 409).
- Monitor screen lives in `cmd/sentinel-vantage/frontend/src/screens/Monitor.tsx` + `monitor.css` (plain CSS with palette vars) — teammate's T0 shell should mount it under the Perimeter sidebar item. It uses absolute `http://127.0.0.1:7710` via `api.ts`; inside Wails a relative `/api/...` would hit the Wails asset server, not the core.
- Review (m2, one pass): 8 findings, all fixed — window cap 256, IsAsset by extension only (header spoof bypass), unique recorder IDs, no HTML injection on HEAD/304/206, package won't overwrite + host.docker.internal upstream, tarpit doesn't follow redirects / drops hop-by-hop headers, ReadHeaderTimeout, AI-reason semaphore + stale-level guard. Plus: Monitor live feed now reconnects if Perimeter starts after Vantage.
