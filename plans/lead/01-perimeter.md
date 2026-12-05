# L1 — Perimeter (gateway + agent detection)

**Owner:** Lead · **When:** Day 1, 11:00–20:00 · **Branch:** `lead/perimeter` · **Depends on:** L0, T0 (Tradequote running) · **Uses:** Maze bundle from T3 (stub until 20:00) · **Feeds:** Tripwire, Vantage Monitor screen

## Why it matters
This is the live "we caught the agent" moment of the demo, and the only feature that acts while the copying is happening.

## Steps
- [ ] **Session key:** signed cookie `snt_s`; fallback hash(IP, UA, Accept-Language, TLS ClientHello fingerprint when TLS ends at Perimeter).
- [ ] **Features** over the last 60s per session: requests/min, unique-route ratio, route entropy, inter-arrival CV, backtrack ratio, sequential param enumeration (`page=`, IDs), static-asset ratio, missing-referer ratio, decoy hits, headless hints in headers.
- [ ] **Collect data first (by 13:00):** ≥15 human sessions (both of us using Tradequote normally) and ≥15 agent sessions (browser-use tasks + crawler from `demo/attacker/`) → `data/sessions.jsonl`.
- [ ] **Train in Go:** `sentinel-perimeter train --from data/sessions.jsonl` → logistic regression with plain gradient descent, held-out split, print AUC and n, write `weights.json`, embed it.
- [ ] **Ladder:** 0 pass · 1 add `noindex` decoy links / decoy rows · 2 serve Maze decoy endpoints + flagged-only watermarks (from L2) · 3 tarpit (chunked, 1 row/2s, max 30s, max 50 concurrent). The LLM writes only the `reason` text, never the score.
- [ ] **Maze stub** until T3 lands: hardcode two decoy routes in the same shape as the `maze.bundle.json` contract.
- [ ] **Admin API** `:7701`: `/events` (SSE), `/sessions`, `/config` (thresholds, ladder toggles).
- [ ] **Vantage Monitor screen:** live sessions table, risk sparkline, level badge, reason, "requests absorbed by Maze" counter, detection latency.
- [ ] **Packaging:** Vantage writes `perimeter.yaml` + `docker-compose.yml` for advanced mode; Nucleus can run the same binary as the "hosted" Perimeter.

## Pass test
browser-use agent reaches level ≥2 within 20 requests; both humans stay at level 0 through 5 minutes of normal use; detection latency (first request → level ≥1) appears in Vantage.

## Demo moment
Split screen: agent browsing Tradequote on the left, Vantage Monitor on the right with the risk line climbing and the level badge turning red.

## Notes
