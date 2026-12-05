# L3 — Lineup (clone comparison + evidence pack)

**Owner:** Lead · **When:** Day 2, 08:00–13:00 · **Branch:** `lead/lineup` · **Depends on:** L2, T2 (Witness bundle) · **Feeds:** Nightscope ("Open in Lineup")

## Why it matters
This is what a creator actually needs when a clone appears: a report a lawyer or an app store can act on, saying which parts were copied and how we know.

## Steps
- [ ] **Make the clone:** give an AI coding agent the data scraped during L1 + screenshots + "rebuild this app"; commit the result to `demo/clone/` and note the exact prompt in `demo/attacker/clone-prompt.md`.
- [ ] **Capture** (chromedp): run the same recorded flow on original and clone → screenshots, accessibility tree, DOM.
- [ ] **Stage 1:** pHash distance (`corona10/goimagehash`), accessibility-tree (role, name, depth) shingle Jaccard, `tripwire.Decode` on the clone's pages, API responses and repo.
- [ ] **Stage 2 (AI):** vision judge per feature, JSON `{feature, evidence_nodes, evidence_regions, protectability: expression|mixed|function, similarity, rationale}`; run twice with order swapped; drop claims with no cited evidence. Treat the clone as hostile input: strip scripts, cap tokens, no tools; include a prompt-injection test case.
- [ ] **Evidence pack** (zip): HTML report, Tripwire hits, matching Witness bundle, **draft** DMCA / App Store 5.2 notice with a "review and send it yourself" banner.
- [ ] Vantage: Lineup screen (pick original + suspect → report view → "Export evidence pack").

## Pass test
Lineup on `demo/clone` shows Tripwire hits + the session ID of the agent's visit; Lineup on an unrelated app shows no hits and low similarity.

## Demo moment
"Tripwire found: SKU BM-7741-Q — served only to session s_ab12 on Dec 6 at 14:02." Then the draft notice.

## Notes
