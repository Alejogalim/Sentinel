# L2 — Tripwire (canaries + watermarks)

**Owner:** Lead · **When:** Day 1, 20:00–24:00 · **Branch:** `lead/tripwire` · **Depends on:** L1 · **Feeds:** Witness (canary list), Lineup (decoder), Nightscope (search strings)

## Why it matters
Turns "the clone looks similar" into "the clone contains our mark". It's the strongest evidence we can produce and the core of the Lineup demo.

## Steps
- [ ] `tripwire.Generate(app)`: per-deployment canaries shaped like the app's own naming (function, field, endpoint, SKU), e.g. `resolveTenantLedgerAliasV7`, `SKU BM-7741-Q`. Store in `canaries` table; expose `tripwire.List(app)` for Witness.
- [ ] **Inject into source** (reviewable patch, not silent):
  - JS/TS: a module exporting decoy helpers, referenced by the app so bundlers keep them.
  - Go: a decoy route + struct field.
- [ ] **Perimeter JSON watermarking:**
  - every session: HMAC(session)-keyed JSON key order (invisible, no accessibility impact);
  - flagged sessions only: zero-width marks in description strings + decoy material rows carrying canary SKUs.
- [ ] `tripwire.Decode(input)` for text, HAR, or a folder: returns canary hits + recovered session ID.
- [ ] Vantage: "Tripwire" tab listing canaries, where each lives, and the "Apply patch" button (diff view in advanced mode).

## Pass test
Scrape Tradequote as a flagged session, save the JSON; `Decode` returns the canary SKUs and the exact session ID. A human session's JSON decodes to no canaries.

## Notes
