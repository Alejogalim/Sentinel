# T4 — Overclock (Pro license + "Sentinel protects itself")

**Owner:** Teammate · **When:** Day 2, 08:00–13:00 · **Branch:** `teammate/overclock` · **Depends on:** L0 (Nucleus), L5 for dogfooding

## Why it matters
Shows how Sentinel makes money, and gives the video the "Sentinel protects itself" moment.

## Steps
- [ ] Nucleus: Ed25519 keypair; `POST /license` issues a signed `{email, plan, exp}` token. Public key embedded in Vantage.
- [ ] Vantage gates Overclock features (hosted Perimeter, Nightscope, Lineup, cloud AI): clear upgrade screen, works offline once activated.
- [ ] Pricing page: Free / Overclock / Student.
- [ ] Dogfooding: Sentinel's release build goes through Carbon (L5) and Tripwire; Witness snapshot of Sentinel itself.

## Pass test
Tampered or expired token → Overclock features locked; valid token → unlocked, also with networking off.

## Notes
