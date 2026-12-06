# T4 — Overclock (Pro license + "Sentinel protects itself")

**Owner:** Teammate · **When:** Day 2, 08:00–13:00 · **Branch:** `teammate/overclock` · **Depends on:** L0 (Nucleus), L5 for dogfooding

## Why it matters
Shows how Sentinel makes money, and gives the video the "Sentinel protects itself" moment.

## Steps
- [x] Nucleus: Ed25519 keypair; `POST /license` issues a signed `{email, plan, exp}` token. Public key embedded in Vantage.
- [x] Vantage gates Overclock features (hosted Perimeter, Nightscope, Lineup, cloud AI): clear upgrade screen, works offline once activated.
- [x] Pricing page: Free / Overclock / Student.
- [ ] Dogfooding: Sentinel's release build goes through Carbon (L5) and Tripwire; Witness snapshot of Sentinel itself.

## Pass test
Tampered or expired token → Overclock features locked; valid token → unlocked, also with networking off.

## Notes

## Notes

### Dec 6 — pass test passes; dogfooding waits on L5

**Pass test, run live:**
- valid token → `overclock`, `active:true`, 4/4 features unlocked;
- **Nucleus stopped** → status still active, and activating a fresh token still
  succeeds: the only inputs are the token, the embedded public key and the clock;
- tampered token → 422 `reason=signature`; expired token → 422 `reason=expired`,
  and the previously valid licence is left in place rather than clobbered;
- DELETE → free, 4/4 locked.

**Two bugs found by the agents, both silent-until-demo kinds:**
- `Status.Active` was true for the free plan because `exp == 0` means "never
  expires". A caller checking only that boolean would have unlocked everything.
  Active now means "a paid licence is in force".
- `Unlocked`/`Locked` marshalled as `null` on one side (append on a nil slice),
  so a free install returned `"unlocked":null` and any `null.map()` on the client
  would crash on first launch.
- Also: the core's CORS preflight only allowed GET/POST/OPTIONS, so the webview's
  Deactivate (DELETE) would have failed while curl worked.

**Key handling:** the private key lives at `~/.config/sentinel/license.key`
(outside the repo); the public key is embedded in `internal/overclock/pubkey.go`.
Nucleus refuses to start without the private key instead of generating one — a new
key would invalidate every licence already issued, invisibly.

**Not done:** dogfooding (Sentinel's own build through Carbon + Tripwire, Witness
snapshot of Sentinel). It needs L5 (Carbon), which is still `doc.go`. When it
lands, the demo line becomes "Sentinel protects itself" with our own scan output.

### Dec 6 — dogfooding (the step that waited on L5)

Carbon and Tripwire on Sentinel itself, every number from a real run.

**Carbon on our own release** (`carbon go --pkg ./cmd/sentinel-perimeter --runs 2`, n=4):
- binary size 11.4 MB → 26.3 MB (**+130.7%**)
- source names recovered 44.4% → 9.8% (**−77.9%**)
- string literals recovered 44.5% → 3.9% (**−91.2%**)
- build time 1.5 s → 7.8 s (**+420%**)

The honest reading for the write-up: garble removes most retrievable names and literals but roughly doubles the binary and multiplies build time. Results JSON is in `docs/results/carbon/` (the UI reads the same directory).

**Tripwire on Sentinel's own source.** Run in a throwaway `git worktree` at `/tmp/sentinel-dogfood`, because canaries must never be committed to a public repo (AGENTS.md). The patch added `cmd/sentinel-nucleus/tripwire_decoys.go` and one registration line in the app's own route table:
`mux.HandleFunc("/api/_v6/user-supported-JZIG", resolveNotifyBareV7)`.
A normal build served `{"sku":"TX-7971-X","marks":["TX-7971-X","/api/_v6/user-supported-JZIG","reconcileRandPrologueV7"]}`, and `POST /api/tripwire/decode` on that response returned **3 hits (endpoint, sku, function)** naming the marks back. The worktree and the temp binaries were removed afterwards; nothing canary-bearing was committed.

**Witness snapshot of Sentinel itself.** Bundle **28**, **264 files**, digest `216da796…`, FreeTSA and Rekor present, `verify → ok=true, digest=true, tsa=true, rekor=true`.

T4 is now complete: pass test on both halves, plus the dogfooding step.
