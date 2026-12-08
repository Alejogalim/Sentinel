# `lead/evidence` — what is on it, and how to check it

Branch: `lead/evidence`, 15 commits on top of `origin/lead/dragnet-overhaul`
(including your two Dragnet fixes, merged). Pushed and current.

This note is the index. The detail lives in the commits and in
`plans/lead/07-evidence.md`.

## What it adds

**Evidence pack (`internal/evidence`, Witness screen, CLI).** One signed zip that
answers "who copied us": Tripwire's marks, the Perimeter session that received
them, and a Witness bundle proving the marks existed first. Built, signed,
stored, verified, downloadable; `sentinel-vantage witness pack <zip>` checks it
on a machine with no store and no network. The pack's own verification also
checks the bundle it embeds and refuses one taken *after* the pack.

**Perimeter memory and retention.** Sessions persist to the shared store; the
cookie secret is stable (`perimeter.key`, 0600); judged clients are remembered
across restarts with one level forgiven per quiet day and a seven-day age; raw
addresses are removed after 30 days while the keyed `ip_hash` stays. Same
address + same client signature starts at level ≥2, same address alone at 1.

**Attribution, not just detection.** The watermark ledger is hash-chained
(`prev`), carries `ip_hash`/`ua`/`tls`/path/body digest, and records a `served`
line per distinct body. Decoy **routes** and the two honest files now carry a
per-session mark, so a harvested decoy page names the visit instead of only
proving that someone copied.

**Tripwire.** Planted files are app-named with no "Sentinel/decoy/canary" text,
imports go after a `"use client"` prologue, `web/`-layout frontends are found,
the Go patch uses the app's own mux variable and registers right after it, a
rotated canary set re-plants instead of refusing forever, and applying a patch
now **builds the tree** (`go build` / `tsc --noEmit`) and reports the result.

**Witness.** Digests are versioned (`sha256-v2`, covering the date, notes and
canary sitings), DigiCert timestamps verify on macOS (keychain roots, pure-Go
chain), `Stamp` refuses a token it cannot verify, the attested time is stored
and shown, canaries are located file:line in the hashed tree, snapshot gaps are
recorded in the bundle, and the Rekor half is verifiable **without the private
key** (stored entry body + witness key + checkpoint signature against the
pinned log key).

**Perimeter deployment.** HTTPS termination with `Secure` cookies, per-host
upstreams (`sites:`), TLS handshake fingerprint per session (joins the
reputation key), CSV/XML record counting, asset-vs-data decided by the response
content type, coverage budget on by default, and a deterministic `bulk` floor
for a client that reads half the record budget without loading an asset.

## How to check it

```sh
git fetch && git switch lead/evidence
go test ./internal/perimeter ./internal/tripwire ./internal/witness \
        ./internal/evidence ./internal/maze ./internal/store ./cmd/...
make dev
```

- Witness screen: take a snapshot; the attested time, any unplanted canaries and
  any snapshot gaps are shown.
- Tripwire screen: preview, apply; the response reports whether the tree built.
- Monitor: the `reputation`, `bulk`, `tls` fields and the decoy marks.

Live results this branch was checked against (all reproducible):

- a real TypeScript app planted, built, marks present in `dist`, Witness found
  all six with file:line;
- a plain Go server planted, built, Witness found all six;
- an edited bundle date → digest fails; an edited log root → rekor fails;
- verification of a bundle with `witness.key` moved away → still `ok`;
- HTTPS fronting a real upstream, cookie `Secure`, handshake fingerprint
  recorded;
- a broken tree after a patch → `build.ok: false` with the compiler's message.

## Known limits (unchanged, deliberate)

- The classifier is heuristic; the `bulk` rule and the coverage budget bound a
  careful copier but do not identify one.
- The TLS fingerprint is JA4-shaped, not JA4 (Go does not expose extension order).
- URL snapshots record host, path, query, status and body — no screenshot.
- Tripwire marks need someone to run `apply`; there is no scheduler.
- `SENTINEL_DB` also moves the Maze directory (`DefaultMazeDir` sits next to the
  database), so a second instance needs `PERIMETER_MAZE` explicitly.
- `internal/carbon` and `internal/handoff` tests fail on this machine on the
  untouched base commit too; nothing on this branch touches them.

## Cherry-picks if you only want part

- `5497c4f` — the symlink-root fix for `fixFile` (your package).
- `55f59a8` — Rekor third-party verification.
- `3a107cc` — Tripwire/Perimeter/Witness end-to-end fixes.
- `0570393` — the five functional gaps.
