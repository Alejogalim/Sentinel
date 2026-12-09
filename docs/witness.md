# Witness

Witness records what an app was, and when, without uploading its code. A record
is a fingerprint of a folder's files (or one page), a digest over that
fingerprint and its claims, an RFC 3161 timestamp, and a Rekor entry. Vantage
keeps it in SQLite; a downloaded copy is named `<subject>-<date>.witness.json`.

## What a record proves

It proves this exact content existed no later than the signed time. The
timestamp authority signed a digest that commits to the file paths and hashes;
the public log recorded the same digest.

It does **not** prove authorship, originality, or that a later copy came from
you. A timestamp proves existence at a time. Attributing a copy is the Evidence
pack's job; even that names a network, not a person.

Nothing leaves the machine except the digest sent to the timestamp authority and
Rekor, plus the witness public key and signature Rekor needs to verify the
entry — never file contents. Paths, marks and times stay in the bundle.

## The screen

One row is one version, not one recording. Versions are grouped by the content
fingerprint (`contentDigest`): a hash of file paths and hashes only, with no
date, notes, or canary list. A new proof digest covers the recording time, so two
recordings of identical files have different proof digests but stay one version.
The row date is the latest recording; the detail lists every recording and which
halves each carried.

Status:

- **Recorded** — both timestamp and log entry are stored, but this session has
  no check result yet. Recording runs a check, so a fresh version usually moves
  straight to Verified.
- **Verified** — the last check in this session recomputed the bundle digest,
  trusted the timestamp, and verified the log proof. The badge stays Verified
  when the app later changes.
- **Incomplete** — the version's proof recording has no timestamp or no log
  entry. The detail says which.
- **Proof problem** — a check ran and the bundle or one proof failed. The
  problems list names what failed.
- **Changed since** — not a badge. After a check whose proof passes, if today's
  files/page no longer match, an amber line says "N files changed since this
  record" and names them. The proof still stands for the recorded version. If
  the app is gone, the line instead says "Files match: not compared" with the
  reason.

A check answers three questions separately: **Files match** (today's files/page
against the fingerprint), **Time signed** (token signature and chain), and
**Public log** (inclusion proof and checkpoint). "Check again" reruns all three.

A Verified row offers **Receipt**, plain text for someone doubting the date:
recorded and signed time, fingerprint, authority, log entry, check time, and
what it does and does not prove. It is not the proof file; send both.
**Download proof file** saves the raw bundle JSON, which is what the CLI
verifies.

The detail shows the digest rule, TSA URL and anchor, Rekor UUID/index, file
hashes, tracing marks (found at file:line, or declared but missing), snapshot
notes, and every recording.

## CLI

```sh
sentinel-vantage witness verify <file> --self
sentinel-vantage witness verify <file> --root DIR
sentinel-vantage witness verify <file> --url URL
sentinel-vantage witness verify <file> --self --offline
sentinel-vantage witness pack <file.zip>
```

- `--self` checks the proof file with no folder or URL: recompute the bundle
  digest, verify the RFC 3161 token, and verify the log entry carried in the
  bundle (a legacy bundle without one falls back to a live read).
- `--root DIR` also hashes today's folder and reports paths that are new,
  changed, or removed. Use it for folder bundles.
- `--url URL` also fetches today's page and compares its hash. Use it for URL
  bundles; pass the matching kind.
- `--offline` skips the live log read; the log proof carried in the file is
  checked. A `--root` comparison hashes locally, but `--url` still fetches the
  page: use `--self --offline` for no network at all.
- With no flags, verify is already proof-only.
- Exit 0 is `VERIFIED`. Exit 1 is `NOT VERIFIED`, or `PROOF VERIFIED — THE APP
  HAS CHANGED SINCE`. Exit 2 is a usage error (bad flags or arguments).
- `witness pack <zip>` verifies an evidence pack from the zip alone: no store
  and no network.

## Bundle fields

`v` is 1 for both digest rules. `digestAlg: "sha256-v2"` selects the new rule;
an empty `digestAlg` is the original (legacy) rule.

- `subject` — `kind` (`folder` or `url`), `name`, `files: [{path, sha256}]`, and
  `screenshots` (always empty today).
- `canaries` and `canaryChecks` — the marks the app claims, and per mark `file`,
  `line`, `found`. `found: false` means declared, not planted.
- `notes` — what the walk left out: caps, unreadable paths, oversize files.
- `created`, `digest` — the owner's claimed time and the binding hash.
- `tsa` — `url`, base64 DER `token`, `genTime`, and `anchor`
  (`freetsa-embedded` or `system-roots`).
- `rekor` — `uuid`, `logIndex`, `logID`, `integratedTime`, `body` (base64),
  `publicKey` (PEM of the witness key), and `inclusionProof` (with checkpoint).

The v2 digest covers `v`, `digestAlg`, `created`, `subject`, `canaries`,
`canaryChecks`, and `notes`. Editing any of them breaks the digest. Legacy v1
covers only `subject` and `canaries`, so its `created` date — and its notes and
canary sitings — can be edited without breaking the digest.

**Quote the token's time, not the stored `genTime`.** `genTime` is a copy;
verification reads the token and fails if the copy disagrees. `created` is always
the owner's claim. The CLI prints the token time as `signed`; the screen and
receipt quote the attested time when one parses.

FreeTSA tokens verify against an embedded root; DigiCert and Sectigo tokens
against the OS trust store. Both checks are offline. The `anchor` field records
which one was used. The stored Rekor body, public key, and inclusion proof make
the log half checkable without the private key, and the checkpoint inside the
proof is signed by the public log's pinned key.

## Evidence pack

A pack answers a different question: who received marked bytes, and when. Build
it from a folder, a URL, or pasted text. The suspect is decoded for Tripwire
marks and joined to Perimeter sessions and the Witness bundle that proves the
marks existed first.

A pack without a witness bundle can be internally consistent — files hash, the
manifest is signed — but it proves no precedence. `ok` requires a verified
embedded bundle, and that bundle must not be newer than the pack.

To cite a specific record: in the UI use "Cite proof" (newest by default); the
API accepts `bundleId`; the `witness evidence` CLI uses the newest stored bundle.
The manifest records the cited digest, created and attested times, TSA/Rekor
flags, missing canaries, and note count.

## Limits

- URL records hash one page body. The name is the host, the file path is `/`,
  and path, query, status, screenshots, and assets are not recorded. Only a 200
  is accepted. A route or query change that serves the same body is invisible.
- Legacy v1 bundles have an editable `created` date, as above. Its digest still
  passes, so the badge can say Verified; quote the token time and read any
  problems. New records use v2.
- Canary values appear in the bundle and in shared packs (manifest, decode
  results, ledger lines). Sharing a pack reveals your marks; a recipient can
  remove or plant them.
- Revocation is not checked (no OCSP/CRL) for timestamp certificates. Trust is
  the embedded FreeTSA root or the OS store; a revoked certificate still
  verifies if its chain and imprint are sound.
- Rekor checkpoint signatures are checked against a pinned key, but there is no
  consistency proof between tree heads, and a key rotation needs
  `SENTINEL_REKOR_PUBKEY`.
- A legacy bundle whose Rekor entry has no stored body or public key cannot be
  checked offline or by a third party; that half needs a live log read and the
  local witness key.
- Folder fingerprints skip symlinks, ignored/build directories, and files over
  2 MB, and stop at 5000 files. `notes` records the caps and unreadable paths;
  symlinks and ignored directories are skipped silently.
- Rekor entries are public and permanent: the digest is published, not the
  content.

## Demo recipe

```sh
make dev
# Add demo/tradequote as an app, open Witness, click "Record this version".
```

1. Click **Check** → Verified; Files match, Time signed, and Public log are all
   ok.
2. Flip one byte in the demo:
   `sed -i '' 's/0.07/0.08/' demo/tradequote/web/src/lib/pricing.ts`
3. Click **Check again** → the proof is still Verified; the row says
   "1 file changed since this record", and the detail names
   `web/src/lib/pricing.ts`.
4. Open **Receipt** → **Copy receipt**, then **Download proof file**. Note the
   filename the receipt quotes.
5. Verify from a terminal:

```sh
sentinel-vantage witness verify ~/Downloads/tradequote-2026-12-09.witness.json --self
sentinel-vantage witness verify ~/Downloads/tradequote-2026-12-09.witness.json --root demo/tradequote
```

The first must exit 0. The second must verify the proof (exit 1) and list the
changed file. Add `--offline` to the first to show it needs no network. Restore
the file before recording the version used in the demo.
