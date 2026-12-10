# T2 — Witness (timestamped proof)

**Owner:** Teammate · **When:** Day 1, 16:00–20:00 · **Branch:** `teammate/witness` · **Depends on:** T1 · **Uses:** canary list from L2 (`tripwire.List`, empty until it lands) · **Feeds:** Lineup evidence pack

## Why it matters
Proves what the app looked like and when, signed by outside timestamp services, without uploading any code.

## Steps
- [x] Build the subject: file hashes (folder) or URL + screenshots via chromedp, plus the canary list → RFC 8785 canonical JSON → SHA-256 digest.
- [x] RFC 3161 timestamp from FreeTSA (`github.com/digitorus/timestamp`); store the token.
- [x] Rekor entry (`sigstore-go`, hashedrekord) signed with a Vantage-generated Ed25519 key; store the inclusion proof.
- [x] Verify: recompute digest, check the TSA token against FreeTSA's certificate, check Rekor inclusion. Available as a button and as `sentinel-vantage witness verify <file>`.
- [x] Auto-snapshot after every Dragnet scan; timeline view per app.

## Pass test
Snapshot of Tradequote verifies with networking off (TSA check) and on (Rekor check); changing one byte in one file makes verify fail and name that file.

## Demo moment
Green "Verified · Dec 6 2026 14:02 UTC · FreeTSA + Rekor #12345678" badge next to the clone's later date.

## Hints
- Test the FreeTSA request with `openssl ts` first (Preflight P4) so you know what a good token looks like.
- Canonical JSON matters: the same content must always give the same digest.

## Notes

## Notes

### Dec 9 — restrained UI, proof split, token time

On `teammate/witness-ux`. Verification now answers two questions instead of
collapsing them, and the screen is built around versions rather than a timeline
of every recording.

**Screen.** Rows group recordings by `contentDigest` (paths and hashes only), so
recording the same files twice stays one version; a new proof digest still
covers the recording time, which is why two recordings of one version have
different proof digests. The snapshot now matches Dragnet's target: a web app is
recorded at its URL, a desktop app at its folder. Status is one of Recorded
(both halves stored, no check result yet), Verified (last check passed digest,
timestamp and log), Incomplete (a half missing) or Proof problem (a check
failed). A passing proof on changed content keeps Verified and adds a separate
"N files changed since this record" line; the old record still describes the
recorded version. The receipt is copyable plain text, and the proof download is
the bundle JSON the CLI verifies.

**Proof split.** `witness.VerifyBundle` checks the proof file alone;
`witness.CompareSubject` answers "do today's files match"; `witness.Verify`
combines them. `ok` no longer means "files unchanged": the API exposes
`subjectChecked`, `matchesCurrent` and `changed`, and the UI and CLI show them as
files match / not compared / changed. `VerifyProofOffline` is the recipient's
no-network check. `witness verify` gained `--self`, `--root`/`--url` and
`--offline`; receipts quote the `--self` command.

**Time.** The token's own time (`AttestedTime`) is what the screen, receipt and
CLI quote. `tsa.genTime` is a stored copy, compared with the token; a mismatch
fails the time check. New `sha256-v2` bundles cover the date, notes and canary
sitings in the digest, so editing them fails; legacy v1 bundles still verify
under the old rule and keep the editable-date limit. The TSA chain falls back
FreeTSA → DigiCert → Sectigo and records the URL and anchor used.

**Rekor checkpoint.** The Dec 6 note's "checkpoint signature is not checked" is
stale: `verifyRekorOffline` checks the signed checkpoint against the pinned log
key, with `SENTINEL_REKOR_PUBKEY` for a rotation. Revocation is still not
checked.

**Evidence.** Pack `ok` now requires a verified embedded witness bundle, and a
bundle taken after the pack is rejected. The UI and API can cite a chosen proof
(`bundleId`), not only the newest. The URL suspect is fixed: `decodeURL` fetches
the page instead of treating the URL as a path (regression test
`TestBuildFromAURLAttributesAMark`).

**Stale claims corrected here.** Step 1's "URL + screenshots via chromedp" and
"RFC 8785" are not done and are not claimed: URL subjects hash one page body,
take no screenshots, and the digest is sorted-key Go `encoding/json`, explicitly
not RFC 8785. Its checkbox covers only the folder/URL hashing and digest work it
also describes. Step 3's `sigstore-go` is stale too: the entry is posted to
Rekor's HTTP API directly and signed with Ed25519ph. Step 4's "FreeTSA's
certificate" is now the embedded FreeTSA root or the OS store, and the "timeline
view" is the versions list described above.

**Pass test now covers.** Record then verify with the network on and off; edit a
v2 bundle date, note or canary siting → digest fails; edit one app file → proof
stays valid, the changed path is named, and the CLI exits 1 with `PROOF VERIFIED
— THE APP HAS CHANGED SINCE`; edit `tsa.genTime` → time fails; legacy v1 still
verifies; URL record; evidence pack without a witness (consistent, no
precedence), with a tampered witness, and with a bundle newer than the pack; URL
suspect. The Dec 6 "flip a byte → digest false" result is superseded: the proof
digest is over the recorded bundle, and today's file diff is the separate
`changed` list. `go test ./internal/witness ./internal/evidence` passes; the
`./cmd/sentinel-vantage` package still fails
`TestAgentLaunchAnalyzeStartsAReadOnlySession` (Carbon agent handoff dirs), in the
same Carbon/handoff area the Dec 8 handoff already lists as failing.

### Dec 6 — pass test passed, with the limits named

**What a bundle contains:** file hashes (relative paths), the canary list, a
canonical digest, a FreeTSA RFC 3161 token and a Rekor entry. No source, no file
contents, no absolute paths.

**FreeTSA verification works offline, for real.** The root and leaf certificates
are embedded as PEM; `VerifyTSA` makes no HTTP call (a test replaces the default
transport with a tripwire that fails on any request). That is the only way the
"verifies with networking off" half of the pass test can be honest.

**Rekor, two things worth remembering:**
- Plain `hashedrekord` + Ed25519 is rejected by Rekor: it loads Ed25519 keys as
  Ed25519ph and refuses `sha256` with a 400 before logging. The entry therefore
  uses `sha512(digest)` and an Ed25519ph signature, still binding the bundle's 32
  digest bytes. Do not "simplify" this back.
- Republishing an identical digest with the same key is a 409; the existing UUID
  is adopted. That is what makes auto-snapshot after every scan safe to repeat.

**Measured (demo/tradequote, 19 files, 1.5 s per snapshot):**
- verify untampered: `ok, digest ok, tsa ok, rekor ok`.
- flip `0.07` → `0.08` in `web/src/lib/pricing.ts`: digest false, tsa/rekor still
  true (they attest the original), `changed: ["web/src/lib/pricing.ts"]`, CLI exit 1.
- `--offline`: content ok, freetsa ok, rekor skipped, VERIFIED.
- UI: two snapshots in the timeline, "FreeTSA signed" + "Rekor logged", Verify
  shows "Verified · FreeTSA + Rekor"; Take snapshot 2 → 3 rows.
- Auto-snapshot after a Dragnet scan: scan → one new bundle with both halves.

### Cuts and dependencies

- **No screenshots** in URL subjects. chromedp would add a browser automation
  tree to the app and a runtime failure would leave a bundle claiming an image it
  never took. URL subjects hash the page HTML. This is the one step item not
  implemented.
- **Canaries are empty** until L2 (Tripwire) lands `tripwire.List`; the field is
  in the contract and the digest covers it, so wiring is one line later.
- **Revocation and the Rekor checkpoint signature are not checked.** Offline
  revocation is not possible; the checkpoint signature needs Rekor's pinned log
  key. What we claim is: chain + timestamping EKU + imprint, plus inclusion.
- `go.mod` is now `go 1.27` because `digitorus/timestamp` requires it.
  `GOTOOLCHAIN=auto` (the default) fetches it; the lead should know before
  wondering why a build suddenly downloads a toolchain.

### Dec 10 — UI pass on `teammate/witness-final`

The first screen is now a record, not a milestone. The display face is gone from
Witness; dates/times use Geist Sans + Geist Mono and UTC seconds. The screen opens
with four facts (Stamped / Authority / Public log / History), followed by a ledger
of versions with `First stamped`, last recorded, recording count and one status.

The proof dialog is two columns: **The record** (proof file, time stamp, public
log, format and the claimed vs stamped times) and **This copy** (today's page or
files). A `Not compared` result is ash and says the record is unaffected; it no
longer reads as a failed proof. Legacy v1 is labelled where it matters: the
recorded time, notes and mark locations are claims; the stamped time is checkable.
Short fingerprints keep a full-copy action; the public log uses its index as the
human ID and keeps the UUID in Technical details.

Other fixes in this pass:

- `statusOf` now uses `Verified · N notes` and `Check failed`; proof failures use
  amber, not ember (ember stays for attacks).
- The row date is **First stamped**, with last recorded secondary; the dialog
  names both the first stamped time and the cited proof's stamped time.
- Offline/unknown records say “Records can't be read right now” instead of
  “No proof yet”; incomplete rows show the actual `warnings` text.
- The receipt names the first recording (claimed when v1), distinguishes a failed
  timestamp/log check from an unchecked one, and includes the verify command.
- “Only fingerprints leave” was narrowed to “Your code never leaves this machine”;
  Rekor also receives the public key, signature and log entry.
- Evidence pack rows now say “signature present” / “chain recorded ok” instead of
  implying a live verification; the detail Verify remains the check.

Files: `screens/Witness.tsx`, `components/witness/model.ts`,
`components/witness/RecordSummary.tsx`, `components/witness/VersionRow.tsx`,
plus an ember→amber fix in `EvidencePanel`.

`npm run build` passes; `go test ./internal/witness ./internal/evidence` passes.
Checked live with Tradequote and Sentinel data at 1440 and 1280, including a
verified proof with the live page unavailable (`Not compared — the page isn't
answering`, record remains Verified). No backend or shared-contract changes.

### Dec 10 — proof-dialog disclosures as cards

The six plain `<details>` rows are now a designed set of boxes:

- **What this proves** is a static, always-visible callout: two rows, `Proves`
  and `Does not prove`, plus the postmark line. It is neutral until the proof is
  checked, then the shield and check turn verdigris.
- **Partial record** is a conditional amber callout above the cards, not a
  collapsed row. A caveat must never be hidden behind a click.
- **Check it yourself** is a full-width card, closed by default, with a one-line
  summary and count. The command has its own copy button and an expected
  `VERIFIED` line.
- **Recordings** and **Tracing marks** are two-column cards with counts and
  summaries; the recording the dialog cites gets a small gold `This proof` tag.
- **Technical details** is a full-width card with a `v1 · DigiCert` summary and
  a focused hash count. File hashes show eight first, then `Show first 100 of N`
  in a keyboard-focusable scroll region; the proof digest has a copy action.
- All collapsible cards use native `details`/`summary`: 56px header, icon, title,
  one-line summary, count/status, right-to-down chevron, square border
  `border-ash/25` on `bg-panel/40`, `seam` inside. The native marker is hidden.
- `bundleProblem` is surfaced above the cards instead of being hidden inside the
  closed Technical card. The nested “Show the marks” disclosure was removed;
  missing marks are shown directly.
- `components/witness/ProofSection.tsx` holds `ProofSection` and `ProofCallout`.

`npm run build` passes; checked at 1440 with URL and folder records, all cards
open/closed, the Technical hash list, the copy controls and a mocked partial
record. `go test ./internal/witness ./internal/evidence` passes. No backend or
shared-contract changes.

### Dec 10 — colour-coded check states

The proof dialog had colour, but at 1 px strokes and with "not checked" and
"not recorded" drawn identically. Colour is now earned, not applied:

- **5-state glyph** (`CheckGlyph`): hollow ring = not checked (ash-dim), gold
  spinner = checking, solid verdigris disc + dark check = verified, amber disc
  + × = failed, bare dash = never recorded. A `skip` state (slashed circle) is
  "not compared", distinct from "not checked".
- **Shape carries the state.** Verified is greyscale-tested: the disc is filled
  where the provisional rows are hollow, so the dialog reads without hue.
- **State words** ("Not checked", "Verified", "Not recorded", "Failed") sit at
  the right of each row, so colour is never the only channel.
- **Resolution counter** next to the badge: `0 of 3 checked` with one tick per
  recorded check, ash → gold (while checking) → verdigris. A check that was
  never recorded stays out of the denominator.
- **`Check proof` is the gold primary**; receipt and download step back.
- **`What this proves`**: verdigris frame when verified, amber for a warning or
  failed check (it used to give a warning a green frame), neutral otherwise;
  the `Proves` row reuses the solid-disc glyph.
- **`Tracing marks` count** is verdigris when found and amber when some are
  missing.

No palette changes: verdigris/gold/amber/ash only, ember stays out of Witness.
Checked at 1440 in recorded, checking and verified states, plus a greyscale
pass; `npm run build` passes. No backend or shared-contract changes.

### Dec 10 — main screen matches the bordered, transparent treatment

Witness was the only screen painting solid panels: the First proof summary, the
Versions list, the empty states and the Evidence packs header all used
`bg-panel` (`#18150f`), which made the badges and buttons inside read as filled
chips. They now use `border border-seam bg-transparent` plus the standard inset
top highlight, the same treatment as the Nightscope cards and the shell's
`panelClass`. Rows keep `hover:bg-raised/30`, dividers, spacing and controls.
Skeletons use a faint `bg-ivory/[0.04]` so the pulse stays visible.

The proof dialog's own cards keep `bg-panel/40`: they sit on the basalt dialog
surface, not on the canvas. `npm run build` passes; checked with the list,
hover, empty and expanded Evidence packs.

### Dec 10 — open/close motion on the Witness surfaces

Native `<details>` cannot animate its exit in WKWebView, so the Witness
disclosures are now controlled:

- **`components/ui/collapse.tsx`**: `Collapse` animates `height: 0 -> auto` with
  an opacity fade, 220 ms on the dialog's curve; content unmounts after the exit,
  so hidden links and buttons stay out of the tab order. Under reduced motion it
  fades only, never resizes.
- **`ProofSection`** keeps its card and header but the `<summary>` is a button
  with `aria-expanded`/`aria-controls`; the chevron rotates from state. All four
  cards in the proof dialog now glide both ways.
- **"How this works"** and **"Show full"** use the same `Disclosure` wrapper.
- **Evidence packs** is wrapped in `Collapse` instead of a conditional render.
- **File hashes** re-key the list with a 140 ms fade when "Show all" expands it,
  since its scroll box has a fixed max height.
- **App selector**: the portalled menu now has an exit animation too
  (`AnimatePresence`), which lands on every screen because the select is shared.

The gold hover-fill buttons are untouched, and the proof/receipt dialogs and
toasts already animated. Checked open and close, mid-animation frames, keyboard
`aria-expanded`, content unmount, reduced motion (instant), and `npm run build`.

### Dec 10 — dialogs now play their exit

The sections closed smoothly but the proof and receipt dialogs vanished in one
frame. Cause: both were rendered as `{detailFor && <ProofDetail open={detailFor
!== null} …>}` and `onOpenChange(false)` cleared the version immediately, so the
dialog wrapper's 280 ms exit never ran — the parent unmounted it first.

- `Dialog` takes an optional `onExitComplete`, called inside its existing
  280 ms timer (held in a ref so an inline handler cannot restart the timer).
- Witness keeps the version mounted and tracks `detailOpen` / `receiptOpen`
  separately; `onOpenChange` only flips the boolean, and `onClosed` clears the
  version and restores focus to the row trigger.
- "View receipt" queues the receipt until the proof dialog's exit completes, so
  the two dialogs never fight over focus.
- The app selector menu's exit goes from 120 ms to 160 ms to match the rest.

Measured after the fix: panel present ~300 ms with opacity 1 → 0 and scale
1 → 0.96, then unmount; Escape and X behave the same; reopening during the exit
cancels the clear. `npm run build` passes.
