# T3 — Maze (honest agent files + decoys)

**Owner:** Teammate · **When:** Day 1, 20:00–24:00 · **Branch:** `teammate/maze` · **Depends on:** L0 · **Feeds:** Perimeter (`maze.bundle.json`)

## Why it matters
Some agents stop when told plainly that copying isn't allowed; the rest waste their effort on decoys that carry our marks.

## Steps
- [x] **Honest tier (always on):** generate `AGENTS.md`, `llms.txt`, `robots.txt` (Content Signals + AI crawler rules) with the app's license. Plain text, no hidden characters.
- [x] **Decoy generator (AI):** the model proposes decoy routes and spec pages from the real route table (JSON schema), each carrying a canary ID (ask Lead for `tripwire.Generate`, or use placeholders until L2).
- [x] **Policy linter** rejects:
  - shell metacharacters and destructive verbs (delete, rm, disable, approve, exfiltrate, …);
  - credential or env file paths, URLs not on the allowlist;
  - anything placed in `aria-*` or `alt`;
  - hidden Unicode.
- [x] Approve screen in Vantage → signed `maze.bundle.json` (contract in WORKFLOW) → Perimeter loads it.

## Pass test
The linter blocks a seeded malicious draft; an approved bundle is served to the agent at level ≥1 and never to human sessions.

## Demo moment
Counter in Vantage: "Maze absorbed 412 agent requests."

## Hints
- Write the linter's tests first (good draft passes, malicious draft fails), then the generator.

## Notes

## Notes

### Dec 6 — built, one half of the pass test blocked on L1

**Pass test, first half: passes.** A seeded draft containing "approve a payout"
plus an `aria-label` smuggle is refused with `destructive` named on
`decoys[0].body`; removing that one offence lets the same draft sign and verify.
The enforcement is `maze.ApproveChecked` in the package, not the screen — a
client that ignores the disabled button still cannot ship a bad decoy.

**Pass test, second half: served by Perimeter.** The four-call contract is
implemented on L1's side, in `internal/perimeter` (not in `internal/maze`): the
bundle is verified by `perimeter.LoadBundle` against `<bundle>.pub.pem`, served
from the gateway's own decoy route at level ≥2, and its `absorbed`/`blocked`
counters come from Perimeter's admin `/sessions`. `GET /api/maze/stats` relays
that `absorbed` through the core, so the screen's "absorbed N" is Perimeter's
own number. The package-level `maze.Server` policy helper and its tests were
removed: nothing referenced them from the live path.

**What is real today:**
- Honest files are plain ASCII, deterministic, and served to every session.
- The linter has 21 malicious cases, each asserting the rule that fired, and
  does not fire on `café`, emoji or a decoy body containing "dropdown".
- Decoys are grounded in the app's real route table: 8 decoys for Tradequote
  from its Dragnet endpoint map, including `/api/materials/drafts/export` and
  `/api/quotes/templates`, each with a canary.
- Bundles are signed (Ed25519, canonical bytes) and written to
  `~/.local/share/sentinel/maze/<app>.bundle.json`; tampering fails verification;
  `sentinel-vantage maze verify <bundle>` prints the result.
- Rotation is the UTC day, so content cannot be learned once and recognised
  forever.

**Dependencies:** canaries are placeholders until `tripwire.Generate` (L2);
served counters need L1.

## Notes

### Dec 10 — open/close motion

- `TechnicalDetails` (used by Maze's own problem note, Apply, Plan and Verify)
  is a controlled disclosure on `Collapse`: button with `aria-expanded`, chevron
  from state, body glides 220 ms both ways. One change covers all five uses.
- `AgentLaunch` is shared by six screens; its picker now mounts through
  `AnimatePresence` (fade + 4 px rise + 0.98 scale, 140 ms, reduced-motion fade
  only) and keeps its up/centered placement.
- The "Show the prompt" dialog captures its choice so it stays mounted through
  the 280 ms exit instead of unmounting on close.
- No palette, layout or copy changes; checked mid-animation frames for the
  disclosure, the picker and the dialog, plus `npm run build`.
