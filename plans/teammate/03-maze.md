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

**Pass test, second half: proven in the package, not live.** `serve.go` implements
the policy and its tests prove a level-0 or unknown session is passed through
untouched while a level-2 session receives the decoy and its canary. But
`internal/perimeter` is still a `doc.go` stub, so nothing in the running system
serves decoys yet. L1 needs four calls: `Load` -> `VerifyBundle` ->
`SetBundle`, `Sessions().Set(r.URL.Path, session, level)` per scored request,
wrap its handler with `Handler(next)`, and map `Stats()` into the counter. Do
not claim the demo's "absorbed N agent requests" number until that exists: the
core's `/api/maze/stats` deliberately answers 404, and the screen hides the
counter rather than showing a zero.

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
