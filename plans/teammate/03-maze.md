# T3 — Maze (honest agent files + decoys)

**Owner:** Teammate · **When:** Day 1, 20:00–24:00 · **Branch:** `teammate/maze` · **Depends on:** L0 · **Feeds:** Perimeter (`maze.bundle.json`)

## Why it matters
Some agents stop when told plainly that copying isn't allowed; the rest waste their effort on decoys that carry our marks.

## Steps
- [ ] **Honest tier (always on):** generate `AGENTS.md`, `llms.txt`, `robots.txt` (Content Signals + AI crawler rules) with the app's license. Plain text, no hidden characters.
- [ ] **Decoy generator (AI):** the model proposes decoy routes and spec pages from the real route table (JSON schema), each carrying a canary ID (ask Lead for `tripwire.Generate`, or use placeholders until L2).
- [ ] **Policy linter** rejects:
  - shell metacharacters and destructive verbs (delete, rm, disable, approve, exfiltrate, …);
  - credential or env file paths, URLs not on the allowlist;
  - anything placed in `aria-*` or `alt`;
  - hidden Unicode.
- [ ] Approve screen in Vantage → signed `maze.bundle.json` (contract in WORKFLOW) → Perimeter loads it.

## Pass test
The linter blocks a seeded malicious draft; an approved bundle is served to the agent at level ≥1 and never to human sessions.

## Demo moment
Counter in Vantage: "Maze absorbed 412 agent requests."

## Hints
- Write the linter's tests first (good draft passes, malicious draft fails), then the generator.

## Notes
