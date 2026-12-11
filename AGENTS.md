# Sentinel — notes for coding agents

Sentinel is a hackathon project (BUILD 4 ALL, deadline Dec 12 2026, 8 PM PST) built by two people: **lead** and **teammate**. It's a desktop app that helps developers protect their web and desktop apps from being cloned by people and AI agents.

## Read first
1. `docs/design.md` — decisions, names, visual identity, anti-goals.
2. `docs/archive/WORKFLOW.md` — the historical hackathon workflow and shared contracts. Archived; read it only for contract history.
3. `docs/archive/plans/` — the historical task files. Archived; not maintained.

## Decisions are settled
Name, feature names, stack, palette, scope and task split were decided with the user. Don't reopen them; raise a concern only if something is broken or unsafe.

- Stack: Go backend everywhere; Vantage = Wails v2 + React 19 + TypeScript + Vite + Tailwind + shadcn/ui + Motion; uPlot / ECharts / TanStack Table. The UI talks to the Go core over HTTP + SSE on `:7710`.
- Names: Vantage (desktop app), Dragnet, Perimeter, Maze, Tripwire, Witness, Lineup, Nightscope, Carbon, Overclock, Vouch, Nucleus (server).
- Palette and type: see "Visual identity" in the design doc. Black and gold; ember only for detected attacks.

## Rules
- Work one task at a time, on its branch (`lead/<task>`, `teammate/<task>`). A task is done only when its **Pass test** passes. (Task files are archived; new work needs its own written task.)
- Don't change a shared contract described in `docs/archive/WORKFLOW.md` without telling the user it affects the other person.
- Every number shown in the UI or video comes from a real run.
- Attacks only against our own `demo/` apps.
- Never write Maze content that is destructive, hidden in the accessibility tree, or uses hidden Unicode.
- Generated canaries live in the SQLite store, not in committed files (the repo is public; Nightscope must not find our own repo).
- Record progress and blockers in the task's own notes, not in committed files.
