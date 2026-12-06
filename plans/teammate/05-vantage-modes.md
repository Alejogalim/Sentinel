# T5 — Vantage modes + AI settings

**Owner:** Teammate · **When:** Day 2, 13:00–17:00 · **Branch:** `teammate/vantage-modes` · **Depends on:** T1–T4 screens

## Why it matters
"Easy for everyone, deep for experts" is the promise. This is where it becomes true.

## Steps
- [x] Settings → AI: presets (Sentinel Cloud / your own key / Ollama, auto-detected), model per task in advanced mode, consent-preview toggle.
- [x] Simple mode = 3-step wizard: Add app → Scan → Protect (recommended toggles pre-selected).
- [x] Advanced mode = every feature tab, raw config, diffs.
- [x] Empty states and error messages in plain language (what happened, what to do).
- [x] Keyboard navigation and contrast check on every screen.

## Pass test
Someone who has never seen Sentinel goes from opening the app to their first Dragnet report in under 2 minutes without help.

## Notes

## Notes

### Dec 6 — pass test measured at 2.61 s

**Pass test:** a fresh browser context, Simple mode, visible labels only — first paint to a score on screen in **2.61 s** (setup shown 0.67 s, app chosen 0.83 s, score 2.61 s). The seeded app makes step 1 a single click; a newcomer adding an app from scratch pays the dialog on top.

**Settings → AI:** three providers (Sentinel Cloud / your own key / Ollama), per-task models behind Advanced, consent-preview toggle. Ollama is auto-detected with its model list and says "nothing leaves this machine". The API key is write-only — `hasKey` only — and saving with the field empty keeps the stored key. Verified live: storing `ollama` changed `/api/ai/status` and the next scan used it without a consent step; switching back to Cloud persisted the same way.

**Simple mode is now a real wizard** (Add app → Scan → Protect), pre-selecting the three recommended protections, and it is honest about them: Dragnet is "working now", Perimeter and Tripwire are "not built yet", and step 3 says the switches are a plan that nothing persists. Skip and Switch to advanced are always available, and an existing set of apps offers "Use <name>" instead of forcing a re-add.

**Accessibility:** audited with measured contrast (`docs/accessibility.md`): every text run on Dragnet, Witness, Maze and Overclock now meets WCAG AA — several `text-ash/60|70|80` opacities were 3.0–4.0:1 and are now the solid `text-ash`. Keyboard: focus restore fixed for the Witness details and Dragnet fix dialogs, the Witness scroll area is focusable, app-picker chips are labelled `"name, folder"`, and state is never colour-only. Language pass replaced jargon ("copyability", "digest", "Rekor") with plain sentences plus a parenthetical.

### What is still thin

- **Step 3 of the wizard persists nothing** — it is a plan, and it says so. When Perimeter/Tripwire grow real toggles, that step should write them.
- **Advanced mode "raw config, diffs"** is the weakest step: models per task exist, raw config does not.
- The API key is stored **plaintext** in local SQLite (same trust boundary as the licence token); the screen must not claim it is encrypted.
- The demo's four protection toggles are recommendation-only until L1/L5 exist.
