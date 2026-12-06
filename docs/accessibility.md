# Accessibility, language and usability pass

Date: 6 Dec 2026. Screens in scope: `Dragnet`, `Witness`, `Maze`, `Overclock`, the placeholder
feature screens (`src/screens/features.tsx`). Files touched: those five screens only.

How it was measured: Chromium (Playwright, 1280×900) against the running Wails dev UI on
`:34115` and the local core on `:7710`. Contrast is computed in the page from the *computed*
colour of each text run, alpha-composited over its actual ancestor background, using the WCAG 2.x
relative-luminance formula. Every ratio below is a measurement, not an estimate; the token maths in
the design doc matched within ±0.15. Keyboard behaviour was checked by tabbing, opening dialogs, and
pressing Escape. Reduced motion was checked with `prefers-reduced-motion: reduce` emulation.

## 1. Contrast — the opacities were the problem

`ash` itself is fine everywhere; `ash` **with an opacity** is not. Measured before → after:

| Text pair | Before | After |
|---|---|---|
| `text-ash/60` on `raised` (type tag in the selected app chip) | **3.07:1** | `text-ash` 6.28:1 |
| `text-ash/60` on `void` (type tag in an unselected chip) | **3.16:1** | `text-ash` 7.52:1 |
| `text-ash/70` on `void` (Overclock hint, "current plan", plan notes; Maze section notes) | **4.02:1** | `text-ash` 7.52:1 |
| `text-ash/70` on `basalt` card (same text inside cards) | **3.94:1** | `text-ash` 6.81–6.97:1 |
| `text-ash/60` on `basalt` (finding ids in Dragnet) | **3.16:1** | `text-ash` 6.97:1 |
| `text-ember/90` on `basalt` (Dragnet "high" severity chip) | **4.37:1** | `text-ember` 5.03:1 |
| `placeholder:text-ash/40` on the token box (`void/70` over basalt) | **1.99:1** | `placeholder:text-ash` 7.31:1 |

Unchanged and confirmed passing: `ivory` 17.2 : `void`, 15.6 : `basalt`; `ash` 7.52 : `void`,
6.81 : `basalt`, 6.28 : `raised`; `gold` 9.54 : `void`, 8.63 : `basalt`, 7.96 : `raised`;
`verdigris` 8.40 : `void`, 7.60 : `basalt`; `ember` 5.56 : `void`, 5.03 : `basalt`; black on `gold`
buttons 9.54:1. `text-ash/80` is 5.01:1 on `void` and 4.74:1 on `basalt` but **4.49:1 on `raised`**,
so it is not safe on a selected surface — this pass removed `ash/80` from the five screens rather
than leave a conditional failure. `border-seam` is decorative only and carries no text.

## 2. Issue register

| # | Screen | Issue | WCAG | Fixed | How |
|---|---|---|---|---|---|
| 1 | Dragnet | App picker had no group label | 1.3.1 | Y | `role="group" aria-label="App to scan"` |
| 2 | Dragnet, Witness, Maze | App chip name ran together ("Tradequote sourcefolder"), and the link/folder tag was `ash/60` | 1.3.1, 1.4.3 | Y | `aria-label="{name}, {link\|folder}"`, tag in `text-ash` |
| 3 | Dragnet, Witness, Maze | Selected app shown only by gold border + raised background | 1.4.1 | Y | visible ✓ (aria-hidden) + `font-medium`, keeps `aria-pressed` |
| 4 | Dragnet | Severity chip `text-ember/90` = 4.37:1 | 1.4.3 | Y | `text-ember` (5.03:1) |
| 5 | Dragnet | Finding id `ash/60` = 3.16:1, and non-notes `ash/70` = 4.01:1 | 1.4.3 | Y | `text-ash` |
| 6 | Dragnet | Scan error was a bare sentence, no role, no next step | 3.3.1, 3.3.3, 4.1.2 | Y | `role="alert"`, "The scan did not run.", message, "Nothing was uploaded. Check the core is running…" |
| 7 | Dragnet | Finding titles were `h2`, level with the severity sections | 1.3.1 | Y | `h3` |
| 8 | Dragnet | Severity headings "critical · 2" — bare word, count without noun | 2.4.6 | Y | "High · 2 findings", badge word "High" |
| 9 | Dragnet | "Copyability" never explained | plain language | Y | "How easily someone else could copy this app from what it hands out, out of 100. Lower is worse." |
| 10 | Dragnet | Fix dialog dropped focus to `<body>` on Escape (dialog is remounted per finding, so Radix's restore is lost) | 2.4.3 | Y | trigger ref + restore on close; verified: focus returns to "Fix… — Secret in the bundle" |
| 11 | Witness | "digest", "Rekor", "FreeTSA" undefined | plain language | Y | "Digest (fingerprint)", "Rekor, a public transparency log", "FreeTSA, an outside timestamp authority", plus a one-line legend above the timeline |
| 12 | Witness | Bundle contents scroll area could not be reached or scrolled by keyboard | 2.1.1 | Y | `tabIndex={0} role="group" aria-label="Bundle contents"` |
| 13 | Witness | Same focus loss on closing the details dialog | 2.4.3 | Y | trigger ref + restore; verified focus returns to "Details of the snapshot from …" |
| 14 | Witness | Error hints said "No code was uploaded" but no next step | 3.3.3 | Y | hints now end with what to do (retry / start the core / core log on :7710) |
| 15 | Witness | "Bundle" as a button label | plain language | Y | "Details", dialog title "Snapshot details" |
| 16 | Maze | Section notes `ash/70` (4.02:1) and `ash/80`; rule ids `ash/70` | 1.4.3 | Y | `text-ash` |
| 17 | Maze | Empty "no files" / "no decoys" cards used `h2` inside sections that already had an `h2` | 1.3.1 | Y | `h3` |
| 18 | Maze | Selected file tab differed only by background colour | 1.4.1 | Y | `font-semibold` added, keeps `role="tab"`/`aria-selected` |
| 19 | Maze | "Absorbed" heading, "Approve bundle" label | plain language | Y | "Absorbed requests", "Approve and sign" |
| 20 | Maze | Error hints gave no next step | 3.3.3 | Y | retry line added to both `readProblem` branches |
| 21 | Overclock | `ash/70` hints = 4.02:1 on `void`, 3.94:1 in cards; `ash/80` = 4.49:1 on `raised` | 1.4.3 | Y | `text-ash` throughout |
| 22 | Overclock | Token placeholder `ash/40` = 1.99:1 | 1.4.3 | Y | `placeholder:text-ash` (7.31:1) |
| 23 | Overclock | "gated features" jargon | plain language | Y | "Server features · n of 4 unlocked", prose says "the four server features" |
| 24 | features.tsx | Placeholder screens exposed internal jargon ("T0 shell", `/api/*`, owner codes T1/L1) and promised nothing actionable | plain language | Y | "Not built yet" + "planned" badge + "Dragnet, Maze and Witness already work today — start there." |
| 25 | All five | Motion | reduced motion | Y (no change needed) | no JS animation in scope; the global `prefers-reduced-motion` rule measures `transition-duration: 1e-06s` under emulation |

Kept as they were because they were already right: skip links are absent but the sidebar is a plain
button list with no trap; `role="status"` one-line announcements for every long action; lock/unlock
and blocked/clear states already carry words (`Locked`, `Unlocked`, `block`, `warn`, `pending`,
`signed`) next to the icon; `aria-describedby` on every disabled action explains why; the Maze tab
list already implements roving tabindex + arrows/Home/End; the Fix dialog diff already has
`role="group"`, `aria-labelledby` and `tabIndex={0}`.

## 3. Pass test: first Dragnet report in under two minutes

Fresh browser context, no storage, Simple mode, only visible labels clicked, no API calls. Clock
starts at first paint (`performance.getEntriesByType('paint')`), stops when the score is on screen.

**Run A — before this pass** (`02:2x`, app as it was when I started): **2.83 s**.
Path: open → Apps ("4 apps protected") → click nav "Dragnet" → click "Scan now" → score 60 appears.
1.91 s of that was the scan. No artificial pauses, so 2.83 s is the machine time of a scripted
path. Where I hesitated: every app card's "Scan" button is disabled, and the only hint is the 11 px
line "Scan needs Dragnet" — nothing on the Apps screen says where scanning lives, so I guessed that
"Dragnet" in the nav was it. That guess is the whole risk in this flow.

**Run B — after this pass** (`02:47`, 8.01 s): the setup wizard from another agent had landed in the
meantime, so this is a different flow, not a like-for-like before/after.

| t (from first paint) | Step |
|---|---|
| 3.27 s | landed on Setup step 1; read "Three steps, about two minutes" and the app list (**3.0 s pause**) |
| 5.34 s | hesitated **2.0 s**: four app cards, four identical "Use this app" buttons — picked the first |
| 5.45 s | clicked "Use this app" next to Tradequote |
| 5.7–7.6 s | wizard scans on its own; "Scan finished. 3 findings. Score 60 out of 100" |
| 7.96 s | read step 2 (**2.5 s pause**) |
| 8.01 s | score (60) and the three findings are on screen |

**8.01 s, with 7.5 s of it deliberate newcomer reading pauses.** Both runs are far inside two
minutes; the passing test is not close, and the remaining risk is comprehension, not speed. Also
measured for reference: the same "nav → Scan now" path after the fixes took 0.77 s, but that number
is contaminated — a stored report for that app now renders before the scan starts, so it is not
comparable to Run A.

## 4. Left for the owners of files I do not own

The wizard (`src/screens/Wizard.tsx`, and the App.tsx wiring) is now the first thing a newcomer
meets. It needs:

1. **An `h1`.** Setup has no `h1` at all; the outline starts at `h2` ("Add the app you want to
   protect", "Scan Tradequote"). In Simple mode the very first screen a person sees has no page
   heading (1.3.1).
2. **Distinct names for the four "Use this app" buttons** (2.4.6, 2.5.3). They currently share one
   accessible name, so a screen-reader or voice-control user cannot tell Tradequote from StudyForge
   source. Use `aria-label="Use Tradequote"` / `"Use StudyForge source"` or put the name inside the
   button.
3. **One name for the score.** Step 2 calls it "SCORE · 60 out of 100 · higher is safer"; the
   Dragnet screen calls it "Copyability" with "lower is worse". Same number, two labels, opposite
   phrasings. Pick one term and one sentence, and keep the explanation I added on Dragnet.
4. **`text-ember/90` severity chips** in the step-2 findings list measure **4.37:1** — same bug I
   fixed on Dragnet; use `text-ember` (5.03:1).
5. Step 2 shows findings with no location and no fix ("The Dragnet screen has the location and a fix
   for every one"). A "See the full report" link that lands on Dragnet with the app already selected
   would close the loop; today the newcomer has to find the nav item themselves.

Other files, same class of issue (unchanged, out of scope):

- `src/screens/Apps.tsx`: the per-app **"Scan" button is permanently disabled**, and its only hint
  ("Scan needs Dragnet", `text-ash/70` = 4.02:1) is the dead end I hit in Run A. Make it a real
  action that opens Dragnet with that app selected, and use `text-ash` for the hint.
- `src/App.tsx`: sidebar section labels use `text-ash/70` (4.01:1).
- `src/components/AddAppDialog.tsx`: placeholders and "(optional)" use `text-ash/60` (3.18:1).
- `src/components/FixDialog.tsx`: diff `meta` lines use `text-ash/80` (5.01:1 on `void`, passes, but
  it is the token that fails on `raised` — worth moving to `text-ash`).
- `src/components/ConsentDialog.tsx`: line ranges and footer use `text-ash/70` (4.01:1).
- `src/components/AiTriageToggle.tsx`: the "on/off" word is `text-ash/80` on `raised` = 4.49:1 —
  just under AA, and it is the only visible state word for that switch.
- `src/screens/Settings.tsx`: `placeholder:text-ash/60` (3.18:1).

## 5. Not verified

- A real screen reader (VoiceOver/NVDA) was not run; announcements, names and roles were checked in
  the accessibility tree and by tabbing only.
- The Maze tab list and the Overclock deactivate dialog were verified by reading the code; there is
  no stored Maze bundle and no active licence on this machine, so neither could be exercised live.
- The Overclock token box was not exercised with a real token (no licence to paste).

---

## Vantage screen audit (6 Dec 2026, later pass)

Screen: `src/screens/Vantage.tsx`, driven in Chromium (1280×900) against the built binary's core
on `:7710`, with a real deep run against `demo/vantage-lab` so the finding cards were populated.

**Contrast.** Measured with the same method as above but reading rendered pixels: a 1×1 canvas
composites the text colour over its real ancestor stack (the panels use `bg-basalt/80`, which is
`oklab(... / 0.8)`, so reading `backgroundColor` strings gives a wrong answer — the first pass
reported 1:1 on every line for exactly that reason). **0 failing text runs**: every visible text
node on the screen meets 4.5:1 (or 3:1 for large text), including the ember severity chips and the
gold "one-click fix" badge.

**Keyboard.** Tab order reaches the sidebar, the mode toggle, the authorization checkbox
("I own this target and authorize read-only attack probes"), the Deep attack and Controlled writes
toggles, and the run button. A finding card is a `<details>`: `Enter` on the summary expands it and the evidence is in
the DOM. The fix dialog moves focus inside on open, `Escape` closes it, and focus returns to the
button that opened it (`onCloseAutoFocus` restores the remembered opener, the same guard
`AddAppDialog` uses).

**Motion.** The only animation is the pulsing dot beside "working…", which stops when the run ends
and is suppressed under `prefers-reduced-motion` (the shell's existing reduced-motion rule).
