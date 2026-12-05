# StudyForge

A notes → flashcards app with spaced repetition. Vite + React 19 + TypeScript, plain CSS,
no backend: notes, cards and review history live in `localStorage`.

```bash
npm install
npm run dev      # http://localhost:5174
npm run build    # -> dist/
npm run preview  # serves dist/ on :5174
```

Screens: **Notes** (create a note, “Make flashcards”) · **Review** (show answer → Again / Hard / Good / Easy) · **Stats** (due today, streak, retention, upcoming).
First load seeds 3 notes, 7 cards and a few days of review history.

## This app is deliberately leaky

StudyForge is a demo target for Sentinel's Dragnet exposure scan. These are planted on
purpose and must stay in the build. Do not “fix” them:

| # | Where | What |
|---|-------|------|
| 1 | `src/config.ts` | Hardcoded API key + base URL, used by `src/lib/ai.ts` (`Authorization: Bearer …`). **The key is invented** — it is not a valid OpenAI credential. |
| 2 | `src/lib/scheduler.ts` | The SM-2 spaced-repetition engine (interval, ease, lapses) runs in the browser. |
| 3 | `vite.config.ts` | `build.sourcemap: true`, with a comment explaining it “helps debugging in production”. |
| 4 | `src/lib/prompts.ts` | The full card-generator system prompt, shipped inline. |
| 5 | several | Vibecoded habits: `console.log` of note content, an unused `any`, `// TODO: move to backend`, localStorage as the “database”, and `screens/Notes.tsx` keeping the note list in three places. |

`npm run build` keeps all five: the key, the scheduler, the prompt and the `// TODO`
comments all survive in `dist/assets/*.js`, and `dist/assets/*.js.map` carries the
original TypeScript sources back.
