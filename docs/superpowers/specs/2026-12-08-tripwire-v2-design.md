# Tripwire v2 — marks that a copying agent actually carries

User request (2026-12-08): canaries look generic; an AI should read the app and
generate more, app-specific marks; an "Inject with your agent" button must put
them where a copying agent will swallow them; the screen is confusing and
repeats the app picker. Product, not demo.

Evidence: `docs/superpowers/specs/2026-12-08-tripwire-research.md`. Key facts:
- Identifiers are minified; only **strings that ship** survive (Vite: string
  literals, used object keys, CSS vars/classes, `<meta>`, `public/` files; Go:
  registered handlers, strings in linked code). Comments, unused exports, types,
  side-effect-only modules under `"sideEffects": false` ship **nothing**.
- The real agent clone in `demo/clone` copied 47/90 UI literals, 9/9 CSS vars,
  28/28 classes, a decoy data row, and every API route it needed.
- `field` marks collide 7.4 % across sets (value space ≈ 26 k).
- `dragnet.VerifyBuild` with atoms already answers "did it ship" (6/6 measured).
- `ProtectionInput` carries no canary values, so an agent cannot place a mark.

Nothing existing is removed: decode, ledger attribution, Perimeter/Maze use of
marks (`ForMaze`), retire-on-regenerate, Nightscope/Lineup search all stay.

## Hard rules (marks follow Maze's rules, AGENTS.md)
1. ASCII only, no hidden Unicode, nothing hidden from people: never in
   comments, `aria-hidden`, `sr-only` abuse, `opacity:0`, `font-size:0`,
   `color:transparent`, `clip-path`, HTML comments.
2. Nothing destructive or credential-shaped (`ai.Redact` must leave the value
   unchanged; `maze` destructive/credential word lists must not hit).
3. Marks live in SQLite only; never in Sentinel's repo; never in the honest
   files (`AGENTS.md`, `llms.txt`, `robots.txt`).
4. Every mark must ship: used by a reachable screen, a registered route, a
   served data row, the shipped stylesheet or `index.html`. A mark that is only
   in source is reported as such, never as protected.
5. Every number shown comes from a real check (build or live fetch).

## Mark kinds

| kind | UI label | example shape | auto-patch? |
|---|---|---|---|
| `copy` | Visible text | one short sentence in the app's voice with a rare token | agent |
| `seed` | Sample record | id/sku of one extra data row + name | agent |
| `route` | API route | `/api/<real-prefix>/<word>-<tail>` registered, 200 | Go: auto (existing endpoint path); else agent |
| `response_field` | Response field | compound camelCase key emitted by a served handler | agent |
| `css` | Style name | `--<slug>-<word>-<tail>` custom property and/or `.<slug>-<word>-<tail>` class | auto (append to the shipped stylesheet) |
| `meta` | Page tag | `<meta name="<slug>-build" content="<word>-<tail>">` | auto (index.html) |
| `storage` | Storage key | `<slug>.<word>.v<N>` | agent |
| `error` | Error text | a specific error/status sentence with a code token | agent |
| `config` | Shown setting | version/constant surfaced in the UI, e.g. `2.4.1-<tail>` | agent |
| `function` | Code name | existing shape | auto (existing module, now *used*) |
| `field` | Code field | existing shape + 4-char base32 tail (fix collisions) | auto |
| `endpoint` | Decoy route | existing shape | auto (existing) |
| `sku` | Decoy SKU | existing shape | auto (existing) |

`function/field/endpoint/sku` keep their exact current semantics for
Perimeter/Maze (`ForMaze`). Default set: **12** marks, mixed: ≥4 app-visible
kinds (copy, seed, css, meta when the app has a web frontend; route/error/
response_field when it has a server) plus the 4 code kinds. Desktop/URL-only
apps get what applies (URL-only: generate is allowed; injection needs a folder).

## Go API — `internal/tripwire` (owner: TripwireCore)

```go
type Canary struct {            // json tags: value, kind, where, created + new:
    Value, Kind, Where string
    Created time.Time
    Placement string `json:"placement"` // human sentence: file + spot, e.g. "src/screens/Stats.tsx — the empty-state paragraph"
    Origin    string `json:"origin"`    // "ai" | "template"
    Status    string `json:"status"`    // "new" | "in_source" | "shipped" | "live" | "missing"
    Checked   *time.Time `json:"checked,omitempty"`
}

const DefaultCount = 12
func Generate(app store.App, n int) []Canary                       // template path, all kinds, uses the app sample (no fixed 13-word lexicon only)
func Propose(ctx context.Context, client ai.Client, app store.App, n int) ([]Canary, error) // AI path; validates; tops up from Generate when the model returns too few; nil client → Generate
func Validate(app store.App, c Canary, existing []string) error    // rules 1-2, kind regex, length 6-120, not already in the app's source sample, not in existing
func AutoKinds() []string                                          // kinds the deterministic patch places: function, field, endpoint, sku, css, meta
type MarkCheck struct { Value, Kind, Status, Where string }         // Where = file:line in source, or the output file / URL it shipped in
type CheckResult struct {
    Mode    string      `json:"mode"`    // "build" | "live" | "source"
    Ran     bool        `json:"ran"`
    Reason  string      `json:"reason"`  // why the build/live check did not run
    Command string      `json:"command"`
    Marks   []MarkCheck `json:"marks"`
    Shipped int         `json:"shipped"`
    Total   int         `json:"total"`
}
func Check(ctx context.Context, app store.App, cans []Canary, build bool, httpc *http.Client) (CheckResult, error)
//  folder app: source search via DecodePath EXCLUDING build dirs (dist build out .next .output .svelte-kit .astro node_modules) → in_source/missing;
//    build=true: dragnet.VerifyBuild(ctx, root, BuildOptions{Atoms}) → shipped for found atoms (export an AtomFor(value) helper in dragnet if atomHash is unexported);
//    Go apps: `go build` the server package to a temp dir and grep the binary (strings survive) — or treat "registered in mux + in source" as shipped when no build is possible, with Reason saying so.
//  url app (no folder): live fetch of app.URL, index.html, linked /assets/*.js|*.css (cap 20 files, 8 MiB total, 10 s) → live/missing.
func SaveCheck(ctx context.Context, st *store.Store, appID int64, res CheckResult) error // persists per-mark status + checked
```

Sampling for `Propose`: extend `inspectApp`/`vocab` with a bounded `sample`
(routes ≤30, component/screen names ≤30, string literals ≥12 chars ≤80, data
keys + ≤20 sample values from JSON/TS seed files, CSS custom props/classes
≤30, package name/version, SKU prefixes, layout: entry, stylesheet, index.html,
seed file, server file). Prompt: lists, hard rules, one example per kind, ask
for `n` marks across kinds with `placement` naming a real file from the sample.
Strict JSON schema (all required, `additionalProperties:false`), `max_tokens`
sized to the answer. Validation drops bad marks; placement must name a file in
the sample (else replaced by the template placement). Offline/no-AI and errors
→ `Generate` (never fail the route because of the model).

Template `Generate` must look native: words from the app's own identifiers,
routes and literals (sample), not only the fixed lexicon; random base32 tails
from the existing crypto PCG; `field` gets a 4-char tail.

Patch (`Preview/Apply/ApplyOnBranch`, existing hash discipline): places the
**auto kinds** only:
- TS module as today **plus** the entry *uses* it (e.g. sets
  `document.documentElement.dataset.<slugCamel>Build = <labels>[0]`), so
  `"sideEffects": false` cannot drop it. Test: a fixture with
  `"sideEffects": false` still ships the marks after `vite build` (skip if no
  node_modules available).
- `css`: append the custom property (in `:root`) and class rule to the shipped
  global stylesheet (detect `src/index.css|styles.css|main.css|App.css` or the
  CSS imported by the entry).
- `meta`: insert `<meta …>` in the app's `index.html` head.
- Go: as today (registered route + linked strings).

Store (owner: TripwireCore): migration `0026_canaries_v2.sql` adds
`placement TEXT NOT NULL DEFAULT ''`, `origin TEXT NOT NULL DEFAULT 'template'`,
`status TEXT NOT NULL DEFAULT 'new'`, `checked TEXT` to `canaries`; store
`Canary` gains the same fields; `UpdateCanaryStatus(ctx, appID, value, status, checked)`.

## HTTP (owner: TripwireWire, in core.go tripwire routes)
```
GET  /api/tripwire/canaries?appId=      -> Canary[] (new fields included)
POST /api/tripwire/generate {appId, regenerate?, ai?:bool default true}
     -> { canaries: Canary[], origin: "ai"|"template", aiError?: string }
     (BREAKING shape: was a bare array. Update every caller: frontend api.ts, e2e, MCP plant_canaries.)
     AI provider = the same settings provider Dragnet/Maze use; none → template.
POST /api/tripwire/check {appId, build?:bool default true} -> CheckResult  (persists via SaveCheck)
patch/preview, patch/apply, decode: unchanged shapes.
```
Agent: `POST /api/dragnet/agent/launch` with `protectionIds:["T-canaries"]`
already exists — `handoff.ProtectionInput` gains `Canaries []CanaryBrief{Value,
Kind, Placement, Status}` and the prompt prints a **Marks** section (verbatim
values, one per line, kind, placement), the shipping rules (rule 4 with the
per-kind constraints from research §5.3), the prohibitions (rules 1-3), "values
must appear exactly, never paraphrased", and verification: `verify_fix
{itemId:"T-canaries", build:true}` (≤3 rounds) then a final table mark | file:line
| how it ships | verdict.

MCP `verify_fix` for `T-canaries` and Fortify `protect.Verify(T-canaries)`:
use `tripwire.Check` (build when `build:true` and writable, else source):
`closed` only when every active mark is `shipped`/`live`; `closed_source_only`
when all are in source but the build could not run (say why); `still_open`
listing missing values otherwise. Fortify's plan item `T-canaries` status:
`applied` when the stored statuses are all shipped/live, `partial` when some,
`missing` when none (from the store; no build in plan rendering).

MCP `plant_canaries` keeps working with the new generate response.

## UI (owner: TripwireUi) — `screens/Tripwire.tsx` rewrite

- No own app picker, no own `h1`: use `useAppSelection()` (the shell's App
  selector), like Dragnet.
- One clear flow, three numbered steps, each a card with one primary action:
  1. **Make marks** — "Sentinel reads your app and writes marks that look like
     its own text, data and code." Button **Generate marks** (or **Regenerate**
     with the existing confirm). Shows "Made by AI from your app" or "Made from
     templates (no AI set up — Settings)" from `origin`/`aiError`.
  2. **Your marks** — table grouped by kind with the friendly UI labels above:
     value (mono), where it goes (`placement`), status chip with text: New /
     In source / Ships / Live / Missing. Summary line: "9 of 12 ship in your
     build" (only after a check; never invented).
  3. **Put them in your app** — primary **Inject with your agent** (agent
     picker from `sentinel.agentChoice`, same split button as Protections;
     calls `agentLaunchProtections(appId, ['T-canaries'], agent, model)`),
     secondary **Apply automatically** (opens a dialog: preview diff via the
     existing patch preview, then apply on a branch; note which kinds it covers:
     "Code names, decoy routes, style names and page tags. The rest needs your
     agent."). Then **Check** (runs `/api/tripwire/check`, spinner "Building
     your app…", result summary + per-mark chips + reason when the build could
     not run). URL-only app: inject/apply disabled with "Add the source folder
     on Apps to put marks in the code"; Check runs live.
- **Check a suspected copy** (decode) moves to a collapsed section at the
  bottom with a one-line explanation; same behaviour.
- Palette/components already in the codebase; chips have text; status words
  never say "protected"/"safe".
- e2e `scripts/e2e-dragnet/ui.mjs`: a Tripwire step on a folder fixture:
  no app chips inside the screen; generate → ≥8 rows with friendly kind labels;
  Apply automatically → dialog with a diff → apply on branch; Check → summary
  line with a number and per-mark chips.

## Tests
- Core: Generate covers ≥6 kinds, all values pass Validate, field collision
  rate < 1 % over 2000 sets; Propose with a fake ai.Client (valid, invalid,
  too few, garbage JSON) → validated set of n; Validate rejects comments/hidden
  Unicode/secret-shaped/destructive/non-ASCII/too long/already in source; patch
  places css + meta + used module; Check on a fixture: source statuses, build
  path when node_modules exists (skip otherwise), live path with httptest;
  store migration + status round trip.
- Wire: generate response shape (ai on with fake provider env if available,
  else template), check route persists statuses, handoff prompt includes every
  value verbatim, MCP verify T-canaries verdicts, Fortify item status from store.
