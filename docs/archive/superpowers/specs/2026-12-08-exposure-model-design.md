# Exposure model: build contract (decided 2026-12-08, do not reopen)

Why and evidence: `2026-12-08-exposure-model-research.md`. The user approved: rename "Copyability" to **Exposure**
(lower is better), two ledgers, coverage, typed dismissals, build verification, hardened fixes, new detections,
a recall benchmark. Never touch the Vantage attack simulation (`internal/adversary`, `vantage*.go`,
`screens/Vantage.tsx`). Rules from AGENTS.md hold: no "uncloneable", every number from a real run, fake keys built at
runtime (the pre-commit hook blocks provider-shaped literals).

## Go contract (package internal/dragnet unless noted)

```go
// finding.go additions (ScoreCore owns finding.go)
type Finding struct { ...existing...
    Rule       string  `json:"rule,omitempty"`        // producing rule id (secrets: rule name; "entropy" for the entropy pass)
    Class      string  `json:"class,omitempty"`       // "exposure" | "structural" (set by Assess)
    Confidence string  `json:"confidence,omitempty"`  // "confirmed" | "likely" | "possible" (set by Assess)
    Accepted   bool    `json:"accepted,omitempty"`    // accepted_risk dismissal: counted, marked
    Atoms      []Atom  `json:"-"`                     // value hashes for build verification, never serialised
}
type Atom struct{ Kind string; Hash string }          // Kind: secret | prompt | logic | sourcemap | route; Hash = hex sha256 (first 32 chars)
type Skip struct{ What, Why string; Count int }       // json what, why, count
type Coverage struct { Rules, Files int; Bytes int64; Skipped []Skip; Truncated, FetchFailed, AITriage bool
    Suppressed struct{ Inline, IgnoreFile int } }     // json: rules files bytes skipped truncated fetchFailed aiTriage suppressed{inline,ignoreFile}
type Report struct { ...existing...
    Score        int       `json:"score"`        // DERIVED hardening = 100-Exposure; 0 when not measured (older consumers)
    Exposure     *int      `json:"exposure"`     // nil (JSON null) = not measured
    ExposureOpen *int      `json:"exposureOpen"` // Exposure without Accepted findings
    Structural   int       `json:"structural"`
    Coverage     Coverage  `json:"coverage"`
    Model        int       `json:"model"`        // 2
}
func Assess(rep Report) Report   // pure: sets Class, Confidence, Accepted untouched, Exposure, ExposureOpen, Structural, Score, Model=2. Called at the END of every code path that produces or loads a report (scan finish, ApplyDismissals, store.LoadReport, apply-all rescan).
func RuleCount() int             // rule families that ran: len(secretRules) + fixed detector/probe counts (document the list)
type Dismissal struct{ Kind string; Expires time.Time }   // Kind: false_positive | structural | accepted_risk
func ApplyDismissals(rep Report, ds map[string]Dismissal) Report  // map key = Fingerprint; false_positive removes the finding; structural keeps it with Class="structural"; accepted_risk keeps it with Accepted=true; an accepted_risk past Expires is ignored (finding open again). Calls Assess last.
```

### Score model (Assess)
`w = G x V x C x H`; Gain G: secret 0.60 (sensitive files, env leaks and browser-LLM findings are secrets), logic_in_client 0.45,
sourcemap 0.40, prompt_leak 0.30, endpoint_map 0.15, debug_artifact 0.20 (also Electron/Tauri/unicode findings the scanner files under
debug: those get G 0.40, see Class rules). Severity V: critical 1.0, high 0.75, medium 0.45, low 0.15. Confidence C: confirmed 1.0, likely 0.8, possible 0.4.
Shipped H: 1.0 for browser/client-shipped or URL findings, 0.5 for secrets found in server/tooling/test paths (use `classifyPath` on Location.File).
Per ledger class k (the six categories) `B_k = min(ceil_k, 1 - prod(1 - w_i))`; ceilings: debug_artifact 0.05, endpoint_map 0.15, the rest 1.
`Exposure = round(100 * (1 - prod_k(1 - B_k)))`. `ExposureOpen` ignores Accepted findings. Structural findings (Class "structural") are not in the product.
Class: endpoint_map findings with Severity Low and every dismissal of kind structural -> "structural"; everything else "exposure".
Confidence: Location.URL set -> confirmed; secrets: named rule -> likely, Rule "entropy" or empty -> possible; logic, prompt, sourcemap -> likely; endpoint_map, debug -> possible.
Not measured (`Exposure == nil`): folder scan with Coverage.Files == 0, or URL scan with Coverage.FetchFailed or Files == 0.
Properties to unit test: no findings = 0, monotone when a finding is added, order independent, one critical + ten lows barely above the critical,
hygiene ceiling holds (20 console.log cost at most 5), accepted counted in Exposure but not ExposureOpen, structural never scored.
Worked examples (must be golden tests; numbers computed by the code, written into docs): StudyForge (secret critical likely, logic high likely, prompt high likely, sourcemap high likely, 3 debug low possible)
and Tradequote HEAD (pricing logic high likely, endpoint low). After fixing every closable finding Exposure must be 0 while Structural keeps the routes.

### Store contract (internal/store; StoreAPI owns migration 0019)
- `dragnet_scans` gains `model INTEGER NOT NULL DEFAULT 1`, `exposure INTEGER` (NULL = not measured or model 1), `structural INTEGER NOT NULL DEFAULT 0`, `rules INTEGER NOT NULL DEFAULT 0`, `files INTEGER NOT NULL DEFAULT 0`. Old rows stay model 1; never backfilled.
- `dragnet_dismissals` gains `kind TEXT NOT NULL DEFAULT 'false_positive'` and `expires TEXT` (RFC3339, NULL = never). accepted_risk defaults to 30 days when `expiresDays` is not given (1-365), and REQUIRES a reason of 10-300 characters.
- `store.ScanPoint` gains `Model int, Exposure *int, Structural, Rules, Files int` (JSON model, exposure, structural, rules, files). `scanPointOf` uses `dragnet.Assess`.
- `store.DismissedSet(ctx, appID) (map[string]dragnet.Dismissal, error)` replaces the bool set; every caller migrates (scan route, apply-all, fix/plan, verify, MCP).
- `LoadReport` re-assesses on read (stored reports are re-scored, no rescan needed).
### HTTP
`POST /api/dragnet/dismiss { appId, findingId, reason?, source?, kind?: "false_positive|structural|accepted_risk", expiresDays? }` -> `{ fingerprint, score, exposure, dismissed }`;
400 accepted_risk without a 10-300 char reason, 400 unknown kind. `GET /api/dragnet/dismissed` rows add `kind`, `expires`. History rows as above. All reports carry the new fields.
MCP `dismiss_finding` gains no kind (always false_positive) and REFUSES (error `invalid_input`, message names the reason) secret and sourcemap findings: an agent may not dismiss those. `measure` reports `dragnet.exposure` (and `dragnet.structural`) instead of `dragnet.score`.

### Verification contract (VerifyBuild owns internal/dragnet/verifybuild.go, atoms, mcp_write.go verifyDragnet, migration 0020)
- Atoms: secret rules emit `Atom{secret, hash(value)}`; prompt findings hash their 3 longest lines; logic findings hash the module's numeric constants; sourcemap/route atoms are paths/strings. Stored per app in `dragnet_atoms(app_id, fingerprint, kind, hash, created)` at scan time (hashes only, never values).
- `VerifyBuild(ctx, root, opts) (BuildScan, error)`: only with consent (`build:true`). Build command: `package.json` `scripts.build` accepted ONLY when it matches an allowlist regex of `vite build`, `tsc -b && vite build`, `tsc && vite build`, `next build`, `nuxt build`, `svelte-kit build`, `astro build`, `webpack`, `rollup -c`; otherwise infer from dependencies and run the canonical command with `npx --no-install`; refuse anything containing `;`, `|`, backticks, `$(`, `curl`, `wget`, `rm `, `sh -c`. Run in a throwaway copy (CopyTree), symlink node_modules, never `npm install`, scrubbed env (PATH, NODE_ENV=production, CI=1, temp HOME), 5 minute timeout. Then scan the output dir (`.js .css .html .map`, with rel "" rules) and search for stored atoms.
- `verify_fix` input gains `build?: boolean`; verdicts: `closed` (source clean AND, when a build ran, no atoms and no .map), `closed_source_only` (no build ran; detail says built output was not checked), `still_open`, `cannot_verify`, `closed_pending_rotation` (secret fixed in source, rotation not attested), `closed_by_suppression` is NOT a closed verdict: it is returned as `still_open` with detail "silenced, not fixed" when the finding vanished and Coverage.Suppressed grew versus the baseline recorded at scan time. Secret items stay `closed_pending_rotation` until the ledger holds a rotation attestation (new MCP tool `attest_rotation {appId, itemId, note}`, also HTTP `POST /api/dragnet/rotated {appId, fingerprint}`) .
- Fingerprints for secrets hash the value hash, not the redacted evidence (renames do not fake a close). Non-secret fingerprints unchanged.

## Frontend contract
Types are already in `src/lib/api.ts` (Finding.class/confidence/accepted/rule, Coverage, ScanReport.exposure/exposureOpen/structural/coverage/model, ScanPoint model/exposure, DismissKind, DismissedFinding.kind/expires, `api.dragnetDismiss(appId, findingId, reason?, kind?)`). Wording: the product says **Exposure** (0-100, lower is better); never "Copyability", "Locked down", "Hard to copy" or green on 0. Band word from the WORST open closable finding: none -> "Nothing found" (neutral gold, never green); low -> "Low"; medium -> "Moderate"; high -> "High"; critical -> "Severe"; not measured -> "Not measured". Zero findings line: "Nothing found by {rules} rules across {files} files." plus a line for what was skipped when coverage.skipped is non-empty. Standing line when structural > 0: "Structural, not scored: {n} routes and surfaces anyone who loads the app gets. Sentinel can make them less useful, not invisible." Next-action line: "Fix {n} closable item(s): {first plain title}." Delta chip: exposure fell = verdigris down arrow, rose = ember up arrow, none when models differ (compare history points by scannedAt, not by score); model-1 history points are grey with a "scoring changed" marker.
