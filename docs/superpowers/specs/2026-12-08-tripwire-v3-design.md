# Tripwire v3 — marks the clone needs

Measured 2026-12-08 (real attacks on our own demo apps, `/tmp/cat`): **0 of 12**
marks survived into clones of Tradequote and StudyForge (Claude Haiku, the
repo's `demo/attacker` pipeline). Why:
- the agent rewrote UI text and CSS from screenshots instead of copying;
- it dropped the Perimeter decoy row as "junk" (`BM-9124-Q-PDPOGALK`, blank name,
  zero price — `decoyObject` fills unknown fields with zero values) and the
  injected seed row (`Sample record regions-card-5756-PWP6`, stock 0);
- it removed marks that read as test/telemetry (`studyforge-cat-test-*`, the
  `*-telemetry` module) and a top-level `createdRegionV4PJQR` key;
- it kept what it needed to *work and look the same*: localStorage keys, copy
  strings (from the sourcemap), data rows, route shapes, displayed numbers (it
  invented tax/freight values because the data had none).

Approved direction (user): 1) fake records that look like real catalogue data
(trap streets), 2) marks in what the clone must reproduce to look/work the
same, 3) no test/telemetry-sounding names, 4) measure with several agents,
prompts and runs. Everything existing keeps working (decode, ledger, ForMaze,
Fortify T-canaries, Check, agent injection).

## Rules (unchanged hard rules from v2 plus)
- A mark must be **indistinguishable from real data/content of the app**: no
  `test`, `telemetry`, `canary`, `decoy`, `mark`, `trace`, `beacon`, `debug`,
  `sample`, `placeholder`, `dummy`, `fake`, `example` in any name, value,
  comment, file name or global (enforced by `Validate` and by a test over every
  generated artefact).
- No base32 noise in human-facing text. Rarity comes from a **distinctive
  combination of ordinary words/values** (checked: not in the app's source, and
  no 5-word window shared with the app's sampled literals).
- Records carry realistic values: every field non-empty, same JSON type as real
  rows, numbers inside the real min..max of that field (same decimals), ids in
  the real id format (learned pattern), names built from words that appear in
  real names of the same category.

## Parts and owners

### A. `internal/synth` (new; owner PerimeterRows)
```go
// Learn the shape of a set of real JSON records (objects).
type Profile struct { /* per-field: kind, numeric min/max/decimals, string word pools by category, id pattern */ }
func Learn(rows []map[string]any) Profile
// Make one record that fits the profile. seed makes it deterministic; idHint, when non-empty,
// must be embedded in the id field in the real id format (e.g. digits/letter taken from it).
func (p Profile) Record(seed []byte, idHint string) (map[string]any, string /*id field name*/, string /*id value*/)
func (p Profile) IDKey() string
func (p Profile) Plausible(rec map[string]any) error // the indistinguishability rules above
```
Pure, stdlib only, ASCII, deterministic per seed. Tests: learned from
`demo/tradequote/seed/materials.json` (HEAD), 1000 records all pass `Plausible`,
no duplicates of real ids, names reuse real vocabulary, no forbidden words.
**Land this package first** (within your first steps) and message
`agent://TripwireData` with its final API — that builder imports it.

### B. Perimeter decoy rows (owner PerimeterRows)
`internal/perimeter/watermark.go`: `decoyObject` builds the row with
`synth.Learn(real rows in the same response)` + `Record(hmac(session,canary),
canary)`, so the row looks like its neighbours (no zero values, no `-MARK8`
suffix). The per-session id is recorded in the ledger: `writeMark` gains an
additive `served` field = the exact id value served. Decode
(`internal/tripwire/decode.go`, `ledger.go` — owned by PerimeterRows for this
change only) attributes a session when a ledger `served` value appears in the
text, in addition to today's `<canary>-<MARK8>` form (old ledgers keep
decoding). Maze row decoys keep their bodies; fields the body lacks come from
the synth record, never zero values. Tests: served row passes `Plausible`
against its response; decode attributes a session from a clone text that
contains only the served id; old-format lines still decode.

### C. Tripwire data-first marks (owner TripwireData)
`internal/tripwire` (except decode.go/ledger.go):
- New kind `record` (UI label "Catalog record"): a full fake row for the app's
  real data source. Value = its id; `Placement` names the data file and the
  array; the record JSON is stored (add `body TEXT` column via migration
  `0027_canaries_record.sql` + store field `Body`). Source of truth for shape:
  the app's JSON seed/data files (sample already finds `SeedFile`), else a live
  API JSON array (URL apps), else agent-only with a written spec.
- Auto patch: insert each record into the JSON array at spread positions
  (seeded), preserving the file's indent/format; idempotent; hash discipline as
  today. Non-JSON data sources (TS arrays, DB seeds) are agent-placed with the
  record printed verbatim.
- Prose (`copy`, `error`): natural sentences in the app's voice, 7–16 words,
  no codes; drop the base32/5-digit requirement; uniqueness by the rule above.
- `config`: a displayed value the clone must reproduce to match (e.g. a tax
  rate `8.37%`, a freight fee `$41.50`, a page size `36`, a limit) — agent
  placed where the UI shows it; value stored as displayed text.
- `storage`, `css`: names from the app's own conventions (sampled prefixes),
  plain words + at most a small number, no random tails. CSS mark must be
  *used* (a token referenced by a rule that styles a real element).
- Rename planted module/globals/files to neutral app vocabulary (never
  telemetry/test/etc.); keep the used-reference trick.
- Default mix (15): 4 `record`, 2 `copy`, 2 `config`, 1 `error`, 1 `storage`,
  1 `css`, + `function`, `field`, `endpoint`, `sku` (kept for Perimeter/Maze;
  `sku` should match the app's real SKU format). Kinds that do not apply to
  the app are replaced, not dropped.
- `Propose` (AI) follows the same rules; prompt shows real rows and asks for
  records that blend in.
- Handoff prompt (`internal/handoff/prompt.go`): per-kind placement rules for
  `record` ("add to the data the app really serves, values as given, never
  label it sample/test/placeholder") and `config`.
- Frontend `components/tripwire/kinds.ts`: label for `record`; MarksTable shows
  a record's name next to its id (from `Body`).
Tests: every generated set passes the forbidden-word test; record auto-patch on
tradequote's seed file keeps valid JSON and ships through the real API
(`go build` + serve + curl in test, skip if slow under -short); prose has no
digit/base32 tokens; Validate rejects forbidden words.

### D. Attack bench (owner AttackBench) — `scripts/tripwire-bench/`
Reproducible version of the `/tmp/cat` procedure (see its `notes/commands.txt`):
- `prepare <app>`: copy `git archive HEAD demo/<app>` to a work dir, isolated
  core (own ports, DB, vault — like `scripts/e2e-dragnet/real-agent.sh`),
  generate marks, auto-apply, then inject the agent kinds with Sentinel's own
  `protectionIds:["T-canaries"]` handoff run headless (`claude -p`, haiku,
  budget cap), build, serve behind an isolated Perimeter.
- `attack`: scrape with `demo/attacker/scrape_for_clone.py` (+ screenshots),
  then clone with each **agent × prompt × run**: agents `claude haiku`,
  `claude sonnet`, `codex` (cheapest model; skip with a reason if not
  installed/authenticated); prompts: P1 = `demo/attacker/clone-prompt.md`
  verbatim, P2 = screenshots + HTML/JS/CSS (no API dump), P3 = P1 + the
  sourcemap/bundle. Each clone runs in bwrap seeing only its inputs.
- `count`: per mark: in clone source / clone build / clone live; plus
  `sentinel-vantage tripwire decode` on the clone **without** its scrape data.
- Output `docs/results/tripwire/bench-<date>.{json,md}`: per run and
  aggregated survival by kind, cost, duration. Budget flags
  (`--max-usd-per-run`, `--runs`); defaults keep a full matrix ≤ 10 USD.
- Never touches the user's ports/DB; attacks only `demo/` copies.

## Order
A → (B, C in parallel; C waits for A's API) → D built in parallel, run last on
the finished tree: 2 apps × 3 agents × 3 prompts × 2 runs where affordable,
then report.
