# Lineup v2 — build contract (2026-12-09)

Plan: `2026-12-09-lineup-plan.md`. Research: `2026-12-09-lineup-research-{code,measure,market,ui}.md`
(the code report's §7 defect ledger and §8 phases, the UI report's proposed IA, the market report's
per-channel fields are binding detail for this contract).

User decisions: evidence strength replaces the % verdict; notice channels = DMCA + hosts (Vercel,
Netlify, Cloudflare, AWS, GitHub, generic host abuse) + Apple App Store / Google Play; **the user's own
agent can work a Lineup case**; licence gate stays as it is today (402 when not entitled) but the UI
says so plainly with what unlocks it — never "try again".

Product sentence (UI copy): **"Found a copy? Lineup gathers the proof and drafts the notice for
whoever hosts it."**

Coordination: a parallel session owns the unified agent launcher (`POST /api/agent/launch`,
`components/agent/AgentLaunch.tsx`, `internal/handoff/*`, `cmd/sentinel-vantage/agent_handoff.go`,
plan `plans/lead/12-agent-apply.md`). Lineup plugs into it: item id `L-<caseId>`. Never rewrite their
files beyond the one routing case and the new `internal/handoff/lineup.go`.

Rules for every builder: never touch `internal/adversary`, `cmd/sentinel-vantage/vantage*.go`,
`screens/Vantage.tsx`, `demo/` (read-only use of `demo/clone` etc. in tests is fine via fixtures you
copy), the user's ports 7710/5173/8080/5174/34115/8000/7701 or `~/.local/share/sentinel`. Fake
secrets by concatenation. Never delete `cmd/sentinel-vantage/frontend/dist/`.

## 1. Model (`internal/lineup`, store)

### Strength (replaces `Verdict.Copied` as the headline)
```go
type Strength string
const (
  StrengthProof        Strength = "proof"          // a strong mark, or an asserted Perimeter session
  StrengthStrong       Strength = "strong"         // ≥3 comparable screens with pHash distance ≤ 8, or judge claims (expression/mixed, cited on the suspect side) on ≥2 screens + ≥2 comparable screens ≤ 12
  StrengthSupport      Strength = "support"        // some likeness (any comparable screen ≤ 12, a weak mark, a candidate session) but not the above
  StrengthNotEnough    Strength = "not_enough"     // looked, found nothing that points to copying
  StrengthNotLookedFor Strength = "not_looked_for" // nothing could be checked: zero marks searched AND no comparable screen (capture failed / decode-only with no marks)
)
```
`Verdict` gains `Strength Strength`, `Why []string` (≤4 plain sentences, strongest first),
`Next []string` (what would raise the strength: "Put record marks in your data with Tripwire",
"Put Perimeter in front of your app", "Compare their code folder or repo", "Ask the AI judge").
`Copied` = `Strength == proof || Strength == strong` (kept for old callers). `Similarity` stays as a
supporting number with `Parts{Pixel, Structure, Named}`.

### Marks with quality
`Options.Canaries []string` → `Options.Marks []Mark{Value, Kind string; AppID int64}` (kinds from
`internal/tripwire`). Strong kinds: `record`, served record id, `data-row-id`, any multi-token
random-looking value ≥ 8 chars. Weak: plain integers, short words, CSS/config tokens that collide
with common values. A weak hit alone ⇒ at most `support`. `Hit` reports carry `kind`, `strong bool`,
`excerpt` (≤ 200 chars around the match) and `sha256` of the file/body bytes.
Marks searched = every canary of **the app family** (all app rows with the same name ignoring
"source"/case, or same origin). `Report.Searched{Marks int, Strong int, Ledgers []LedgerRef{Path, Lines int, Head, Tail string}}`.

### Sessions count
A session from key order, ≥2 served ids, or a mark ⇒ `proof`. Each session carries the Perimeter
client when the ledger line has it: `Client{ID, IPHash, UALabel, FirstSeen, Records}` (ledger meta;
add fields to `tripwire.SessionMatch` only if missing — `internal/tripwire` edits are allowed for
this). Served-id hits bind to their session (fix `sessionForHit`).

### Comparable predicate (one function, used everywhere)
`func Comparable(s Step) bool { return (s.Status == "ok" || s.Status == "") && s.OriginalShot != "" && s.SuspectShot != "" && s.PHashDistance < 64 }`
Used by strength, summary, HTML pack, notices and returned in JSON as `step.comparable`.
Structure: store `a11yStructural` and `a11yNamed`; data cells/text masked from structural; strength
uses structural.

### Versioning & coverage
`Report.V = 2`, `Report.Inputs{OriginalURL, Browser, StartedAt, FinishedAt}`; per step `At`,
`HTTPStatus`, `BodySHA256`. `Report.Coverage{Fetched []string, Skipped []string, Truncated []string, BlockedOrigins []string, Notes []string}`.
Old reports (no `v`) load untouched and are labelled `legacy: true` in API JSON with Strength
computed **only** from stored hits/sessions (never rescored from similarity) — else `not_enough` if
it had comparable screens, `not_looked_for` otherwise.

### Decode-only mode
`Suspect{URL, Root, Repo, Commit, Path}`. No URL ⇒ no capture: `steps: []`, coverage note "screens
not compared (no address)", Tripwire decode over Root (folder/zip extracted to temp/HAR bodies).
`Repo` set and Root empty ⇒ shallow `git clone --depth 1` into a temp dir (timeout 120 s, size cap
200 MB) then decode. `ErrSuspectNoURL` is removed.

### Judge
Cited node must exist in the suspect's tree (`filterCited`); store `ReplySHA256`.

### Cases (new, store + migration `0031_lineup_cases.sql`)
```sql
lineup_cases(id INTEGER PK, app_id INTEGER NOT NULL, title TEXT, suspect_url TEXT, suspect_root TEXT,
  repo_url TEXT, source TEXT ('manual'|'nightscope'|'perimeter'|'agent'), source_ref TEXT,
  status TEXT ('open'|'notice_ready'|'notice_sent'|'resolved'|'dismissed'), strength TEXT,
  host TEXT, created TEXT, updated TEXT)
lineup_reports + case_id INTEGER (nullable; backfill: one case per distinct (app_id, suspect_url, suspect_root))
lineup_notices(id INTEGER PK, case_id INTEGER, report_id INTEGER, channel TEXT, recipient TEXT,
  subject TEXT, body TEXT, created TEXT, sent_at TEXT)
lineup_profile(id=1, name TEXT, email TEXT, address TEXT, phone TEXT, company TEXT, signature TEXT)
lineup_case_notes(id INTEGER PK, case_id INTEGER, at TEXT, author TEXT ('you'|'agent'|'sentinel'), text TEXT)
```
Store API (exported, `internal/store/lineup_cases.go`): `CreateLineupCase`, `GetLineupCase`,
`ListLineupCases(appID)`, `UpdateLineupCase(id, LineupCasePatch)`, `FindLineupCase(appID, url, root, repo)`,
`SaveLineupNotice`, `ListLineupNotices(caseID)`, `MarkLineupNoticeSent`, `GetLineupProfile`,
`SaveLineupProfile`, `AddLineupCaseNote`, `ListLineupCaseNotes`. `SaveLineupReport` gains `CaseID`
and `Strength`. Identical re-runs (same case, same evidence digest) update the newest report's
`created` instead of adding a row.

## 2. Evidence + notices (`internal/evidence`, new `internal/notice`, `internal/lineup/pack.go`)

### Signed pack
`lineup.Export(rep, opts)` builds on `internal/evidence`: Ed25519 signature + SHA-256 manifest of
every file, ledger chain report, `limitations.md` (from Coverage + strength), per-hit
`excerpts/<n>.txt` with byte hashes, screenshots, `report.html` (plain, printable, strength first,
proof timeline), `witness.json` only if `bundle.Created <= report started` (else limitation "no
contemporaneous authorship snapshot"), and `notices/<channel>.md` for every drafted notice.
`VERIFY.txt` explains how to verify the signature offline. Pack never contains the admin token, raw
IPs (only hashes) or the user's absolute home paths (relativise).

### Host detection
`notice.DetectHost(ctx, rawURL) (Host, error)`: DNS (CNAME/A), response headers and well-known
suffixes → `Host{Provider: vercel|netlify|cloudflare|aws|github_pages|github_repo|fly|render|heroku|unknown, Evidence []string, AbuseContact, Form string}`.
`github.com/<o>/<r>` URL ⇒ `github_repo`. Unknown ⇒ RDAP lookup of the IP's network owner abuse email
(5 s timeout; failure → unknown with the reason).

### Channels & compiler
`notice.Channels()` list: `dmca_generic`, `github_dmca`, `vercel`, `netlify`, `cloudflare`,
`aws`, `host_abuse` (RDAP contact), `apple_app_store`, `google_play`. Each:
`{ID, Name, Where (url/email), Fields []Field{Key, Label, Required}, Notes}` with the market report's
requirements (DMCA §512(c)(3) six elements; Cloudflare forwards and reveals host; AWS plaintext no
attachments; Vercel wants prior contact; GitHub repo/path list). `notice.Compile(ch, Input) (Draft, []Missing)`
where `Input{Profile, Case, Report, OriginalURL, WitnessDigest, Evidence []string}` → `Draft{Channel,
Recipient, Subject, Body (plain text, no markdown tables), Attachments []string}`; `Missing` lists
required profile/case fields that are empty. **Preflight:** strength must be `proof` or `strong`,
else `ErrNotEnough` with `Next`. Every draft ends with "This draft was prepared by Sentinel; it is
not legal advice." Bodies only state what the report proves (marks + where, session, screens) —
never "copied" language beyond the strength.

## 3. Core wiring (`cmd/sentinel-vantage`)

New files `lineup_cases.go`, `lineup_notice.go`, `mcp_lineup.go` (+ tests); edits only in the
lineup/nightscope route block of `core.go`, MCP tool registration line(s), the `L-` case in
`agent_handoff.go`, new `internal/handoff/lineup.go`.

| Route | Behaviour |
|---|---|
| `GET /api/lineup/cases?app=` | `[{id, title, suspect{url,root,repo}, source, status, strength, host, lastReport{id, created, strength, why[0]}, reports:int, notices:int, updated}]` newest first |
| `POST /api/lineup/cases` | `{appId, suspect{url?,root?,repo?}, title?, source?, sourceRef?}` → case (dedup by FindLineupCase) |
| `GET /api/lineup/cases/{id}` | case + `reports:[summary]` + `notices` + `notes` + `marksSearched` preview (`{marks, strong, apps:[names]}`) |
| `PATCH /api/lineup/cases/{id}` | `{status?, title?}` |
| `DELETE /api/lineup/cases/{id}` | deletes case, its reports, shots, notices |
| `POST /api/lineup/run` | body gains `caseId` (or creates/finds the case from appId+suspect); answers the v2 report |
| `GET /api/lineup/report?id=` | v2 JSON (legacy labelled) |
| `GET /api/lineup/marks?app=` | `{marks, strong, apps:[{id,name,count}]}` (family preview for the form) |
| `GET /api/lineup/host?url=` | `notice.DetectHost` result |
| `GET /api/lineup/channels` | channel list |
| `POST /api/lineup/notice` | `{caseId, reportId, channel}` → `{draft, missing}` or 409 `{error, next}`; stores the notice |
| `POST /api/lineup/notice/{id}/sent` | marks sent (case → `notice_sent`) |
| `GET/PUT /api/lineup/profile` | notice profile |
| `GET /api/lineup/export?id=` | signed pack zip (existing route, new content) |
| `POST /api/lineup/cases/{id}/notes` | `{text}` |
| `POST /api/nightscope/open-in-lineup` | now creates/returns a case with `source:"nightscope"`, carries repo URL/commit/path |
| `GET /api/lineup/reports` (old) | kept for compatibility, includes `caseId`, `strength` |

Licence: whatever gate applies to `POST /api/lineup/run` today applies to run, notice and the agent
launch; 402 body `{error, plan, unlock}` in plain words.

### Agent ("Work this case with my agent")
- `POST /api/agent/launch {appId, items:["L-<caseId>"], agent, model?, dryRun?}` → routed to
  `handoff.BuildLineupPrompt(LineupPromptInput{AppID, AppName, CaseID, Suspect, OriginalURL, Strength, Next []string, CaseDir string})`.
- `CaseDir` = `<data>/lineup/cases/<id>/agent/` (created). The agent saves what it fetches there.
- MCP tools (registered for the launched session; read + lineup scope, no code writes):
  `lineup_case {caseId}` (case, latest report, next steps),
  `lineup_compare {caseId, suspectUrl?, suspectDir?, repo?}` (runs Lineup; suspectDir must be inside
  CaseDir or the case's own root; returns strength/why/marks/sessions),
  `lineup_note {caseId, text}` (adds an `agent` note — findings like "pages 13–25 contain your rows",
  "host is Vercel per x-vercel-id"),
  `lineup_host {url}`, `lineup_draft_notice {caseId, channel}` (draft only; never sends; preflight applies).
- Prompt: the agent investigates (crawl deeper pages and the suspect's API with polite rate limits,
  save raw responses/HTML/JS into CaseDir, clone a public repo into CaseDir), then calls
  `lineup_compare` on what it saved, writes notes, identifies the host, drafts the best notice, and
  ends with a short report. It must not contact anyone, submit forms, log in, attack, bypass access
  controls, or claim more than Sentinel's strength. Sentinel alone decides strength and signs packs.
- The case page shows agent notes live (poll 5 s while an agent session is marked running).
- `LineupPromptInput` has `Embedded bool` like the other section builders (`internal/handoff/combined.go`,
  `prompt.go`): when embedded in a combined prompt, the combined header owns the shared rules.
- `GET /api/agent/pending` (`agent_handoff.go` pending*): section `lineup`, one item per open case
  whose strength is `support` or `not_looked_for` (`L-<id>`, title "Investigate <suspect>"), last in
  the order list.

## 4. Screen (`screens/Lineup.tsx` → `components/lineup/*`)

Read `skill://impeccable` (SKILL.md and the references it names for layout/UX writing) and the
visual identity in `docs/superpowers/specs/2026-12-05-sentinel-design.md` before writing UI. Match
the patterns of the recently rebuilt screens (`screens/Monitor.tsx` + `components/perimeter/*`,
`components/agent/*`). No new colours, gradients, emoji, card-in-card nesting, decorative icons,
generic hero text or stat tiles. Plain sentences. Ember only for proof of copying.

Uses the shell's app selection only (delete the ORIGINAL chips).

**Desk (default view)**
1. Header: title, product sentence, licence strip only when gated.
2. **Compare a suspect** (one compact form): Suspect input that accepts a URL, a GitHub repo URL or a
   folder (Browse… via existing folder picker) and says which it understood; line "Looking for N
   marks from <apps> (M strong)" from `/api/lineup/marks`, with a link "Add record marks in
   Tripwire" when strong = 0; disclosure "Also ask the AI judge" with the consent sentence; primary
   button Compare. Progress states while running (capture → marks → judge) with elapsed time.
3. **Cases** list: one row per suspect — strength badge (Proof ember, Strong gold, Support amber,
   Not enough / Not looked for muted), suspect, host, the top "why", status, last checked. Filter:
   Open / All. Empty state explains where cases come from (Nightscope, Perimeter, manual).
   Nightscope new hits: one line "2 new possible copies from Nightscope → Review".

**Case view** (own state; back to desk)
1. Verdict block: strength + one sentence + `Why` bullets + `Next` actions as buttons.
2. **Proof timeline**: Witness snapshot (date) → visitor took data (Perimeter client, records, link
   to Live → Perimeter drawer) → marks in their copy (count) → this comparison.
3. **Marks found**: value (masked middle), kind, strong/weak, where (file/URL), excerpt on expand.
4. **Screens**: side-by-side pairs with a word ("near-identical", "similar", "different", "missing
   on their side", "couldn't capture") — never a raw distance in the main view; details disclosure.
5. **AI judge** (if run): agreed claims with cited areas.
6. **Coverage**: what was and wasn't checked.
7. **Act**: host detected (provider + evidence) · channel picker (recommended first) · Draft notice →
   draft dialog (editable text, missing fields → link to Settings profile, Copy, Open where to send,
   Mark as sent) · Export signed pack · Prove authorship (Witness) · Compare again ·
   **Work this case with my agent** (`AgentLaunch` with `items:["L-<id>"]`), agent notes timeline.
   Below `strong`: the notice button is replaced by "Not enough to send yet" + Next.
8. Case status control (Open / Notice sent / Resolved / Dismissed) and Delete.

Elsewhere: Nightscope hit row "Compare in Lineup" → creates case + runs (repos decode-only).
Perimeter ClientDrawer: "Find their copy" → Lineup desk with case source perimeter, client id in
title. Witness: "Used as proof in N cases" line. Settings: "Notice details" section (profile).
e2e `scripts/e2e-dragnet/ui.mjs`: replace Lineup steps (form, a decode-only case on a fixture
folder with a planted strong mark → Proof, draft notice dialog shows missing profile fields, legacy
report labelled).
