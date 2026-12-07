# 04 — Sentinel MCP, read-only: any agent can connect and read findings and the fix plan

Mark: MUST · Depends: — · Contract: new section (lead)

## Goal and demoable outcome
`sentinel-vantage mcp` speaks MCP over stdio. Registered in Claude Code
(`claude mcp add sentinel -- sentinel-vantage mcp`), an agent can call `status`, `scan`,
`list_findings`, `get_fix_plan`, and read `sentinel://apps` and `sentinel://audit`. Nothing writes
except `scan` (stores a report, as the UI does). Plan format: `sentinel.fixplan/v1`
(plans/lead/09-red-team.md §4), extended additively.

<!-- allow
internal/mcp/server.go
internal/mcp/server_test.go
internal/fixplan/fixplan.go
internal/fixplan/fixplan_test.go
internal/dragnet/fingerprint.go
internal/dragnet/fingerprint_test.go
cmd/sentinel-vantage/mcp.go
cmd/sentinel-vantage/mcp_tools.go
cmd/sentinel-vantage/mcp_test.go
cmd/sentinel-vantage/main.go
WORKFLOW.md
.plans/04-mcp-readonly.md
-->

## Steps (in order)
1. `internal/dragnet/fingerprint.go`: `func Fingerprint(f Finding) string` = first 12 hex chars of
   SHA-256 of `string(f.Category) + "|" + f.Location.File + f.Location.URL + "|" + f.Evidence`.
   Test: stable across a re-scan of the same folder; differs when evidence differs.
2. `internal/mcp/server.go` (no Sentinel imports except `internal/ai` for `Redact`):
   ```go
   type Tool struct { Name, Description string; InputSchema json.RawMessage; Write bool
       Call func(ctx context.Context, args json.RawMessage) (any, error) }
   type Resource struct { URI, Name, MimeType string; Read func(ctx context.Context) (string, error) }
   type ToolError struct{ Code, Message string }   // implements error
   type Server struct { Name, Version, Instructions string; Tools []Tool; Resources []Resource
       MaxCalls, MaxWrites int }                    // 0 → 200 and 20
   func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error
   ```
   Protocol: JSON-RPC 2.0, one message per line (`bufio.Scanner`, 4 MiB buffer), write one line
   per response, mutex around writes. A message without `id` is a notification: never answer it.
   - `initialize` → `{protocolVersion, capabilities:{tools:{listChanged:false},resources:{}},
     serverInfo:{name,version}, instructions}`; `protocolVersion` echoes the client's if it is one
     of `2025-06-18`, `2025-03-26`, `2024-11-05`, else `2025-06-18`.
   - `ping` → `{}`. `tools/list` → `{tools:[{name,description,inputSchema,annotations:{readOnlyHint:!Write,destructiveHint:false,openWorldHint:false}}]}`.
   - `tools/call {name, arguments}`: unknown name → error `-32602`. Count every call; past
     `MaxCalls` → tool error `budget_spent`. For `Write` tools, a call whose arguments contain
     `"dryRun": false` counts as a write; past `MaxWrites` → `budget_spent`.
     Success → `{content:[{type:"text",text:J}], structuredContent:V, isError:false}` where `J` is
     `ai.Redact` applied to the JSON of the value and `V` is `J` unmarshalled (if that fails, omit
     `structuredContent`). `*ToolError` → same shape with `{error:Code,message:Message}`, `isError:true`.
     Any other error → code `internal`.
   - `resources/list` → `{resources:[{uri,name,mimeType}]}`; `resources/read {uri}` →
     `{contents:[{uri,mimeType,text}]}`; unknown uri → `-32602`.
   - Unknown method → `-32601`; unparseable line → `-32700` with `id:null`. Never write to `out`
     anything but responses; logs go to stderr.
3. `internal/mcp/server_test.go`: drive `Serve` with a `strings.Reader` of lines and a
   `bytes.Buffer`: initialize; notification gets no reply; tools/list; a call; unknown tool;
   unknown method; parse error; `MaxCalls:2` → third call `budget_spent`; a tool returning
   `sk-proj-Xa8Kd2Lm9Qp4Rt7Vw1Yz6Nb3` text comes back redacted.
4. `internal/fixplan/fixplan.go` (imports `dragnet` only):
   ```go
   const Schema = "sentinel.fixplan/v1"
   type Plan struct { Schema string `json:"schema"`; AppID int64 `json:"appId"`; Target string `json:"target"`
       GeneratedAt time.Time `json:"generatedAt"`; Items []Item `json:"items"` }
   type Item struct { ItemID, Source string; FindingIDs []string; Fingerprint, Title, Severity, Category,
       Confidence string; Locations []Location; RootCause string; Patch Patch; Verification Verification;
       Risk Risk; Priority int; Status string }          // json tags: camelCase of each name
   type Patch struct { Shape string; Kind string `json:"kind,omitempty"`; Autofix bool; Instructions []string; TouchesFiles []string }
   type Verification struct { Tool string; Expected string }    // Tool always "verify_fix", Expected "closed"
   type Location struct { URL, File string; Line int }          // omitempty on all
   type Risk struct { Level string; BreakingChange bool }
   type RedTeamFinding struct { Fingerprint, Severity, Category, Title, Location, Fix string }
   func FromDragnet(rep dragnet.Report, fixes []dragnet.Fix) []Item
   func FromRedTeam(fs []RedTeamFinding) []Item
   func Build(appID int64, target string, items []Item, maxItems int, now time.Time) Plan
   ```
   - Dragnet item: `ItemID "D-"+dragnet.Fingerprint(f)`, `Source "dragnet"`, `Confidence "confirmed"`,
     `RootCause f.Why`, `Instructions [f.Fix]`, `Autofix` and `Kind`/`TouchesFiles` from the fix with
     `FindingID == f.ID` (none → false). Shape by category: secret→`move_secret_server_side`,
     sourcemap→`disable_sourcemaps`, debug_artifact→`strip_debug`, logic_in_client and
     prompt_leak→`move_logic_server_side`, endpoint_map→`wire_gateway`.
   - Red Team item: `ItemID "R-"+fingerprint[:12]`, `Source "redteam"`, shape `config_change` for
     headers|cookies|cors|tls|methods, `add_authz_check` for authz, `parameterize_query` for
     injection, `encode_output` for stored_xss, else `refactor`; `Instructions [Fix]` or `[Title]`.
   - Risk: the change risk is not measured, so every item gets `Level:"unknown"`,
     `BreakingChange:false` (do not invent).
   - `Build`: order by severity (critical→low), autofix first, then ItemID; `maxItems` 0→10, cap 25;
     `Priority` = index+1; `Status "open"`.
5. `cmd/sentinel-vantage/mcp.go`: `func runMCPCLI(args []string) int`. Flags: `--write DIR`
   (repeatable, stored now, used in S05). `log.SetOutput(os.Stderr)`. Open `store.DefaultPath()`.
   `h := coreHandler(st, events.NewBus(), emptyFS{})` where `type emptyFS struct{}` returns
   `fs.ErrNotExist` from `Open`. Build tools (step 6), `Server{Name:"sentinel", Version: version}` (the
   const in core.go), `Serve(ctx, os.Stdin, os.Stdout)`. `main.go`: dispatch `os.Args[1]=="mcp"`
   next to the other CLIs.
6. `cmd/sentinel-vantage/mcp_tools.go`: `type mcpEnv struct{ st *store.Store; h http.Handler; writeRoots []string }`,
   `func (e *mcpEnv) call(ctx, method, path string, body any, out any) (int, error)` (httptest
   recorder, `Host: 127.0.0.1:7710`, JSON in/out), and `func (e *mcpEnv) tools() []mcp.Tool`:
   - `status {appId?}`: `st.ListApps`; posture via `GET /api/posture` (or `/api/posture/{id}`).
   - `scan {appId, live?}`: `POST /api/dragnet/scan {appId, ai:false, consent:false}`; if `live`
     and app has a URL: `POST /api/vantage/run {appId}` then poll `GET /api/vantage/run?id=` every
     1 s, max 300 s. Returns `{dragnet:{score,findings:n}, redteam?:{runId,score,findings:n}}`.
   - `list_findings {appId, source?:"all|dragnet|redteam", minSeverity?}`: Dragnet from
     `st.LoadReport`, Red Team from `st.ListVantageFindings(ctx, appID, "open")`; each row
     `{key, source, severity, category, title, location, autofix}` (key = the item id format).
   - `get_fix_plan {appId, maxItems?}`: Dragnet: `LoadReport` + (`app.Root != ""` and
     `rep.Kind=="folder"` → `dragnet.Suggest(app.Root, rep)`); Red Team: open findings →
     `RedTeamFinding` (Fix text: empty is fine). `fixplan.Build`.
   Unknown app → `ToolError{"not_found", "no app with id N"}`. Input schemas: JSON Schema objects
   with `additionalProperties:false`, `appId` integer.
   Resources: `sentinel://apps` (JSON of `ListApps`), `sentinel://audit` (last 50 lines of the
   audit file if it exists, else ""; path `$SENTINEL_MCP_AUDIT` or
   `~/.local/share/sentinel/mcp-audit.jsonl`).
7. `cmd/sentinel-vantage/mcp_test.go`: `store.Open(":memory:")`; app with `Root` = a temp dir
   holding `src/config.ts` (`export const OPENAI_API_KEY = "sk-proj-` + 24 letters + `"`) and
   `vite.config.ts` with `build: { sourcemap: true }`; run the tools through `mcp.Server.Serve`
   (lines in, lines out): scan → ≥2 findings; get_fix_plan → schema `sentinel.fixplan/v1`, ≥1
   item with `autofix:true`, priorities 1..n; no response text contains the raw key.
   `t.Logf("MEASURE: mcp fix plan on fixture: %d items, %d autofix", n, a)`.
8. WORKFLOW.md: append a new block after the Vantage block: "Sentinel MCP (stdio)" listing the
   four tools, two resources, the item id formats (`D-<12hex>`, `R-<12hex>`), the shape enum
   additions, and "read-only in this version; writes arrive with apply_fix".

## Contracts touched
New MCP section; fixplan/v1 shape enum gains `move_secret_server_side`, `move_logic_server_side`,
`disable_sourcemaps`, `strip_debug`, `wire_gateway`. No existing route changes.

## Acceptance / verify
```bash
go test -count=1 -v ./internal/mcp ./internal/fixplan
go test -count=1 -v -run 'MCP|Fingerprint' ./cmd/sentinel-vantage ./internal/dragnet
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | SENTINEL_DB=$(mktemp -d)/t.db go run ./cmd/sentinel-vantage mcp | grep -c '"get_fix_plan"'
```
(`SENTINEL_DB` is the store path `store.DefaultPath` reads.)

## Non-goals
No write tools (S05), no HTTP transport, no new Go module, no UI, no change to `core.go` routes.

## Anti-goal checks
`scan` never sets `ai:true` (no source leaves the machine). No vault value is reachable. Tests use
temp dirs, never `demo/`.

## Reviewer checklist
- stdout carries only JSON-RPC lines; notifications unanswered; ids echoed exactly.
- Redaction applied to every tool output; budget counters enforced.
- `fixplan` invents nothing: risk is "unknown", instructions are the finding's own text.
- Item ids stable across two scans of the same tree.
- `coreHandler` reused, not duplicated; `core.go` untouched.

## Notes
- Built as specified; `configFindings` is the only unused piece found (below).
- Surprise: `configFindings` in `internal/dragnet/scan.go` has no caller, so a config-only
  `sourcemap: true` is never flagged. Outside this slice's allow-list, so not changed. The
  fixture uses a built bundle with a `sourceMappingURL` instead.
- Surprise: every scan route call starts a Witness auto-snapshot goroutine (external timestamp
  services), as the UI does. An MCP session that ends right after `scan` abandons it; in tests it
  can log "database is closed".
- `RedTeamFinding` has no ID or Confidence field, so Red Team items carry empty `findingIds` and
  `confidence`, and use the finding's title as `rootCause`.
- Dragnet findings have no title, so an item title is the category label plus location
  (`fixplan.DragnetTitle`).
- `structuredContent` is set only when the output is a JSON object (MCP requires an object);
  arrays appear in the text copy only.
- Resource reads are redacted too, not only tool output.
- A `tools/call` naming an unknown tool is a protocol error and is not counted against the budget.
- `coreHandler` is reused with `emptyFS`; `core.go` is untouched.
- Pre-existing: `TestVerifyClosesWhatTheFixRemoved` still fails; not related to this slice.
