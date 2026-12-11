# L10 — MCP: let the operator's own agent fix what the red team found

Branch: `lead/mcp` · Later task, not started · Depends on `plans/lead/09-red-team.md` §4

The red team produces a fix plan. That plan is worth nothing if the developer has to retype it into
their editor. This task exposes the plan as MCP tools so the developer's own coding agent — Claude
Code, Cursor, Codex, whatever they already use — can read a finding, apply the patch, and ask the
red team to re-test.

## 1. The contract it serves

`sentinel.fixplan/v1`, from `plans/lead/09-red-team.md` §4. Every item carries: the finding, the
CWE/OWASP class, the location (URL/param, or file/symbol/line when the source was given), the
evidence delta and a replay, the root cause, a `patch.shape` from a closed enum, ordered
instructions, the files it touches, the risk, and a verification command.

That schema exists so this task can be thin. The agent does not need Sentinel to understand Go; it
needs a precise, honest work order.

## 2. Transport and where it lives

- **stdio**, launched as `sentinel-vantage mcp`, because that is what every client supports and it
  needs no port, no auth, and no daemon. The binary is already on the operator's machine.
- A second option, **HTTP on loopback** (`127.0.0.1:7712/mcp`), for a client that prefers it. Off by
  default: a network surface that can start a scan should not exist unless asked for.
- The server talks to the local store, not to the core: it needs runs, findings, evidence and the fix
  plan, all of which are rows. No new service, no duplicated state.

## 3. Tools

| Tool | Input (required in **bold**) | What it does | Annotations |
|---|---|---|---|
| `list_runs` | `target?`, `limit?` | recent runs with score and finding count | read-only |
| `get_report` | **`runId`**, `format?` (json/markdown/sarif) | the report, as the screen shows it | read-only |
| `list_findings` | **`runId`**, `minSeverity?`, `confidence?`, `status?`, `cursor?` | paginated; only `proven` by default | read-only |
| `get_fix_plan` | **`runId`**, `findingIds?`, `maxItems?` | the fix plan, priority-ordered | read-only |
| `get_finding_evidence` | **`findingId`**, `includeRaw?` | the differential and the replay, secrets redacted | read-only |
| `update_fix_status` | **`findingId`**, **`status`**, `note?` | in_progress / fixed / wont_fix | not read-only, not destructive |
| `retest_finding` | **`findingId`**, `budget?` | re-runs the replay and answers closed/still_open | sends traffic; the host confirms |

Two rules that make this safe:
- `retest_finding` is the only tool that sends a request, and it only ever re-sends a request the run
  already made, to the same target, under the same scope guard and ownership proof.
- No tool can create a finding, change a severity, or start a scan on a target that was not already
  in the store. A coding agent gets exactly the authority to *fix*, and none to *find*.

## 4. What the developer's agent actually does

```
1. get_fix_plan(runId)                    → items, priority 1 first
2. get_finding_evidence(findingId)        → the delta and the replay, to understand it
3. read the file at the location          → their own tools
4. apply the patch, following instructions
5. run verification.commands              → their own tools
6. update_fix_status(findingId, "fixed")
7. retest_finding(findingId)              → Sentinel proves it, and the row closes
```

Step 7 is the reason this exists: the loop closes with evidence, not with a claim. The finding
lifecycle (`open → fixed`) and the verdict field are already in the store, so the UI updates itself.

## 5. What must be true before building it

- The fix plan has every field (task 09, step 10).
- `retest_finding` reuses the Verifier from task 09, so "closed" means what it means everywhere else.
- Redaction is applied at the boundary: a replay command may carry a cookie, so the tool returns it
  with the credential replaced unless the client asked for raw, and the raw path is logged.

## 6. Not doing

- No tool that installs a dependency, edits a file, or runs a command: the client's own agent does
  that, with the client's own permissions and the developer watching.
- No remote mode, no multi-user, no hosted registry. One machine, one operator.
- No "auto-fix everything" tool. The plan is ordered for a reason; a bulk apply is how a developer
  ships a regression.
