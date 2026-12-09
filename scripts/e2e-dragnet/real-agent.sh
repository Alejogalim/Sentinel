#!/usr/bin/env bash
# Opt-in end-to-end run with a REAL coding agent (Claude Code, headless). It costs money
# (capped by REAL_AGENT_BUDGET, default 3 USD) and needs `claude` signed in. Not part of run.sh.
#
#   bash scripts/e2e-dragnet/real-agent.sh [--keep]
#
# Flow, all against a throwaway git copy of demo/studyforge (HEAD) and an isolated core:
#   scan -> Fix N automatically (apply-all) -> Fix with agent (the product's own launch route, the
#   product's own prompt and MCP config; only the terminal is swapped for a headless runner) ->
#   the agent edits and calls verify_fix -> report, rotations, audit log -> value-survival grep ->
#   mark rotated -> final state. Prints a PASS/FAIL line per check; exit 0 only when all pass.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
KEEP=0; [ "${1:-}" = "--keep" ] && KEEP=1
MODEL=${REAL_AGENT_MODEL:-haiku}
BUDGET=${REAL_AGENT_BUDGET:-3}
TMP=$(mktemp -d /tmp/sentinel-real-agent.XXXXXX)
PIDS=()
FAILS=0
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  pkill -f -- "$TMP/" 2>/dev/null
  if [ "$KEEP" = 1 ]; then echo "kept: $TMP"; else rm -rf "$TMP"; fi
}
trap cleanup EXIT
check() { if [ "$2" = 1 ]; then echo "PASS  $1  ${3:-}"; else echo "FAIL  $1  ${3:-}"; FAILS=$((FAILS+1)); fi; }
for dep in go node git curl jq claude; do command -v "$dep" >/dev/null || { echo "missing $dep"; exit 2; }; done

# Fixture: HEAD copy of studyforge, a real git repo, with its node_modules for the build check.
FX="$TMP/studyforge"
mkdir -p "$FX" && (cd "$ROOT" && git archive HEAD demo/studyforge | tar -x -C "$TMP") && mv "$TMP/demo/studyforge/"* "$TMP/demo/studyforge/".[!.]* "$FX/" 2>/dev/null
cp -r "$ROOT/demo/studyforge/node_modules" "$FX/node_modules"
(cd "$FX" && git init -q && git config user.email t@t && git config user.name t && git add -A -- . ':!node_modules' && git commit -qm fixture)
printf 'node_modules\ndist\n' >> "$FX/.gitignore"; (cd "$FX" && git add .gitignore && git commit -qm ignore)

# Headless "terminal": the product runs `$SENTINEL_TERMINAL bash run.sh`; this turns that claude command
# into a non-interactive one with the same prompt and the same MCP config, and logs its stream.
cat >"$TMP/headless-term" <<'EOF'
#!/usr/bin/env bash
script="${@: -1}"
dir=$(dirname "$script")
patched="$dir/run-headless.sh"
ALLOW='mcp__sentinel,Bash(npm run build:*),Bash(npx:*),Bash(node:*),Bash(ls:*),Bash(cat:*),Bash(grep:*),Bash(sed:*),Bash(mkdir:*),Bash(mv:*),Bash(rm:*),Bash(git status:*),Bash(git diff:*),Bash(git log:*),Bash(git checkout:*),Bash(git switch:*),Bash(git branch:*),Bash(git add:*),Bash(git commit:*)'
sed -e "s|^exec claude |exec claude -p --output-format stream-json --verbose --max-budget-usd $REAL_AGENT_BUDGET |" \
    -e "/^exec claude/ s|\$| --permission-mode acceptEdits --allowedTools \"$ALLOW\"|" "$script" >"$patched"
echo "$patched" >"$REAL_AGENT_TMP/launched"
( bash "$patched" >"$REAL_AGENT_TMP/agent.stream" 2>"$REAL_AGENT_TMP/agent.err"; echo $? >"$REAL_AGENT_TMP/agent.done" ) &
EOF
chmod +x "$TMP/headless-term"

PORT=$(node -e 'const s=require("node:net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')
(cd "$ROOT" && go build -o "$TMP/sv" ./cmd/sentinel-vantage) || { echo "core build failed"; exit 2; }
export REAL_AGENT_TMP="$TMP" REAL_AGENT_BUDGET="$BUDGET"
env SENTINEL_CORE_ADDR="127.0.0.1:$PORT" SENTINEL_DB="$TMP/db.sqlite" SENTINEL_VAULT_DIR="$TMP/vault" \
  SENTINEL_MCP_AUDIT="$TMP/mcp-audit.log" SENTINEL_TERMINAL="$TMP/headless-term" \
  "$TMP/sv" core >"$TMP/core.log" 2>&1 &
PIDS+=($!)
CORE="http://127.0.0.1:$PORT"
for _ in $(seq 100); do curl -sf "$CORE/api/health" >/dev/null && break; sleep 0.1; done
api() { curl -s -X "$1" "$CORE$2" ${3:+-H 'content-type: application/json' -d "$3"}; }

APP=$(api POST /api/apps "{\"name\":\"StudyForge real\",\"kind\":\"desktop\",\"root\":\"$FX\"}" | jq -r .id)
check "app registered" $([ "$APP" -ge 1 ] 2>/dev/null && echo 1 || echo 0) "id=$APP"
SCAN=$(api POST /api/dragnet/scan "{\"appId\":$APP,\"ai\":false,\"consent\":false}")
E0=$(echo "$SCAN" | jq -r .exposure); N0=$(echo "$SCAN" | jq '.findings|length')
echo "scan: exposure=$E0 findings=$N0 autofix=$(echo "$SCAN" | jq '[.findings[]|select(.autofix)]|length')"
check "scan finds the planted leaks" $([ "$N0" -ge 6 ] && echo 1 || echo 0) "n=$N0"

AA=$(api POST /api/dragnet/fix/apply-all "{\"appId\":$APP}")
echo "apply-all: $(echo "$AA" | jq -c '{applied: (.applied|length? // .applied), mode, skipped: (.skipped|length? // .skipped), error}')"
R1=$(api GET "/api/dragnet/report?appId=$APP"); E1=$(echo "$R1" | jq -r .exposure); N1=$(echo "$R1" | jq '.findings|length')
echo "after apply-all: exposure=$E1 findings=$N1 ($(echo "$R1" | jq -r '[.findings[]|.category]|join(",")'))"
check "automatic fixes lowered exposure" $([ "$E1" -lt "$E0" ] && echo 1 || echo 0) "$E0 -> $E1"

# The agent works from the fix branch the product created.
BR=$(cd "$FX" && git rev-parse --abbrev-ref HEAD); echo "branch: $BR"

ITEMS=$(echo "$R1" | jq -c '[.findings[] | select(.accepted != true and .fp != null and .fp != "") | "D-" + .fp]')
LAUNCH=$(api POST /api/agent/launch "{\"appId\":$APP,\"items\":$ITEMS,\"agent\":\"claude\",\"model\":\"$MODEL\"}")
echo "launch: $(echo "$LAUNCH" | jq -c .)"
check "launch route started the agent" $([ "$(echo "$LAUNCH" | jq -r .launched)" = true ] && echo 1 || echo 0)

echo "waiting for the agent (max 12 min)..."
for _ in $(seq 720); do [ -f "$TMP/agent.done" ] && break; sleep 1; done
CODE=$(cat "$TMP/agent.done" 2>/dev/null || echo timeout)
check "agent exited cleanly" $([ "$CODE" = 0 ] && echo 1 || echo 0) "exit=$CODE"
[ -s "$TMP/agent.err" ] && { echo "--- agent stderr"; head -c 1500 "$TMP/agent.err"; }

echo "--- tools the agent called"
jq -r 'select(.type=="assistant") | .message.content[]? | select(.type=="tool_use") | .name + " " + ((.input|tostring)|.[0:110])' "$TMP/agent.stream" 2>/dev/null | head -60
echo "--- agent final message"
jq -r 'select(.type=="result") | (.result // "")[0:1800], ("cost_usd=" + ((.total_cost_usd // 0)|tostring) + " turns=" + ((.num_turns // 0)|tostring))' "$TMP/agent.stream" 2>/dev/null

TOOLS=$(jq -r 'select(.type=="assistant") | .message.content[]? | select(.type=="tool_use") | .name' "$TMP/agent.stream" 2>/dev/null)
check "agent called verify_fix" $(echo "$TOOLS" | grep -q 'verify_fix' && echo 1 || echo 0)
check "agent did not call dismiss_finding on a secret/sourcemap" $(grep -q '"ok":false' "$TMP/mcp-audit.log" 2>/dev/null && grep -q 'dismiss_finding' "$TMP/mcp-audit.log" && echo 0 || echo 1)

echo "--- mcp audit"; cut -c1-200 "$TMP/mcp-audit.log" 2>/dev/null | tail -25

SC2=$(api POST /api/dragnet/scan "{\"appId\":$APP,\"ai\":false,\"consent\":false}")
E2=$(echo "$SC2" | jq -r .exposure); S2=$(echo "$SC2" | jq -r .structural)
echo "final scan: exposure=$E2 structural=$S2 findings:"; echo "$SC2" | jq -r '.findings[]|"  \(.severity) \(.category) \(.rule // "-") \(.location.file // .location.url):\(.location.line)"'
check "exposure fell further after the agent" $([ "$E2" -lt "$E1" ] && echo 1 || echo 0) "$E1 -> $E2"

# Value-survival oracle: independent of Dragnet's rules.
SURV=$(cd "$FX" && grep -rIl --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=dist -e 'studyforge-demo-key' . | grep -v '^./server/' | tr '\n' ' ')
check "planted key is gone from client-shipped files" $([ -z "$SURV" ] && echo 1 || echo 0) "still in: ${SURV:-none}"

ROT=$(api GET "/api/dragnet/rotations?appId=$APP"); echo "rotations: $(echo "$ROT" | jq -c '[.pending[]|{rule,file,fixedAt}]')"
FP=$(echo "$ROT" | jq -r '.pending[0].fingerprint // empty')
if [ -n "$FP" ]; then
  check "fixed secret waits for rotation" 1 "fingerprint=$FP"
  api POST /api/dragnet/rotated "{\"appId\":$APP,\"fingerprint\":\"$FP\"}" >/dev/null
  AFTER=$(api GET "/api/dragnet/rotations?appId=$APP" | jq '.pending|length')
  check "marking it rotated clears it" $([ "$AFTER" = 0 ] && echo 1 || echo 0) "pending=$AFTER"
else
  check "fixed secret waits for rotation" 0 "no pending rotation was recorded"
fi
echo "--- git log of the fixture"; (cd "$FX" && git log --oneline | head -8; git status --short | head)
[ "$KEEP" = 1 ] && echo "stream: $TMP/agent.stream"
echo "== failures: $FAILS"; [ "$FAILS" = 0 ]
