#!/usr/bin/env bash
# End-to-end suite for Apps + Dragnet. Drives the real sentinel-vantage core on an ephemeral port with
# isolated state, real git fixtures, local fixture web servers, headless Chromium for the UI, a fake
# terminal and a fake `claude` that talks to the real MCP server.
#
#   bash scripts/e2e-dragnet/run.sh [--api-only | --ui-only] [--keep]
#
# Two passes, each with fresh state: "api" (api.mjs) and "ui" (ui.mjs). Exit 0 only when every pass that
# ran passes. Nothing touches ~/.local/share/sentinel, the running stack, or demo/: all state lives in one
# mktemp dir, removed on exit unless --keep.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
PW="$ROOT/demo/attacker/node_modules/playwright-core"

RUN_API=1
RUN_UI=1
KEEP=0
for arg in "$@"; do
  case $arg in
    --api-only) RUN_UI=0 ;;
    --ui-only) RUN_API=0 ;;
    --keep) KEEP=1 ;;
    -h | --help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "run.sh: unknown option $arg" >&2; exit 2 ;;
  esac
done

for dep in go node git curl jq; do
  command -v "$dep" >/dev/null 2>&1 || { echo "run.sh: missing $dep on PATH" >&2; exit 2; }
done

CHROMIUM=${SENTINEL_CHROMIUM:-}
if [ -z "$CHROMIUM" ]; then
  for c in chromium chromium-browser google-chrome; do
    if command -v "$c" >/dev/null 2>&1; then CHROMIUM=$(command -v "$c"); break; fi
  done
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/sentinel-dragnet-e2e.XXXXXX")
PIDS=()

stop_pid() {
  local p=$1
  kill -0 "$p" 2>/dev/null || return 0
  kill "$p" 2>/dev/null
  for _ in $(seq 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  kill -9 "$p" 2>/dev/null
  wait "$p" 2>/dev/null
  return 0
}

stop_all() {
  for p in "${PIDS[@]}"; do stop_pid "$p"; done
  PIDS=()
}

cleanup() {
  stop_all
  # Detached agents started by the fake terminal live under $TMP too.
  pkill -f -- "$TMP/" 2>/dev/null
  if [ "$KEEP" = 1 ]; then
    echo "artifacts kept: $TMP"
  else
    rm -rf "$TMP"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

free_port() {
  node -e 'const s = require("node:net").createServer(); s.listen(0, "127.0.0.1", () => { console.log(s.address().port); s.close() })'
}

# wait_json FILE: until FILE holds complete JSON (servers.mjs prints it once listening).
wait_json() {
  for _ in $(seq 100); do jq -e . "$1" >/dev/null 2>&1 && return 0; sleep 0.1; done
  return 1
}

# wait_health URL PID: the core answers /api/health before PID exits.
wait_health() {
  for _ in $(seq 300); do
    curl -fsS "$1/api/health" >/dev/null 2>&1 && return 0
    kill -0 "$2" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

# setup_bin: the shim directory shared by both passes. claude is bin/claude with agent-sim.mjs wired in.
setup_bin() {
  mkdir -p "$TMP/bin"
  sed "s#@AGENT_SIM@#$HERE/agent-sim.mjs#" "$HERE/bin/claude" > "$TMP/bin/claude"
  chmod +x "$TMP/bin/claude"
  cat > "$TMP/bin/faketerm" <<'EOF'
#!/usr/bin/env bash
# Fake terminal: logs its command line to $E2E_TERMLOG, then runs it detached in the background.
printf '%s\n' "$*" >> "$E2E_TERMLOG"
nohup "$@" >> "$E2E_TERMLOG.out" 2>&1 < /dev/null &
EOF
  chmod +x "$TMP/bin/faketerm"
}

build_core() {
  (cd "$ROOT" && go build -o "$TMP/sv" ./cmd/sentinel-vantage) >"$1/build-core.log" 2>&1
}

build_ui() {
  local fe="$ROOT/cmd/sentinel-vantage/frontend"
  [ -d "$fe/node_modules" ] || { echo "no $fe/node_modules: run npm install there first" >"$1/build-ui.log"; return 1; }
  (cd "$fe" && VITE_SENTINEL_API= npx vite build --outDir "$TMP/ui" --emptyOutDir) >"$1/build-ui.log" 2>&1
}

ui_preflight() {
  [ -n "$CHROMIUM" ] && [ -x "$CHROMIUM" ] || { echo "FAIL ui: no chromium found (set SENTINEL_CHROMIUM)"; return 1; }
  [ -f "$PW/package.json" ] || { echo "FAIL ui: playwright-core missing at $PW (cd demo/attacker && npm install)"; return 1; }
}

# run_pass NAME ENTRY: fresh state, build, fixtures, servers, core, then the pass script. Returns its exit code.
run_pass() {
  local name=$1 entry=$2 P="$TMP/$1" rc
  echo "== pass $name =="
  mkdir -p "$P/home" "$P/cache" "$P/vault" "$P/artifacts"

  build_core "$P" || { echo "FAIL: core build, see $P/build-core.log"; return 1; }
  build_ui "$P" || { echo "FAIL: UI build, see $P/build-ui.log"; return 1; }

  node "$HERE/fixtures.mjs" "$P/fixtures" >"$P/fixtures.json" || { echo "FAIL: fixtures"; return 1; }

  node "$HERE/servers.mjs" >"$P/sites.json" 2>"$P/servers.log" &
  PIDS+=($!)
  wait_json "$P/sites.json" || { echo "FAIL: fixture servers did not start, see $P/servers.log"; stop_all; return 1; }

  local port
  port=$(free_port)
  local -a core_env=(
    SENTINEL_CORE_ADDR="127.0.0.1:$port"
    SENTINEL_DB="$P/db.sqlite"
    SENTINEL_VAULT_DIR="$P/vault"
    SENTINEL_UI_DIR="$TMP/ui"
    SENTINEL_MCP_AUDIT="$P/mcp-audit.log"
    SENTINEL_TERMINAL="$TMP/bin/faketerm"
    XDG_CACHE_HOME="$P/cache"
    HOME="$P/home"
    PATH="$TMP/bin:$PATH"
    E2E_TERMLOG="$P/term.log"
    E2E_AGENT_ARGV="$P/agent-argv.log"
    E2E_SV="$TMP/sv"
    GIT_AUTHOR_NAME=e2e GIT_AUTHOR_EMAIL=e2e@example.invalid
    GIT_COMMITTER_NAME=e2e GIT_COMMITTER_EMAIL=e2e@example.invalid
    GIT_CONFIG_GLOBAL=/dev/null
  )
  [ -n "${E2E_AGENT_MODE:-}" ] && core_env+=(E2E_AGENT_MODE="$E2E_AGENT_MODE")

  env "${core_env[@]}" "$TMP/sv" core >"$P/core.log" 2>&1 &
  local core_pid=$!
  PIDS+=("$core_pid")
  if ! wait_health "http://127.0.0.1:$port" "$core_pid"; then
    echo "FAIL: core did not answer /api/health, see $P/core.log"
    stop_all
    return 1
  fi

  local env_json
  env_json=$(printf '%s\n' "${core_env[@]}" | jq -Rn '[inputs | capture("^(?<k>[^=]+)=(?<v>.*)$") | {(.k): .v}] | add')
  local ctx
  ctx=$(jq -n \
    --arg core "http://127.0.0.1:$port" \
    --arg sv "$TMP/sv" \
    --argjson env "$env_json" \
    --argjson fixtures "$(cat "$P/fixtures.json")" \
    --argjson sites "$(cat "$P/sites.json")" \
    --arg artifacts "$P/artifacts" \
    --arg chromium "$CHROMIUM" \
    --arg agentArgv "$P/agent-argv.log" \
    --arg termLog "$P/term.log" \
    --arg playwright "$PW" \
    '{core: $core, sv: $sv, env: $env, fixtures: $fixtures, sites: $sites, artifacts: $artifacts,
      chromium: $chromium, agentArgv: $agentArgv, termLog: $termLog, playwright: $playwright}') || { stop_all; return 1; }

  if [ -f "$HERE/$entry" ]; then
    E2E_CTX="$ctx" node "$HERE/$entry"
    rc=$?
  elif [ "$entry" = api.mjs ]; then
    # Only until api.mjs exists: the core answers its health route and nothing more.
    E2E_CTX="$ctx" node --input-type=module -e '
      const c = JSON.parse(process.env.E2E_CTX)
      const r = await fetch(c.core + "/api/health")
      console.log("GET /api/health", r.status, (await r.text()).trim())
      process.exit(r.ok ? 0 : 1)'
    rc=$?
  else
    echo "FAIL: $entry missing"
    rc=1
  fi

  stop_all
  echo "pass $name exit $rc (logs: $P)"
  return $rc
}

main() {
  setup_bin
  local api=SKIP ui=SKIP
  if [ "$RUN_API" = 1 ]; then
    if run_pass api api.mjs; then api=PASS; else api=FAIL; fi
  fi
  if [ "$RUN_UI" = 1 ]; then
    if ui_preflight && run_pass ui ui.mjs; then ui=PASS; else ui=FAIL; fi
  fi
  echo
  echo "== summary: api=$api ui=$ui =="
  [ "$api" != FAIL ] && [ "$ui" != FAIL ]
}

main
exit $?
