#!/usr/bin/env bash
# End-to-end demo of the Sentinel MCP server on copies of two demo apps. Each scan also
# starts a background Witness snapshot that asks FreeTSA and Rekor for proofs; the demo does
# not wait for it.
# It only reads demo/ (copies with tar), works in a mktemp directory, and needs go,
# git and tar. jq is used when present; SENTINEL_DEMO_NO_JQ=1 forces the grep/sed path.
# Perimeter is pinned to an address nothing listens on, so the run is offline and
# measure reports "perimeter: not running" instead of whatever runs on this machine.
# A move_to_server item is previewed, not applied: its call sites change by hand.
# Exit status is 1 when an autofix item (other than move_to_server) is not verified closed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
WORK="$TMP/work"
FAIL=0

for tool in go git tar; do
  command -v "$tool" >/dev/null || { echo "mcp-demo: needs $tool on PATH" >&2; exit 2; }
done
HAVE_JQ=0
if command -v jq >/dev/null && [[ -z "${SENTINEL_DEMO_NO_JQ:-}" ]]; then HAVE_JQ=1; fi

cleanup() {
  if [[ -n "${SV_PID:-}" ]]; then
    exec {SV[1]}>&- 2>/dev/null || true
    wait "$SV_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

# Every git identity and config here is generic: nothing from the developer's machine.
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME=sentinel-demo GIT_AUTHOR_EMAIL=demo@example.invalid
export GIT_COMMITTER_NAME=sentinel-demo GIT_COMMITTER_EMAIL=demo@example.invalid
export SENTINEL_DB="$TMP/sentinel.db" SENTINEL_MCP_AUDIT="$TMP/audit.jsonl"
export SENTINEL_PERIMETER_ADMIN="http://127.0.0.1:9"

echo "== build"
(cd "$ROOT" && go build -o "$TMP/sv" ./cmd/sentinel-vantage)

# From here on the run has a home of its own, so the server's default data (the Maze and
# Vouch keys, the audit file, Witness state) lands under $TMP, not the developer's home.
# go build above is the only go command, so it is the last one that needs the real caches.
mkdir -p "$TMP/home/.local/share" "$TMP/home/.config"
export HOME="$TMP/home" XDG_DATA_HOME="$TMP/home/.local/share" XDG_CONFIG_HOME="$TMP/home/.config"

# copy_app SRC DST: a fresh git repo with the demo's source, minus installs and builds.
copy_app() {
  mkdir -p "$2"
  tar -C "$1" --exclude=node_modules --exclude=dist -cf - . | tar -C "$2" -xf -
  git -C "$2" init -q
  git -C "$2" add -A
  git -C "$2" -c user.name=sentinel-demo -c user.email=demo@example.invalid commit -qm "demo copy"
}
mkdir -p "$WORK"
copy_app "$ROOT/demo/studyforge" "$WORK/studyforge"
copy_app "$ROOT/demo/tradequote/web" "$WORK/tradequote-web"

coproc SV { "$TMP/sv" mcp --write "$WORK"; }

# ---- JSON-RPC helpers. REPLY is the raw line, SC the structuredContent object. ----
ID=0
REPLY=""
SC=""

request() { # method params
  ID=$((ID + 1))
  printf '{"jsonrpc":"2.0","id":%d,"method":"%s","params":%s}\n' "$ID" "$1" "$2" >&"${SV[1]}"
  IFS= read -r -u "${SV[0]}" REPLY || { echo "mcp-demo: the server closed its output" >&2; exit 1; }
}

sc() {
  if (( HAVE_JQ )); then jq -c '.result.structuredContent' <<<"$REPLY"
  else sed -n 's/.*"structuredContent"://p' <<<"$REPLY" | sed 's/}}$//'
  fi
}

is_error() {
  if (( HAVE_JQ )); then [[ "$(jq -r '.result.isError' <<<"$REPLY")" == true ]]
  else grep -q '"isError":true' <<<"$REPLY"
  fi
}

call() { # tool args: sets REPLY and SC; returns 1 when the tool answered an error
  request tools/call "{\"name\":\"$1\",\"arguments\":$2}"
  SC="$(sc)"
  ! is_error
}

# scget KEY: the first value of KEY in SC, at any depth. Strings come back unquoted.
scget() {
  if (( HAVE_JQ )); then jq -r --arg k "$1" 'first(.. | objects | select(has($k)) | .[$k])' <<<"$SC"
  else grep -o "\"$1\":[^,}]*" <<<"$SC" | head -1 | sed -e 's/^"[^"]*"://' -e 's/^"//' -e 's/"$//' || true
  fi
}

# must TOOL ARGS: a call that has to succeed; a tool error ends the demo.
must() {
  if ! call "$1" "$2"; then
    echo "mcp-demo: $1 failed: $(scget error): $(scget message)" >&2
    exit 1
  fi
}

# split_items: one line per plan item, so a line can be matched on its own fields.
# The server re-marshals structuredContent with keys sorted, so every item opens
# with "category" (its first key in that order) and never with "itemId".
split_items() {
  sed 's/},{"category":/\n{"category":/g'
}

autofix_ids() { # reads SC on stdin's behalf: prints the itemId of each autofix item
  if (( HAVE_JQ )); then jq -r '.items[] | select(.patch.autofix) | .itemId' <<<"$SC"
  else split_items <<<"$SC" | grep '"autofix":true' | grep -o '"itemId":"[^"]*"' | cut -d'"' -f4 || true
  fi
}

item_of_kind() { # kind: the itemId whose patch kind is the argument
  if (( HAVE_JQ )); then jq -r --arg k "$1" '.items[] | select(.patch.kind == $k) | .itemId' <<<"$SC" | head -1
  else split_items <<<"$SC" | grep "\"kind\":\"$1\"" | grep -o '"itemId":"[^"]*"' | head -1 | cut -d'"' -f4 || true
  fi
}

followups() {
  if (( HAVE_JQ )); then jq -r '.followups[]?' <<<"$SC"
  else grep -o '"followups":\[[^]]*\]' <<<"$SC" | sed -e 's/^"followups":\["//' -e 's/"\]$//' -e 's/","/\n/g' || true
  fi
}

selfcheck_label() {
  if (( HAVE_JQ )); then
    jq -r '.selfCheck | if . == null then "-" elif .error then "error" elif .partial then "partial" elif has("closed") then (if .closed then "closed" else "still_open" end) elif has("loads") then "loads" else "-" end' <<<"$SC"
  else
    if grep -q '"partial":true' <<<"$SC"; then echo partial
    elif grep -q '"error":' <<<"$SC"; then echo error
    elif grep -q '"closed":true' <<<"$SC"; then echo closed
    elif grep -q '"closed":false' <<<"$SC"; then echo still_open
    elif grep -q '"loads":true' <<<"$SC"; then echo loads
    else echo -
    fi
  fi
}

ROWS=()

echo "== 1. register StudyForge, scan it, read the plan"
must add_app "{\"name\":\"StudyForge\",\"root\":\"$WORK/studyforge\"}"
SF=$(scget id)
echo "app $SF: StudyForge"
must scan "{\"appId\":$SF}"
echo "dragnet score $(scget score), findings $(scget findings)"
must get_fix_plan "{\"appId\":$SF,\"maxItems\":25}"
mapfile -t AUTO < <(autofix_ids)
echo "plan has ${#AUTO[@]} autofix item(s)"

echo "== 2. preview, apply in place, verify every autofix item"
for item in "${AUTO[@]}"; do
  kind="-"; check="-"; verdict="-"
  if ! call preview_fix "{\"appId\":$SF,\"itemId\":\"$item\"}"; then
    ROWS+=("$item|-|-|preview error: $(scget error)"); FAIL=1; continue
  fi
  kind=$(scget kind); check=$(selfcheck_label)
  if [[ "$kind" == move_to_server ]]; then
    echo "$item is move_to_server: previewed only, the call sites below change by hand"
    followups | sed 's/^/  /'
    ROWS+=("$item|$kind|$check|preview only, followups by hand")
    continue
  fi
  hash=$(scget diffHash)
  if ! call apply_fix "{\"appId\":$SF,\"itemId\":\"$item\",\"diffHash\":\"$hash\",\"dryRun\":false,\"branch\":false}"; then
    ROWS+=("$item|$kind|$check|apply error: $(scget error)"); FAIL=1; continue
  fi
  if call verify_fix "{\"appId\":$SF,\"itemId\":\"$item\"}"; then
    verdict=$(scget verdict)
  else
    verdict="verify error: $(scget error)"
  fi
  [[ "$verdict" == closed ]] || FAIL=1
  ROWS+=("$item|$kind|$check|$verdict")
done

echo "== 3. protect StudyForge: the gateway config, applied and verified"
must protect "{\"appId\":$SF,\"upstream\":\"http://127.0.0.1:8080\"}"
PHASH=$(scget diffHash)
PCHECK=$(selfcheck_label)
echo "run: $(scget run)"
if call apply_fix "{\"appId\":$SF,\"itemId\":\"P-perimeter\",\"upstream\":\"http://127.0.0.1:8080\",\"diffHash\":\"$PHASH\",\"dryRun\":false,\"branch\":false}" \
  && call verify_fix "{\"appId\":$SF,\"itemId\":\"P-perimeter\",\"upstream\":\"http://127.0.0.1:8080\"}"; then
  PVERDICT=$(scget verdict)
else
  PVERDICT="error: $(scget error)"
fi
[[ "$PVERDICT" == closed ]] || FAIL=1
ROWS+=("P-perimeter|wire_gateway|$PCHECK|$PVERDICT")

echo "== 4. TradeQuote web: register, scan, preview the move_to_server item"
must add_app "{\"name\":\"TradeQuote web\",\"root\":\"$WORK/tradequote-web\"}"
TQ=$(scget id)
must scan "{\"appId\":$TQ}"
must get_fix_plan "{\"appId\":$TQ,\"maxItems\":25}"
MOVE=$(item_of_kind move_to_server)
if [[ -z "$MOVE" ]]; then
  echo "no move_to_server item in the TradeQuote plan"
  ROWS+=("-|-|-|no move_to_server item")
else
  must preview_fix "{\"appId\":$TQ,\"itemId\":\"$MOVE\"}"
  echo "followups for $MOVE (switch these call sites by hand, then verify_fix):"
  followups | sed 's/^/  /'
  ROWS+=("$MOVE|move_to_server|$(selfcheck_label)|preview only")
fi

echo "== 5. measure StudyForge"
must measure "{\"appId\":$SF}"
if (( HAVE_JQ )); then
  jq -r '.numbers[] | "  \(.name) = \(.value)\(if .unit then " " + .unit else "" end)  [\(.source), at \(.at)]"' <<<"$SC"
  jq -r '.missing[]? | "  missing: \(.)"' <<<"$SC"
else
  # Keys are sorted, so "source" sits between "name" and "value": pair them in order.
  grep -o '"name":"[^"]*"\|"value":[^,}]*' <<<"$SC" | paste -d' ' - - \
    | sed -e 's/^"name":"\([^"]*\)" "value":\(.*\)$/  \1 = \2/' || true
  grep -o '"missing":\[[^]]*\]' <<<"$SC" | sed 's/^/  /' || true
fi

echo
echo "== summary"
printf '%-16s %-16s %-12s %s\n' ITEM KIND SELF-CHECK VERDICT
for row in "${ROWS[@]}"; do
  IFS='|' read -r a b c d <<<"$row"
  printf '%-16s %-16s %-12s %s\n' "$a" "$b" "$c" "$d"
done
echo
if (( FAIL )); then echo "result: an autofix item did not verify as closed"; else echo "result: every autofix item verified as closed"; fi
exit "$FAIL"
