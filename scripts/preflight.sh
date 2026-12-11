#!/usr/bin/env bash
# Sentinel preflight — checks P1–P6 from docs/archive/WORKFLOW.md.
# Runs on macOS (Darwin) and Linux (Hyprland/X11 alike); tells you which
# platform-specific half of P3 applies.
#
#   ./scripts/preflight.sh            # run everything
#   ./scripts/preflight.sh P1 P4      # run a subset
#
# AI checks read the same env vars as the core (see .env.example):
#   SENTINEL_AI_BASE_URL  SENTINEL_AI_KEY  SENTINEL_AI_MODEL  SENTINEL_AI_VISION_MODEL
#
# Exit status: 0 = no FAIL (SKIP is allowed), 1 = at least one FAIL.

set -uo pipefail

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; DIM=$'\033[2m'; BLD=$'\033[1m'; OFF=$'\033[0m'
if [ ! -t 1 ]; then RED=; GRN=; YEL=; DIM=; BLD=; OFF=; fi

FAILED=0
RESULTS=()

pass() { RESULTS+=("${GRN}PASS${OFF}|$1|$2"); }
fail() { RESULTS+=("${RED}FAIL${OFF}|$1|$2"); FAILED=1; }
skip() { RESULTS+=("${YEL}SKIP${OFF}|$1|$2"); }
note() { printf '%s\n' "${DIM}    $*${OFF}"; }

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

# version_ge 1.23.4 1.23 -> true
version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]
}

have() { command -v "$1" >/dev/null 2>&1; }

OS="$(uname -s)"
ALL=0
[ $# -eq 0 ] && ALL=1
ARG_CHECKED=" $* "

want() {
  [ "$ALL" -eq 1 ] && return 0
  case "$ARG_CHECKED" in *" $1 "*) return 0;; esac
  return 1
}

printf '%s\n' "${BLD}Sentinel preflight${OFF} — $OS $(uname -m), $(date -u +%FT%TZ)"

# ---------------------------------------------------------------- P1
if want P1; then
  BASE="${SENTINEL_AI_BASE_URL:-}"
  KEY="${SENTINEL_AI_KEY:-}"
  MODEL="${SENTINEL_AI_MODEL:-}"
  if [ -z "$KEY" ] || [ -z "$BASE" ] || [ -z "$MODEL" ]; then
    skip P1 "SENTINEL_AI_BASE_URL / SENTINEL_AI_KEY / SENTINEL_AI_MODEL not set"
  else
    # Reasoning models spend tokens on reasoning_content first; 16 is not enough.
    body="$(jq -n --arg m "$MODEL" '{model:$m,max_tokens:256,messages:[{role:"user",content:"Reply with exactly one word: ok"}]}')"
    out="$(curl -sS --max-time 60 "$BASE/chat/completions" \
      -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
      -d "$body" 2>&1)"
    reply="$(printf '%s' "$out" | jq -r '.choices[0].message.content // empty' 2>/dev/null)"
    if [ -n "$reply" ]; then
      pass P1 "$MODEL replied: $(printf '%s' "$reply" | tr -d '\n' | cut -c1-40)"
    else
      fail P1 "no choices[0].message.content — $(printf '%s' "$out" | tr -d '\n' | cut -c1-160)"
    fi
  fi
fi

# ---------------------------------------------------------------- P2
# 16x16 solid red PNG; a working vision model should say red.
RED_PNG='iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAAAFklEQVR42mP4z8BAEmIY1TCqYfhqAACQ+f8B8u7oVwAAAABJRU5ErkJggg=='
if want P2; then
  BASE="${SENTINEL_AI_BASE_URL:-}"
  KEY="${SENTINEL_AI_KEY:-}"
  VMODEL="${SENTINEL_AI_VISION_MODEL:-}"
  if [ -z "$KEY" ] || [ -z "$BASE" ] || [ -z "$VMODEL" ]; then
    skip P2 "SENTINEL_AI_VISION_MODEL (or key/base URL) not set"
  else
    body="$(jq -n --arg m "$VMODEL" --arg img "data:image/png;base64,$RED_PNG" '{
      model:$m, max_tokens:512,
      messages:[{role:"user",content:[
        {type:"text",text:"What is the dominant color? One word."},
        {type:"image_url",image_url:{url:$img}}]}]}')"
    out="$(curl -sS --max-time 90 "$BASE/chat/completions" \
      -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
      -d "$body" 2>&1)"
    reply="$(printf '%s' "$out" | jq -r '.choices[0].message.content // empty' 2>/dev/null)"
    if [ -n "$reply" ]; then
      pass P2 "$VMODEL saw the image: $(printf '%s' "$reply" | tr -d '\n' | cut -c1-40)"
    else
      fail P2 "no content — $(printf '%s' "$out" | tr -d '\n' | cut -c1-160)"
    fi
  fi
fi

# ---------------------------------------------------------------- P3
if want P3; then
  if ! have wails; then
    fail P3 "wails CLI not installed ($( [ "$OS" = Darwin ] && echo 'go install github.com/wailsapp/wails/v2/cmd/wails@latest' || echo 'see wails.io docs' ))"
  else
    doctor="$(wails doctor 2>&1)"
    if printf '%s' "$doctor" | grep -qiE 'unsupported|not found|missing|error'; then
      fail P3 "wails doctor reports problems — run: wails doctor"
    else
      pass P3 "wails doctor green ($(wails version 2>/dev/null | head -1))"
    fi
    if [ "$OS" = Darwin ]; then
      xcode-select -p >/dev/null 2>&1 && note "macOS: native WKWebView path, Xcode CLT present" \
        || note "macOS: install Xcode command line tools (xcode-select --install)"
      note "window + animation is manual: open the built .app and watch the CSS animation"
    else
      if printf '%s' "$doctor" | grep -qi 'webkit2gtk'; then
        note "Linux: WebKitGTK detected; if rendering janks use WEBKIT_DISABLE_DMABUF_RENDERER=1"
      fi
      note "Hyprland: the window must map and a CSS animation must run smoothly"
    fi
    # Build the react-ts template and launch it briefly. Interactive pass test.
    if ( cd "$TMP" && wails init -n pf-wails -t react-ts >/dev/null 2>&1 ); then
      if ( cd "$TMP/pf-wails" && wails build -skipbindings >/dev/null 2>&1 ); then
        note "react-ts template built OK"
      else
        fail P3 "wails build failed on the react-ts template"
      fi
    else
      fail P3 "wails init -t react-ts failed"
    fi
  fi
fi

# ---------------------------------------------------------------- P4
if want P4; then
  if ! have openssl; then
    fail P4 "openssl not found"
  else
    printf 'sentinel preflight %s' "$(date -u +%FT%TZ)" > "$TMP/pf.txt"
    if openssl ts -query -data "$TMP/pf.txt" -sha256 -cert -out "$TMP/pf.tsq" >/dev/null 2>&1; then
      code="$(curl -sS -o "$TMP/pf.tsr" -w '%{http_code}' --max-time 40 \
        -H 'Content-Type: application/timestamp-query' \
        --data-binary "@$TMP/pf.tsq" https://freetsa.org/tsr 2>/dev/null)"
      status="$(openssl ts -reply -in "$TMP/pf.tsr" -text 2>/dev/null | awk -F': ' '/^Status:/{print $2; exit}')"
      if [ "$code" = 200 ] && [ "$status" = "Granted." ]; then
        pass P4 "FreeTSA RFC 3161 token, Status: Granted"
      else
        fail P4 "FreeTSA HTTP $code, status '${status:-none}' — Witness uses RFC 3161 only, retry or swap TSA"
      fi
    else
      fail P4 "openssl ts -query failed"
    fi
    rk="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 25 https://rekor.sigstore.dev/api/v1/log 2>/dev/null)"
    [ "$rk" = 200 ] && pass P4 "Rekor reachable (HTTP $rk)" || fail P4 "Rekor HTTP ${rk:-no answer} — verify needs networking on"
  fi
fi

# ---------------------------------------------------------------- P5
if want P5; then
  if ! have browser-use; then
    fail P5 "browser-use not installed (uv tool install browser-use)"
  else
    pass P5 "browser-use present ($(browser-use --version 2>/dev/null | head -1))"
    if [ -n "${SENTINEL_AI_KEY:-}" ]; then
      pass P5 "model available for the run"
      note "live pass test: run one task against localhost once the demo apps exist"
      note "  browser-use --model '${SENTINEL_AI_MODEL:-<model>}' ..."
    else
      skip P5 "live run — no model configured (see P1)"
    fi
  fi
fi

# ---------------------------------------------------------------- P6
if want P6; then
  if have go; then
    gv="$(go version | awk '{print $3}' | sed 's/^go//')"
    version_ge "$gv" 1.23 && pass P6 "go $gv" || fail P6 "go $gv — need >= 1.23"
  else
    fail P6 "go not installed"
  fi
  if have node; then
    nv="$(node -v | sed 's/^v//')"
    version_ge "$nv" 20 && pass P6 "node $nv" || fail P6 "node $nv — need >= 20"
  else
    fail P6 "node not installed"
  fi
  have garble && pass P6 "garble $(garble version 2>/dev/null | awk '/^mvdan/{print $2}')" || fail P6 "garble not installed (go install mvdan.cc/garble@latest)"
  have javascript-obfuscator && pass P6 "javascript-obfuscator $(javascript-obfuscator --version 2>/dev/null)" || fail P6 "javascript-obfuscator not installed (npm i -g javascript-obfuscator)"
  CHROME=""
  PW_CHROME="$(find "$HOME/Library/Caches/ms-playwright" -maxdepth 7 -path '*chromium-*/Contents/MacOS/*' -type f \( -name 'Chromium' -o -name 'Google Chrome for Testing' \) 2>/dev/null | sort | tail -1)"
  if [ -n "$PW_CHROME" ] && [ -x "$PW_CHROME" ]; then
    CHROME="$PW_CHROME"
  else
    for c in chromium chromium-browser google-chrome google-chrome-stable \
             "/Applications/Chromium.app/Contents/MacOS/Chromium" \
             "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; do
      if have "$c" || [ -x "$c" ]; then CHROME="$c"; break; fi
    done
  fi
  [ -n "$CHROME" ] && pass P6 "chromium: $(basename "$CHROME")" || fail P6 "no Chromium/Chrome found"
fi

# ---------------------------------------------------------------- summary
printf '\n%s\n' "${BLD}Result${OFF}"
if [ "${#RESULTS[@]}" -gt 0 ]; then
  for r in "${RESULTS[@]}"; do
    state="${r%%|*}"; rest="${r#*|}"; check="${rest%%|*}"; detail="${rest#*|}"
    printf '  %s  %-2s  %s\n' "$state" "$check" "$detail"
  done
fi
if [ "$FAILED" -eq 0 ]; then
  printf '\n%s\n' "${GRN}No failures. Manual pass tests still to do are listed as notes above.${OFF}"
else
        printf '\n%s\n' "${RED}There are failures — see docs/archive/WORKFLOW.md for the fallback of each check.${OFF}"
fi
exit "$FAILED"
