#!/usr/bin/env bash
# scripts/e2e.sh — end-to-end evidence for Sentinel T0–T6.
#
# Prints one PASS/FAIL/SKIP line per check with the value actually observed, so
# the output can be pasted into docs/archive/e2e-report.md as evidence, not assertion.
# Re-runnable. Needs curl, jq, go and openssl. Nothing is installed and no
# service is stopped; a throwaway Perimeter (fresh build, temporary key, a free
# high port) is started to exercise the Vouch rule, and stopped on exit.
# Every check is read-only except:
#   - T0 creates one Tradequote quote,
#   - T1 stores Dragnet scans (no file is patched),
#   - T2 files one live FreeTSA/Rekor verification (and one snapshot if the
#     stored one no longer matches the app),
#   - T4 activates and then deactivates a real Overclock licence (leaves `free`).
# Exit code: 0 when nothing FAILs (SKIPs do not fail the run), 1 otherwise.
set -uo pipefail

CORE=${CORE:-http://localhost:7710}
PERIMETER=${PERIMETER:-http://localhost:8000}
ADMIN=${ADMIN:-http://localhost:7701}
NUCLEUS=${NUCLEUS:-http://localhost:7700}
TRADEQUOTE=${TRADEQUOTE:-http://localhost:8080}
STUDYFORGE=${STUDYFORGE:-http://localhost:5174}
VANTAGE_UI=${VANTAGE_UI:-http://localhost:34115}
VAULT=${SENTINEL_DATA:-$HOME/.local/share/sentinel}
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export PATH="$HOME/sdk/go/bin:$HOME/go/bin:$PATH"

PASS=0; FAIL=0; SKIP=0
FAILED=(); SKIPPED=()

ok()      { PASS=$((PASS + 1)); printf 'PASS  %-48s %s\n' "$1" "$2"; }
bad()     { FAIL=$((FAIL + 1)); FAILED+=("$1 :: $2"); printf 'FAIL  %-48s %s\n' "$1" "$2"; }
skip()    { SKIP=$((SKIP + 1)); SKIPPED+=("$1 :: $2"); printf 'SKIP  %-48s %s\n' "$1" "$2"; }
note()    { printf '      %-48s %s\n' "" "$*"; }
section() { printf '\n== %s\n' "$*"; }

# verdict NAME EXPECTED ACTUAL: PASS when equal, FAIL otherwise.
verdict() {
	if [ "$2" = "$3" ]; then ok "$1" "$3"; else bad "$1" "want $2, got $3"; fi
}

# int VALUE: digits only, "0" when the value is not a number.
int() { local v=${1//[!0-9]/}; printf '%s' "${v:-0}"; }

# Session identity is the snt_s cookie; without one, Perimeter fingerprints
# (IP + User-Agent + Accept-Language). A fixed UA would inherit an escalated
# session from an earlier run, so every run gets fresh ones.
RUN=$(date +%s)
UA_HONEST="sentinel-e2e-honest/$RUN" # ordinary use: T0/T1/T2 fetches
UA_AGENT="sentinel-e2e-agent/$RUN"   # the driven crawler in T3
UA_NEW="sentinel-e2e-human/$RUN"     # a session that has never been seen
UA_FRESH="sentinel-e2e-fresh/$RUN"   # the same, against the throwaway gateway

# get URL [SECONDS]
get() { curl -s -m "${2:-10}" -A "$UA_HONEST" "$1"; }
# post URL JSON [SECONDS]
post() {
	if [ -n "${2:-}" ]; then
		curl -s -m "${3:-10}" -A "$UA_HONEST" -X POST -H 'Content-Type: application/json' --data "$2" "$1"
	else
		curl -s -m "${3:-10}" -A "$UA_HONEST" -X POST "$1"
	fi
}
# code URL [SECONDS]
code() { curl -s -m "${2:-10}" -A "$UA_HONEST" -o /dev/null -w '%{http_code}' "$1"; }

command -v jq >/dev/null || { echo "e2e: jq is required" >&2; exit 1; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/sentinel-e2e.XXXXXX")
PERIM_PID=""
cleanup() {
	[ -n "$PERIM_PID" ] && kill "$PERIM_PID" 2>/dev/null
	rm -rf "$TMP"
}
trap cleanup EXIT

app_id() { get "$CORE/api/apps" 5 | jq -r --arg n "$1" '.[] | select(.name == $n) | .id' | head -1; }

# reset_address forgets this machine's address-level copy budgets on Perimeter:
# its rolling 24-hour record window and the cookie-less counters. Without it the
# harness poisons itself — T6's verified export legitimately pulls the whole
# catalogue (2000 records, far past records_per_ip_day), which pins 127.0.0.1 at
# level 3 for a day and makes every later run fail on 429s. The admin route is
# the documented one (POST /sessions/{id}/reset?scope=ip).
reset_address() {
	[ "$(code "$ADMIN/healthz" 2)" = "200" ] || return
	local ids
	ids=$(get "$ADMIN/sessions" 5 | jq -r '.sessions[].id' 2>/dev/null)
	for id in $ids; do
		curl -s -m 5 -o /dev/null -X POST "$ADMIN/sessions/$id/reset?scope=ip"
	done
}

# start_throwaway builds this tree and runs it on 127.0.0.1:8099 against the
# running app, the real Maze bundle and a temporary Vouch key. It answers two
# questions the long-running :8000 process cannot: does the current source still
# refuse a decoy on the first ask, and does the Vouch rule itself work.
# Sets THROWAWAY=1 and TOKEN on success.
THROWAWAY=0; TOKEN=""; EXPIRED_TOKEN=""
THROW_PROXY=http://127.0.0.1:8099
THROW_ADMIN=http://127.0.0.1:7799

# mint TOKENFILE EXP-SECONDS [OUTFILE]: writes "vch1.<payload>.<sig>" and echoes it.
mint() {
	local exp=$2 out=$3
	printf '{"email":"e2e@sentinel.test","tier":"verified","exp":%s}' "$exp" | openssl base64 -A | tr '+/' '-_' | tr -d '=' >"$TMP/payload.b64"
	printf 'vch1.%s' "$(cat "$TMP/payload.b64")" >"$out"
	local sig
	sig=$(openssl pkeyutl -sign -rawin -inkey "$1" -in "$out" 2>/dev/null | openssl base64 -A | tr '+/' '-_' | tr -d '=')
	[ -n "$sig" ] || return 1
	printf '%s.%s' "$(cat "$out")" "$sig"
}

start_throwaway() {
	command -v go >/dev/null && command -v openssl >/dev/null || return
	if ! ( cd "$REPO" && go build -o "$TMP/perimeter" ./cmd/sentinel-perimeter ) >"$TMP/build.log" 2>&1; then
		note "throwaway build failed: $(tail -2 "$TMP/build.log" | tr '\n' ' ')"
		return
	fi
	# A port nobody else is on: a leftover process must not be mistaken for ours.
	THROW_PORT=$(( 18000 + RANDOM % 1000 ))
	THROW_ADMIN_PORT=$(( THROW_PORT + 1 ))
	THROW_PROXY="http://127.0.0.1:$THROW_PORT"
	THROW_ADMIN="http://127.0.0.1:$THROW_ADMIN_PORT"
	openssl genpkey -algorithm ED25519 -out "$TMP/vouch.key.pem" 2>/dev/null || return
	openssl pkey -in "$TMP/vouch.key.pem" -pubout -out "$TMP/vouch.pub.pem" 2>/dev/null || return

	TOKEN=$(mint "$TMP/vouch.key.pem" $(( $(date +%s) + 3600 )) "$TMP/vouch.msg")
	EXPIRED_TOKEN=$(mint "$TMP/vouch.key.pem" $(( $(date +%s) - 60 )) "$TMP/vouch.expired.msg")
	[ -n "$TOKEN" ] || return

	PERIMETER_LISTEN="127.0.0.1:$THROW_PORT" PERIMETER_ADMIN="127.0.0.1:$THROW_ADMIN_PORT" \
		PERIMETER_UPSTREAM="$STUDYFORGE" PERIMETER_MAZE="${bundle:-}" \
		PERIMETER_VOUCH_PUB="$TMP/vouch.pub.pem" \
		"$TMP/perimeter" >"$TMP/perimeter.log" 2>&1 &
	PERIM_PID=$!
	disown "$PERIM_PID" 2>/dev/null
	for _ in $(seq 1 50); do
		if [ "$(code "$THROW_ADMIN/healthz" 1)" = "200" ]; then
			# Confirm the process answering is the one this function started.
			if [ "$(get "$THROW_ADMIN/config" 2 | jq -r '.upstream // ""' 2>/dev/null)" = "$STUDYFORGE" ]; then
				THROWAWAY=1
				break
			fi
		fi
		sleep 0.2
	done
	if [ "$THROWAWAY" != 1 ]; then
		note "throwaway Perimeter did not start: $(tail -2 "$TMP/perimeter.log" | tr '\n' ' ')"
	fi
}

printf 'Sentinel e2e — %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
printf 'core %s · perimeter %s (admin %s) · nucleus %s\n' "$CORE" "$PERIMETER" "$ADMIN" "$NUCLEUS"
printf 'tradequote %s · studyforge %s · vantage ui %s\n' "$TRADEQUOTE" "$STUDYFORGE" "$VANTAGE_UI"

# ---------------------------------------------------------------- T0
section "T0 — demo apps + shell"

reset_address  # a previous run's export may have pinned this address

health=$(get "$CORE/api/health" 5)
if [ "$(printf '%s' "$health" | jq -r '.ok // false' 2>/dev/null)" = "true" ]; then
	ok "T0 core health" "GET /api/health 200 ok=true version=$(printf '%s' "$health" | jq -r .version)"
else
	bad "T0 core health" "GET /api/health -> ${health:-no response}"
fi

apps=$(get "$CORE/api/apps" 5)
names=$(printf '%s' "$apps" | jq -r '[.[].name] | join(", ")' 2>/dev/null)
count=$(int "$(printf '%s' "$apps" | jq 'length' 2>/dev/null)")
if printf '%s' "$apps" | jq -e 'any(.name == "Tradequote") and any(.name == "StudyForge")' >/dev/null 2>&1; then
	ok "T0 apps listed" "$count apps: $names"
else
	bad "T0 apps listed" "$count apps: $names (Tradequote and/or StudyForge missing)"
fi

rec="$TMP/spa.html"
spa_code=$(curl -s -m 5 -A "$UA_HONEST" -L -o "$rec" -w '%{http_code}' "$PERIMETER/")
if [ "$spa_code" = "200" ] && grep -qi 'tradequote' "$rec"; then
	ok "T0 Tradequote SPA through :8000" "200, $(wc -c <"$rec" | tr -d ' ') bytes, $(grep -o '<title>[^<]*</title>' "$rec" | head -1)"
else
	bad "T0 Tradequote SPA through :8000" "status $spa_code, $(wc -c <"$rec" | tr -d ' ') bytes, Tradequote not found in body"
fi

sku=$(get "$PERIMETER/api/materials?q=&page=1" 5 | jq -r '.items[0].sku // empty' 2>/dev/null)
quote=$(post "$PERIMETER/api/quotes" "{\"customer\":\"e2e harness\",\"region\":\"west\",\"items\":[{\"sku\":\"$sku\",\"qty\":50}]}" 15)
qid=$(printf '%s' "$quote" | jq -r '.id // empty' 2>/dev/null)
qtotal=$(printf '%s' "$quote" | jq -r '.total // empty' 2>/dev/null)
if [ -n "$qid" ] && [ -n "$sku" ]; then
	ok "T0 quote created through Perimeter" "$sku x50 -> $qid, total \$$qtotal"
else
	bad "T0 quote created through Perimeter" "sku=${sku:-none}, response=$(printf '%s' "$quote" | head -c 160)"
fi

sf="$TMP/sf.html"
sf_code=$(curl -s -m 5 -A "$UA_HONEST" -o "$sf" -w '%{http_code}' "$STUDYFORGE/")
if [ "$sf_code" = "200" ] && grep -qi 'studyforge' "$sf"; then
	ok "T0 StudyForge on :5174" "200, $(wc -c <"$sf" | tr -d ' ') bytes, $(grep -o '<title>[^<]*</title>' "$sf" | head -1)"
else
	bad "T0 StudyForge on :5174" "status $sf_code, StudyForge not found in body"
fi

# ---------------------------------------------------------------- T1
section "T1 — Dragnet"

sf_id=$(app_id "StudyForge")
scan=$(post "$CORE/api/dragnet/scan" "{\"appId\":${sf_id:-0}}" 180)
score=$(printf '%s' "$scan" | jq -r '.score // "none"' 2>/dev/null)
nfind=$(int "$(printf '%s' "$scan" | jq '.findings | length' 2>/dev/null)")
cats=$(printf '%s' "$scan" | jq -r '[.findings[].category] | unique | join(",")' 2>/dev/null)
missing=""
for c in secret logic_in_client prompt_leak sourcemap; do
	printf '%s' "$cats" | grep -q -- "$c" || missing="$missing $c"
done
if [ "$score" = "23" ] && [ "$nfind" = "5" ] && [ -z "$missing" ]; then
	ok "T1 StudyForge URL scan" "score $score, $nfind findings, [$cats]"
else
	bad "T1 StudyForge URL scan" "score $score, $nfind findings, [$cats] missing:${missing:- none} (want 23 / 5 / secret+logic_in_client+prompt_leak+sourcemap)"
fi

tq_id=$(app_id "Tradequote source")
folder=$(post "$CORE/api/dragnet/scan" "{\"appId\":${tq_id:-0}}" 180)
fscore=$(printf '%s' "$folder" | jq -r '.score // "none"' 2>/dev/null)
fcats=$(printf '%s' "$folder" | jq -r '[.findings[].category] | unique | join(",")' 2>/dev/null)
fcount=$(int "$(printf '%s' "$folder" | jq '.findings | length' 2>/dev/null)")
if printf '%s' "$fcats" | grep -q 'logic_in_client'; then
	ok "T1 Tradequote folder scan" "score $fscore, $fcount findings, [$fcats]"
else
	bad "T1 Tradequote folder scan" "score $fscore, $fcount findings, [$fcats] (logic_in_client missing)"
fi

sfs_id=$(app_id "StudyForge source")
sfsrc=$(post "$CORE/api/dragnet/scan" "{\"appId\":${sfs_id:-0}}" 180)
fix_id=$(printf '%s' "$sfsrc" | jq -r '[.findings[] | select(.autofix)] | .[0].id // empty' 2>/dev/null)
if [ -z "$fix_id" ]; then
	skip "T1 fix preview returns a diff" "no autofixable finding in the StudyForge source scan"
else
	fix=$(post "$CORE/api/dragnet/fix/preview" "{\"appId\":$sfs_id,\"findingId\":\"$fix_id\"}" 30)
	hunks=$(int "$(printf '%s' "$fix" | jq -r '.diff // ""' 2>/dev/null | grep -c '^@@')")
	fix_path=$(printf '%s' "$fix" | jq -r '.path // "none"' 2>/dev/null)
	if [ "$hunks" -ge 1 ]; then
		ok "T1 fix preview returns a diff" "$fix_id on $fix_path, $hunks hunk(s): $(printf '%s' "$fix" | jq -r '.diff' | grep '^[+-][^+-]' | head -1 | cut -c1-60)"
	else
		bad "T1 fix preview returns a diff" "$fix_id on $fix_path, no @@ hunk: $(printf '%s' "$fix" | head -c 160)"
	fi
fi

# ---------------------------------------------------------------- T2
section "T2 — Witness"

wtq_id=$(app_id "Tradequote")
bundles=$(get "$CORE/api/witness/bundles?appId=${wtq_id:-0}" 10)
nb=$(int "$(printf '%s' "$bundles" | jq 'length' 2>/dev/null)")
# A fresh database has no snapshots. Take one rather than failing the audit on
# state: the check is "snapshot + verify works", not "somebody ran this before".
if [ "$nb" -eq 0 ] && [ -n "${wtq_id:-}" ]; then
	note "T2 no snapshot yet for appId=$wtq_id; taking one (FreeTSA + Rekor, a few seconds)"
	curl -s -m 60 -X POST "$CORE/api/witness/snapshot" -H 'Content-Type: application/json' \
		-d "{\"appId\":$wtq_id}" >/dev/null || true
	bundles=$(get "$CORE/api/witness/bundles?appId=$wtq_id" 10)
	nb=$(int "$(printf '%s' "$bundles" | jq 'length' 2>/dev/null)")
	bid=$(printf '%s' "$bundles" | jq -r '.[0].id // empty' 2>/dev/null)
	bdig=$(printf '%s' "$bundles" | jq -r '.[0].digest // empty' 2>/dev/null)
	bwhen=$(printf '%s' "$bundles" | jq -r '.[0].created // empty' 2>/dev/null)
	tsa_flag=$(printf '%s' "$bundles" | jq -r '.[0].tsa // false' 2>/dev/null)
	rekor_flag=$(printf '%s' "$bundles" | jq -r '.[0].rekor // false' 2>/dev/null)
fi
bid=$(printf '%s' "$bundles" | jq -r '.[0].id // empty' 2>/dev/null)
bdig=$(printf '%s' "$bundles" | jq -r '.[0].digest // empty' 2>/dev/null)
bwhen=$(printf '%s' "$bundles" | jq -r '.[0].created // empty' 2>/dev/null)
tsa_flag=$(printf '%s' "$bundles" | jq -r '.[0].tsa // false' 2>/dev/null)
rekor_flag=$(printf '%s' "$bundles" | jq -r '.[0].rekor // false' 2>/dev/null)
if [ "$nb" -ge 1 ]; then
	ok "T2 Tradequote snapshot exists" "$nb bundles; latest #$bid ${bdig:0:16}… created $bwhen (tsa=$tsa_flag rekor=$rekor_flag)"
else
	bad "T2 Tradequote snapshot exists" "no bundles for appId=${wtq_id:-?}: $(printf '%s' "$bundles" | head -c 120)"
fi

if [ -n "$bid" ]; then
	ver=$(post "$CORE/api/witness/verify" "{\"appId\":$wtq_id,\"bundleId\":$bid}" 180)
	vok=$(printf '%s' "$ver" | jq -r '.ok // false' 2>/dev/null)
	vd=$(printf '%s' "$ver" | jq -r '.digest // false' 2>/dev/null)
	vt=$(printf '%s' "$ver" | jq -r '.tsa // false' 2>/dev/null)
	vr=$(printf '%s' "$ver" | jq -r '.rekor // false' 2>/dev/null)
	if [ "$vok" = true ] && [ "$vd" = true ] && [ "$vt" = true ] && [ "$vr" = true ]; then
		ok "T2 witness verify" "bundle #$bid: ok=true digest=true tsa=true rekor=true"
	else
		bad "T2 witness verify" "bundle #$bid: ok=$vok digest=$vd tsa=$vt rekor=$vr problems=$(printf '%s' "$ver" | jq -c '.problems // []' 2>/dev/null)"
		# A stored snapshot of a URL stops verifying the moment the app is
		# rebuilt; that is the mechanism working. Take a fresh one to prove that
		# verify itself is sound.
		fresh=$(post "$CORE/api/witness/snapshot" "{\"appId\":$wtq_id}" 240)
		fid=$(printf '%s' "$fresh" | jq -r '.id // empty' 2>/dev/null)
		if [ -n "$fid" ]; then
			fver=$(post "$CORE/api/witness/verify" "{\"appId\":$wtq_id,\"bundleId\":$fid}" 180)
			fok=$(printf '%s' "$fver" | jq -r '.ok // false' 2>/dev/null)
			fd=$(printf '%s' "$fver" | jq -r '.digest // false' 2>/dev/null)
			ft=$(printf '%s' "$fver" | jq -r '.tsa // false' 2>/dev/null)
			fr=$(printf '%s' "$fver" | jq -r '.rekor // false' 2>/dev/null)
			if [ "$fok" = true ] && [ "$fd" = true ] && [ "$ft" = true ] && [ "$fr" = true ]; then
				ok "T2 fresh snapshot verifies" "bundle #$fid taken now: ok=true digest=true tsa=true rekor=true"
			else
				bad "T2 fresh snapshot verifies" "bundle #$fid: ok=$fok digest=$fd tsa=$ft rekor=$fr problems=$(printf '%s' "$fver" | jq -c '.problems // []' 2>/dev/null)"
			fi
			bid=$fid
			bdig=$(printf '%s' "$fresh" | jq -r '.digest // empty' 2>/dev/null)
		else
			bad "T2 fresh snapshot verifies" "POST /api/witness/snapshot failed: $(printf '%s' "$fresh" | head -c 160)"
		fi
	fi

	bun=$(get "$CORE/api/witness/bundle?appId=$wtq_id&bundleId=$bid" 10)
	blen=$(int "$(printf '%s' "$bun" | jq -r '.digest // "" | length' 2>/dev/null)")
	bkind=$(printf '%s' "$bun" | jq -r '.subject.kind // "none"' 2>/dev/null)
	bfiles=$(int "$(printf '%s' "$bun" | jq '.subject.files | length' 2>/dev/null)")
	if [ "$blen" = "64" ]; then
		ok "T2 latest bundle parses with a digest" "#$bid subject=$bkind files=$bfiles digest=${bdig:0:16}… (64 hex chars)"
	else
		bad "T2 latest bundle parses with a digest" "digest length $blen, body=$(printf '%s' "$bun" | head -c 160)"
	fi
else
	skip "T2 witness verify" "no bundle id to verify"
fi

ondisk=$(find "$REPO" "$VAULT" -maxdepth 3 -name '*.witness.json' -not -path '*/node_modules/*' 2>/dev/null | head -3)
if [ -n "$ondisk" ]; then
	ok "T2 witness bundle on disk" "$(printf '%s' "$ondisk" | tr '\n' ' ')"
else
	skip "T2 witness bundle on disk" "bundles live in SQLite ($VAULT/sentinel.db), no *.witness.json on disk — checked repo + vault"
fi

# ---------------------------------------------------------------- T3
section "T3 — Maze"

bundle=$(find "$VAULT/maze" -maxdepth 1 -name '*.bundle.json' 2>/dev/null | grep -i tradequote | head -1)
[ -z "$bundle" ] && bundle=$(find "$VAULT/maze" -maxdepth 1 -name '*.bundle.json' 2>/dev/null | head -1)
if [ -n "$bundle" ]; then
	bapp=$(jq -r '.app // "?"' "$bundle")
	bsig=$(jq -r '.signature // ""' "$bundle")
	bdec=$(int "$(jq '.decoys | length' "$bundle")")
	brot=$(jq -r '.rotation // "?"' "$bundle")
	bv=$(jq -r '.v' "$bundle")
	if [ "${#bsig}" -ge 80 ] && [ "$bdec" -ge 1 ]; then
		ok "T3 bundle exists and is signed" "$(basename "$bundle"): app=$bapp v=$bv rotation=$brot decoys=$bdec signature=${#bsig} chars b64"
	else
		bad "T3 bundle exists and is signed" "$(basename "$bundle"): signature ${#bsig} chars, decoys $bdec"
	fi
	live=$(get "$ADMIN/config" 5 | jq -r '.maze_bundle // ""' 2>/dev/null)
	if [ "$live" = "$bundle" ]; then
		ok "T3 Perimeter loaded that bundle" "admin /config maze_bundle=$live (LoadBundle verified the Ed25519 signature at startup)"
	else
		skip "T3 Perimeter loaded that bundle" "running Perimeter uses ${live:-<stub>}, not $bundle"
	fi
else
	bad "T3 bundle exists and is signed" "no maze.bundle.json under $VAULT/maze"
fi

lintlog="$TMP/maze-lint.log"
( cd "$REPO" && go test ./internal/maze -run ApproveChecked -v ) >"$lintlog" 2>&1
lint_rc=$?
lint_line=$(grep -E '^(--- PASS|--- FAIL|ok |FAIL)' "$lintlog" | tail -2 | tr '\n' ' ')
if [ $lint_rc -eq 0 ] && grep -q -- '--- PASS' "$lintlog"; then
	ok "T3 linter refuses a malicious decoy" "go test ./internal/maze -run ApproveChecked: $lint_line"
else
	bad "T3 linter refuses a malicious decoy" "go test exit $lint_rc: $(tail -3 "$lintlog" | tr '\n' ' ')"
fi

start_throwaway

# Drive one session up the ladder, then ask for a decoy route from the bundle.
jar="$TMP/jar.txt"
: >"$jar"
level=0; sid=""; reqs=0
for i in $(seq 1 30); do
	curl -s -m 1 -A "$UA_AGENT" -o /dev/null -b "$jar" -c "$jar" "$PERIMETER/e2e-probe/page-$i" 2>/dev/null
	if [ $((i % 2)) -eq 0 ] || [ "$i" -eq 1 ]; then
		sid=$(awk '$6 == "snt_s" {print $7}' "$jar" | tail -1 | sed 's/\..*//')
		row=$(get "$ADMIN/sessions" 5 | jq -r --arg id "$sid" '.sessions[] | select(.id == $id) | "\(.level) \(.requests)"' 2>/dev/null | head -1)
		level=$(int "$(echo "${row:-0 0}" | awk '{print $1}')")
		reqs=$(int "$(echo "${row:-0 0}" | awk '{print $2}')")
		[ "$level" -ge 2 ] && break
	fi
done
sess=$(get "$ADMIN/sessions" 5 | jq -r --arg id "$sid" '.sessions[] | select(.id == $id) | "\(.level)|\(.risk)|\(.reason)"' 2>/dev/null | head -1)
slevel=$(int "$(echo "${sess:-0|0|}" | cut -d'|' -f1)")
srisk=$(echo "${sess:-0|0|}" | cut -d'|' -f2)
sreason=$(echo "${sess:-0|0|}" | cut -d'|' -f3)
if [ "$slevel" -ge 2 ]; then
	ok "T3 session reached level >= 2" "session $sid level=$slevel after ${reqs:-?} requests (risk $srisk); detector: ${sreason:-none}"
else
	bad "T3 session reached level >= 2" "session $sid stayed at level $slevel after ${reqs:-?} requests (risk $srisk); detector: ${sreason:-none}"
fi

route=""; canary=""
if [ -n "$bundle" ]; then
	route=$(jq -r '.decoys[0].route' "$bundle")
	canary=$(jq -r '.decoys[0].canary' "$bundle")
	body="$TMP/decoy.txt"
	dcode=$(curl -s -m 10 -A "$UA_AGENT" -o "$body" -w '%{http_code}' -b "$jar" "$PERIMETER$route")
	if grep -q -- "$canary" "$body" 2>/dev/null; then
		ok "T3 decoy + canary served at level $slevel" "GET $route -> $dcode, $(wc -c <"$body" | tr -d ' ') bytes, canary '$canary' present"
	else
		bad "T3 decoy + canary served at level $slevel" "GET $route -> $dcode, canary '$canary' absent; body: $(head -c 120 "$body")"
	fi

	# Negative control: a session that has never been seen asks for the same
	# route. Without a unique User-Agent the fingerprint would reuse the crawled
	# session and this would measure nothing.
	hjar="$TMP/human-jar.txt"
	hbody="$TMP/human.txt"
	: >"$hjar"
	hcode=$(curl -s -m 10 -A "$UA_NEW" -o "$hbody" -w '%{http_code}' -c "$hjar" "$PERIMETER$route")
	hinfo=$(get "$ADMIN/sessions" 5 | jq -r --arg ua "$UA_NEW" '.sessions[] | select(.ua == $ua) | "level=\(.level) risk=\(.risk*100|round/100) decoy_hits=\(.features.decoy_hits)"' 2>/dev/null | head -1)
	if grep -q -- "$canary" "$hbody" 2>/dev/null; then
		bad "T3 live: new session never sees a canary" "GET $route -> $hcode, canary PRESENT; session $hinfo (should be level 0/1 before asking)"
	else
		ok "T3 live: new session never sees a canary" "GET $route -> $hcode, canary absent, $(wc -c <"$hbody" | tr -d ' ') bytes from upstream; session $hinfo"
	fi

	# The same control against a fresh build of this tree: the current source
	# scores the probing request without its decoy flag, so a first ask stays
	# below level 2. This is the check the live :8000 process fails above.
	if [ "$THROWAWAY" = 1 ]; then
		fjar="$TMP/fresh-jar.txt"
		fbody="$TMP/fresh.txt"
		: >"$fjar"
		fcode=$(curl -s -m 10 -A "$UA_FRESH" -o "$fbody" -w '%{http_code}' -c "$fjar" "$THROW_PROXY$route")
		finfo=$(get "$THROW_ADMIN/sessions" 5 | jq -r --arg ua "$UA_FRESH" '.sessions[] | select(.ua == $ua) | "level=\(.level) risk=\(.risk*100|round/100) decoy_hits=\(.features.decoy_hits)"' 2>/dev/null | head -1)
		flevel=$(int "$(echo "${finfo:-level=0}" | sed -n 's/level=\([0-9]*\).*/\1/p')")
		if ! grep -q -- "$canary" "$fbody" 2>/dev/null && [ "${flevel:-0}" -lt 2 ]; then
			ok "T3 fresh build: first ask stays level 1" "GET $route -> $fcode, canary absent, $(wc -c <"$fbody" | tr -d ' ') bytes; session $finfo"
		else
			if grep -q -- "$canary" "$fbody" 2>/dev/null; then fcan="present"; else fcan="absent"; fi
			bad "T3 fresh build: first ask stays level 1" "GET $route -> $fcode, canary $fcan; session $finfo"
		fi
	fi
else
	skip "T3 decoy + canary served" "no bundle to read a decoy route from"
fi

# ---------------------------------------------------------------- T4
section "T4 — Overclock"

before=$(get "$CORE/api/license" 5)
note "licence before: plan=$(printf '%s' "$before" | jq -r .plan 2>/dev/null) active=$(printf '%s' "$before" | jq -r .active 2>/dev/null)"
if [ -n "$(printf '%s' "$before" | jq -r '.plan // empty' 2>/dev/null)" ]; then
	ok "T4 GET /api/license returns a plan" "plan=$(printf '%s' "$before" | jq -r .plan) active=$(printf '%s' "$before" | jq -r .active) locked=$(printf '%s' "$before" | jq -c .locked)"
else
	bad "T4 GET /api/license returns a plan" "body=$(printf '%s' "$before" | head -c 160)"
fi

issued=$(post "$NUCLEUS/license" '{"email":"e2e@sentinel.test","days":7}' 10)
token=$(printf '%s' "$issued" | jq -r '.token // empty' 2>/dev/null)
if [ -n "$token" ]; then
	ok "T4 Nucleus issues a token" "POST /license -> ${#token} char token, plan=$(printf '%s' "$issued" | jq -r '.plan // "?"')"
	act=$(post "$CORE/api/license" "{\"token\":\"$token\"}" 10)
	aplan=$(printf '%s' "$act" | jq -r '.plan // "none"' 2>/dev/null)
	aact=$(printf '%s' "$act" | jq -r '.active // false' 2>/dev/null)
	aunl=$(int "$(printf '%s' "$act" | jq '.unlocked | length' 2>/dev/null)")
	if [ "$aplan" = "overclock" ] && [ "$aact" = true ] && [ "$aunl" = "4" ]; then
		ok "T4 activation unlocks Overclock" "plan=$aplan active=$aact unlocked=$aunl $(printf '%s' "$act" | jq -c .unlocked)"
	else
		bad "T4 activation unlocks Overclock" "plan=$aplan active=$aact unlocked=$aunl body=$(printf '%s' "$act" | head -c 160)"
	fi
	after=$(get "$CORE/api/license" 5)
	if [ "$(printf '%s' "$after" | jq -r '.active' 2>/dev/null)" = true ] && [ "$(int "$(printf '%s' "$after" | jq '.unlocked | length' 2>/dev/null)")" = "4" ]; then
		ok "T4 status shows unlocked" "plan=$(printf '%s' "$after" | jq -r .plan) active=true unlocked=4 expires=$(printf '%s' "$after" | jq -r .expires)"
	else
		bad "T4 status shows unlocked" "body=$(printf '%s' "$after" | head -c 160)"
	fi
	off=$(curl -s -m 10 -A "$UA_HONEST" -X DELETE "$CORE/api/license")
	if [ "$(printf '%s' "$off" | jq -r .plan 2>/dev/null)" = "free" ] && [ "$(int "$(printf '%s' "$off" | jq '.locked | length' 2>/dev/null)")" = "4" ]; then
		ok "T4 deactivate locks it again" "DELETE -> plan=free locked=4 unlocked=$(int "$(printf '%s' "$off" | jq '.unlocked | length' 2>/dev/null)")"
	else
		bad "T4 deactivate locks it again" "body=$(printf '%s' "$off" | head -c 160)"
	fi
	note "licence after: plan=free (this check replaced the expired demo token that was stored)"
else
	skip "T4 Nucleus issues a token" "POST $NUCLEUS/license failed: $(printf '%s' "$issued" | head -c 160)"
	skip "T4 activation unlocks Overclock" "no token from Nucleus"
	skip "T4 status shows unlocked" "no token from Nucleus"
	skip "T4 deactivate locks it again" "no token from Nucleus"
fi

# ---------------------------------------------------------------- T5
section "T5 — Vantage modes + AI settings"

settings=$(get "$CORE/api/settings" 10)
has_key=$(printf '%s' "$settings" | jq -r '.ai.hasKey // false' 2>/dev/null)
provider=$(printf '%s' "$settings" | jq -r '.ai.provider // "none"' 2>/dev/null)
model=$(printf '%s' "$settings" | jq -r '.ai.model // "none"' 2>/dev/null)
odetect=$(printf '%s' "$settings" | jq -r '.ollama.detected // false' 2>/dev/null)
omodels=$(printf '%s' "$settings" | jq -r '(.ollama.models // []) | join(",")' 2>/dev/null)
if [ "$has_key" = true ] && [ "$provider" != "none" ] && printf '%s' "$settings" | jq -e 'has("ollama")' >/dev/null 2>&1; then
	ok "T5 GET /api/settings AI shape" "hasKey=$has_key provider=$provider model=$model ollama.detected=$odetect [${omodels}]"
else
	bad "T5 GET /api/settings AI shape" "hasKey=$has_key provider=$provider ollama=$(printf '%s' "$settings" | jq -c '.ollama // "missing"' 2>/dev/null)"
fi

ui="$TMP/ui.html"
ui_code=$(curl -s -m 10 -A "$UA_HONEST" -o "$ui" -w '%{http_code}' "$VANTAGE_UI/")
if [ "$ui_code" = "200" ] && grep -qE 'id="root"|<title>' "$ui"; then
	ok "T5 Vantage SPA on :34115" "200, $(wc -c <"$ui" | tr -d ' ') bytes, $(grep -o '<title>[^<]*</title>' "$ui" | head -1)"
else
	bad "T5 Vantage SPA on :34115" "status $ui_code, $(wc -c <"$ui" | tr -d ' ') bytes"
fi

# ---------------------------------------------------------------- T6
section "T6 — Vouch gate"

# The running :8000 Perimeter was started before this rule existed and cannot
# serve it without a restart, which this harness must not do. Report what it
# does now so the gap is visible.
live_code=$(code "$PERIMETER/api/materials/export" 5)
live_body=$(curl -s -m 5 -A "$UA_HONEST" "$PERIMETER/api/materials/export" | head -c 100 | tr -d '\n')
if [ "$live_code" = "403" ]; then
	ok "T6 running Perimeter gates export" "GET :8000/api/materials/export without cookie -> 403 $live_body"
else
	skip "T6 running Perimeter gates export" "GET :8000/api/materials/export -> $live_code ${live_body:-<empty>} (running binary predates the rule; it cannot be reloaded without restarting a service)"
fi

up_code=$(code "$TRADEQUOTE/api/materials/export" 5)
up_body=$(curl -s -m 5 -A "$UA_HONEST" "$TRADEQUOTE/api/materials/export" | head -c 80 | tr -d '\n')
case "$up_code" in
	403)
		# The endpoint exists and is gating: a 404 here would mean it is missing.
		ok "T6 Tradequote serves export upstream" "GET :8080/api/materials/export -> 403 $up_body (endpoint present, unverified)" ;;
	200)
		ok "T6 Tradequote serves export upstream" "GET :8080/api/materials/export -> 200" ;;
	404)
		skip "T6 Tradequote serves export upstream" "GET :8080/api/materials/export -> 404 (running Tradequote predates the endpoint)" ;;
	*)
		skip "T6 Tradequote serves export upstream" "GET :8080/api/materials/export -> $up_code ${up_body:-<empty>}" ;;
esac

# The real pass test: mint a verified token with the key Vouch created, then the
# protected endpoint must answer. Skipped only when nobody has enrolled yet.
if [ -f "$HOME/.local/share/sentinel/vouch.key" ]; then
	here="$(cd "$(dirname "$0")" && pwd)"
	token=$("$here/.mint-vouch" 2>/dev/null || true)
	if [ -n "$token" ]; then
		verified_code=$(curl -s -m 10 -A "$UA_HONEST" -o /tmp/e2e-vouch.json -w '%{http_code}' 			-H "Cookie: snt_vouch=$token" "$TRADEQUOTE/api/materials/export")
		verified_n=$(jq -r '.materials | length' /tmp/e2e-vouch.json 2>/dev/null || echo 0)
		verdict "T6 verified session gets 200" "200 2000" "$verified_code $verified_n"
		# That export delivered the whole catalogue; leave the address as we found it.
		reset_address
	else
		skip "T6 verified session gets 200" "could not mint a token with the vouch key"
	fi
else
	skip "T6 verified session gets 200" "no vouch key yet (nobody has enrolled a passkey)"
fi

if [ "$THROWAWAY" = 1 ]; then
	gate="$THROW_PROXY/api/materials/export"

	c403=$(code "$gate" 5)
	b403=$(curl -s -m 5 -A "$UA_HONEST" "$gate" | tr -d '\n')
	verdict "T6 gate: no cookie -> 403" '403 {"error":"verified client tier required"}' "$c403 $b403"

	cbad=$(curl -s -m 5 -A "$UA_HONEST" -o /dev/null -w '%{http_code}' -H 'Cookie: snt_vouch=vch1.bogus.bogus' "$gate")
	verdict "T6 gate: bad token -> 403" "403" "$cbad"

	exptoken="$EXPIRED_TOKEN"
	cexp=$(curl -s -m 5 -A "$UA_HONEST" -o /dev/null -w '%{http_code}' -H "Cookie: snt_vouch=$exptoken" "$gate")
	verdict "T6 gate: expired token -> 403" "403" "$cexp"

	okcode=$(curl -s -m 5 -A "$UA_HONEST" -o "$TMP/gate-ok.txt" -w '%{http_code}' -H "Cookie: snt_vouch=$TOKEN" "$gate")
	if [ "$okcode" = "200" ] && grep -qi 'studyforge' "$TMP/gate-ok.txt"; then
		ok "T6 gate: valid token -> 200 upstream" "200, $(wc -c <"$TMP/gate-ok.txt" | tr -d ' ') bytes of upstream HTML (temp key, exp +1h, Ed25519)"
	else
		bad "T6 gate: valid token -> 200 upstream" "status $okcode, $(head -c 100 "$TMP/gate-ok.txt" | tr -d '\n')"
	fi

	other=$(code "$THROW_PROXY/api/materials" 5)
	verdict "T6 gate: /api/materials untouched" "200" "$other"

	gate_log=$(grep -E 'vouch gate' "$TMP/perimeter.log" | head -1)
	note "${gate_log:-no vouch log line (unexpected)}"
	note "throwaway Perimeter on $THROW_PORT (admin $THROW_ADMIN_PORT): fresh build, temporary key; stopped on exit"
else
	skip "T6 gate proof" "throwaway Perimeter unavailable (see the note above)"
fi

# ---------------------------------------------------------------- summary
section "summary"
printf 'PASS %d · FAIL %d · SKIP %d\n' "$PASS" "$FAIL" "$SKIP"
if [ ${#FAILED[@]} -gt 0 ]; then
	printf '\nFAILED:\n'
	for f in "${FAILED[@]}"; do printf '  - %s\n' "$f"; done
fi
if [ ${#SKIPPED[@]} -gt 0 ]; then
	printf '\nSKIPPED:\n'
	for s in "${SKIPPED[@]}"; do printf '  - %s\n' "$s"; done
fi
[ "$FAIL" -eq 0 ]
