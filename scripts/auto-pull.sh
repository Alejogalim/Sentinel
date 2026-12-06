#!/usr/bin/env bash
# Pull the lead's work automatically.
#
# Runs from a scheduler with no model in the loop: fetch, and if origin/main has
# commits we do not have, merge them into the current branch, build, run the
# packages that matter, and push the merge back. A conflict aborts the merge and
# leaves the tree exactly as it was, because a half-merged demo tree is worse
# than a stale one.
#
# Exit 0 = nothing to do or cleanly merged. Non-zero = a human must look.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
log="${AUTOPULL_LOG:-/tmp/sentinel-autopull.log}"

# One run at a time: a merge plus tests can outlast the 5-minute tick, and two
# runs merging into the same tree is how a demo checkout gets corrupted.
lock="/tmp/sentinel-autopull.lock"
if ! mkdir "$lock" 2>/dev/null; then
	exit 0
fi
trap 'rmdir "$lock" 2>/dev/null' EXIT
stamp() { date -u +%FT%TZ; }

# alert shows a Notification Center banner AND a small dialog that dismisses
# itself. The message travels through the environment so a commit subject with
# quotes cannot break the AppleScript. Silent where osascript does not exist.
alert() {
	command -v osascript >/dev/null 2>&1 || return 0
	AUTOPULL_MSG="$1" osascript \
		-e 'display notification (system attribute "AUTOPULL_MSG") with title "Sentinel auto-pull"' \
		>/dev/null 2>&1 || true
	# The dialog is the part that cannot be missed; it gives up on its own so a
	# merge never blocks on a click.
	AUTOPULL_MSG="$1" osascript \
		-e 'display dialog (system attribute "AUTOPULL_MSG") with title "Sentinel auto-pull" buttons {"OK"} default button 1 giving up after 10' \
		>/dev/null 2>&1 &
}

say() {
	printf '[%s] %s\n' "$(stamp)" "$*" | tee -a "$log"
}

export PATH="$HOME/sdk/go/bin:$HOME/go/bin:$(npm prefix -g 2>/dev/null)/bin:$PATH"

branch="$(git rev-parse --abbrev-ref HEAD)"
if [ "$branch" = "HEAD" ]; then
	say "detached HEAD; nothing to pull"
	exit 2
fi

if ! git fetch --all --prune -q 2>>"$log"; then
	say "fetch failed (offline?); will retry"
	exit 0
fi

behind="$(git rev-list --count "HEAD..origin/main" 2>/dev/null || echo 0)"
if [ "$behind" -eq 0 ]; then
	exit 0
fi

say "$behind new commit(s) on origin/main; merging into $branch"
git log --oneline "HEAD..origin/main" | head -10 | sed 's/^/    /' >>"$log"

if ! git merge --no-edit origin/main >>"$log" 2>&1; then
	git merge --abort 2>/dev/null || true
	say "CONFLICT: merge aborted, tree left as it was (needs a human)"
	alert "Merge conflict on $branch — auto-pull stopped, tree left as it was."
	exit 1
fi

say "merged cleanly"
newest="$(git log --oneline -1 | cut -c1-60)"

# Build and the packages closest to the merge surface. A failure is reported but
# does not undo the merge: a broken build with the lead's code present is easier
# to fix than a reverted history.
build_state="build ok"
if go build ./... >>"$log" 2>&1; then
	say "go build: ok"
else
	build_state="BUILD FAILED"
	say "go build: FAILED (see $log)"
fi

test_state="tests ok"
if go test ./internal/store/ ./internal/perimeter/ ./internal/maze/ ./internal/vouch/ ./internal/tripwire/ ./internal/witness/ ./internal/lineup/ -timeout 240s >>"$log" 2>&1; then
	say "tests: ok"
else
	test_state="TESTS FAILED"
	say "tests: FAILED (see $log)"
fi

# Keep the remote branch in step with the merge we just made.
if git rev-parse --abbrev-ref --symbolic-full-name '@{u}' >/dev/null 2>&1; then
	if git push -q 2>>"$log"; then
		say "pushed the merge to $(git rev-parse --abbrev-ref '@{u}')"
	else
		say "push failed (see $log)"
	fi
fi

alert "Merged $behind commit(s) from origin/main — $build_state, $test_state.
Newest: $newest"

say "done"
