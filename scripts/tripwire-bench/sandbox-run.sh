#!/usr/bin/env bash
# One agent run, sandboxed: the agent sees the system and its own toolchain, and
# only the folders it was given.
#
# Measured on 2026-12-08 (/tmp/cat), which is why each part is here:
#   - `--ro-bind /run /run` is required. Without it /etc/resolv.conf's
#     systemd-resolved symlink into /run dangles and every model call fails with
#     a DNS error that reads like a network outage.
#   - auth comes from a config dir of its own (CLAUDE_CONFIG_DIR / CODEX_HOME)
#     copied from the real one, so the agent never sees the user's whole
#     ~/.claude or ~/.codex and never writes the real config.
#   - ~/go (module cache) and ~/.local/share/mise (the toolchains) are read-only
#     bindings: Go needs them to build, and nothing should change in them.
#   - GOCACHE and the npm cache go to the tmpfs: a build inside the run must not
#     touch the user's caches.
#   - the run folder is the only writable place besides the explicit --rw ones.
#   - bwrap applies mounts in the order given, so the empty /home and /tmp come
#     first and every --ro/--rw binding is placed after them; a bind before a
#     tmpfs over the same path is silently hidden by it.
#
#   sandbox-run.sh --work DIR --config DIR --config-dest DIR \
#       [--ro DIR]... [--rw DIR]... -- CMD...
#
# Exit status is the sandboxed command's, or 3 when bwrap is missing (there is no
# unsandboxed fallback: a copy agent that could read the whole repo would measure
# nothing).
set -u

WORK=""; CONFIG=""; CONFIG_DEST=""; RO=(); RW=()
while [ $# -gt 0 ]; do
  case "$1" in
    --work) WORK=$2; shift 2 ;;
    --config) CONFIG=$2; shift 2 ;;
    --config-dest) CONFIG_DEST=$2; shift 2 ;;
    --ro) RO+=("$2"); shift 2 ;;
    --rw) RW+=("$2"); shift 2 ;;
    --) shift; break ;;
    *) echo "sandbox-run: unknown argument $1" >&2; exit 2 ;;
  esac
done

if [ -z "$WORK" ] || [ -z "$CONFIG" ] || [ -z "$CONFIG_DEST" ] || [ $# -eq 0 ]; then
  echo "usage: sandbox-run.sh --work DIR --config DIR --config-dest DIR [--ro DIR]... [--rw DIR]... -- CMD..." >&2
  exit 2
fi
if ! command -v bwrap >/dev/null 2>&1; then
  echo "sandbox-run: bwrap is not installed; refusing to run an agent unsandboxed" >&2
  exit 3
fi
WORK=$(cd "$WORK" && pwd -P) || exit 2
CONFIG=$(cd "$CONFIG" && pwd -P) || exit 2
HOME_REAL=${HOME:?}

EXTRA=()
for path in ${RO[@]+"${RO[@]}"}; do
  [ -n "$path" ] && [ -e "$path" ] && EXTRA+=(--ro-bind "$path" "$path")
done
for path in ${RW[@]+"${RW[@]}"}; do
  [ -n "$path" ] && [ -e "$path" ] && EXTRA+=(--bind "$path" "$path")
done

exec bwrap \
  --ro-bind /usr /usr \
  --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 \
  --ro-bind-try /bin /bin --ro-bind-try /sbin /sbin \
  --ro-bind /etc /etc \
  --ro-bind-try /opt /opt --ro-bind-try /snap /snap \
  --proc /proc --dev /dev \
  --ro-bind /run /run \
  --tmpfs /home --dir "$HOME_REAL" \
  --dir "$HOME_REAL/.local/share" \
  --tmpfs /tmp \
  --bind "$CONFIG" "$CONFIG_DEST" \
  --bind "$WORK" "$WORK" \
  "${EXTRA[@]}" \
  --chdir "$WORK" \
  --setenv HOME "$HOME_REAL" \
  --setenv PATH "$PATH" \
  --setenv GOCACHE /tmp/go-build \
  --setenv GOTOOLCHAIN local \
  --setenv npm_config_cache /tmp/npm-cache \
  --setenv TERM dumb \
  -- \
  "$@"
