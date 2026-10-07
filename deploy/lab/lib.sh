# Shared by the lab scripts. Source it; do not run it.
#
# The lab is one binary, auditd, with its default storage: a SQLite database
# and local directories for the evidence log and the anchor. Nothing else has
# to be installed.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Settings come from .env, falling back to .env.example.
ENV_FILE="${LAB_ENV_FILE:-$LAB_DIR/.env}"
[ -f "$ENV_FILE" ] || ENV_FILE="$LAB_DIR/.env.example"
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a

# Binaries: beside the scripts in a bundle, or in the repository's bin/.
if [ -z "${LAB_BIN:-}" ]; then
  if [ -x "$LAB_DIR/bin/auditd" ]; then LAB_BIN="$LAB_DIR/bin"; else LAB_BIN="$LAB_DIR/../../bin"; fi
fi

case "$LAB_DATA_DIR" in
  /*) DATA_DIR="$LAB_DATA_DIR" ;;
  *) DATA_DIR="$LAB_DIR/${LAB_DATA_DIR#./}" ;;
esac
RUN_DIR="${LAB_RUN_DIR:-$LAB_DIR/run}"
LOG_DIR="${LAB_LOG_DIR:-$LAB_DIR/logs}"
PID_FILE="$RUN_DIR/auditd.pid"
LAB_ENV_OUT="${LAB_ENV_OUT:-$LAB_DIR/lab.env}"
SERVICE_LOG="$LOG_DIR/auditd.log"

export TRUSTGRAPH_DATA_DIR="$DATA_DIR"
export TRUSTGRAPH_LISTEN="$LAB_LISTEN"
export TRUSTGRAPH_ENDPOINT="http://$LAB_LISTEN"
export TRUSTGRAPH_SETTLE="$LAB_SETTLE"
export TRUSTGRAPH_SEAL_INTERVAL="$LAB_SEAL_INTERVAL"

say() { printf '%s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; }

lab_host="${LAB_LISTEN%:*}"
lab_port="${LAB_LISTEN##*:}"

port_in_use() { (exec 3<>"/dev/tcp/$lab_host/$lab_port") 2>/dev/null; }

healthy() { curl --silent --fail --max-time 2 "$TRUSTGRAPH_ENDPOINT/healthz" >/dev/null 2>&1; }

# The pid of the lab's service, if it is running.
service_pid() {
  [ -f "$PID_FILE" ] || return 1
  local pid
  pid="$(cat "$PID_FILE")"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
  printf '%s' "$pid"
}
