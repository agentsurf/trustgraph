# Shared by the lab scripts. Source it; do not run it.
#
# The lab is three programs. auditd is the service, with its default storage:
# a SQLite database and local directories for the evidence log and the
# anchor. auditcol is the collector that runs beside a customer's services.
# The mock stands in for two third parties, an identity provider and an agent
# registry, whose audit logs the service pulls. Nothing else has to be
# installed.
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
# The collector's configuration: beside the scripts in a bundle, or in the repository.
if [ -f "$LAB_DIR/collector.yaml" ]; then
  COLLECTOR_CONFIG="$LAB_DIR/collector.yaml"
else
  COLLECTOR_CONFIG="$LAB_DIR/../../collector/config/node-agent.yaml"
fi

case "$LAB_DATA_DIR" in
  /*) DATA_DIR="$LAB_DATA_DIR" ;;
  *) DATA_DIR="$LAB_DIR/${LAB_DATA_DIR#./}" ;;
esac
RUN_DIR="${LAB_RUN_DIR:-$LAB_DIR/run}"
LOG_DIR="${LAB_LOG_DIR:-$LAB_DIR/logs}"
LAB_ENV_OUT="${LAB_ENV_OUT:-$LAB_DIR/lab.env}"
COLLECTOR_ENV="$RUN_DIR/collector.env"
COLLECTOR_DIR="$DATA_DIR/collector"
LINES_DIR="$DATA_DIR/lines"
MOCK_DIR="$DATA_DIR/mock"
DEMO_DB="$DATA_DIR/demo/demo.db"

export TRUSTGRAPH_DATA_DIR="$DATA_DIR"
export TRUSTGRAPH_LISTEN="$LAB_LISTEN"
export TRUSTGRAPH_API_LISTEN="$LAB_API"
export TRUSTGRAPH_ENDPOINT="http://$LAB_LISTEN"
export TRUSTGRAPH_COLLECTOR="http://$LAB_COLLECTOR"
export TRUSTGRAPH_SETTLE="$LAB_SETTLE"
export TRUSTGRAPH_SEAL_INTERVAL="$LAB_SEAL_INTERVAL"
export TRUSTGRAPH_CREDENTIAL_REFRESH="$LAB_CREDENTIAL_REFRESH"
export TRUSTGRAPH_GRACE="$LAB_GRACE"
export TRUSTGRAPH_SILENT_AFTER="$LAB_SILENT_AFTER"
export TRUSTGRAPH_PULL_INTERVAL="$LAB_PULL_INTERVAL"
export TRUSTGRAPH_CHECK_EVERY="$LAB_CHECK_EVERY"
export TRUSTGRAPH_SOURCE_SILENT_AFTER="$LAB_SOURCE_SILENT_AFTER"
export TRUSTGRAPH_VOLUME_WINDOW="$LAB_VOLUME_WINDOW"
export TRUSTGRAPH_DEFAULT_HORIZON="$LAB_DEFAULT_HORIZON"

say() { printf '%s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; }

# addr_in_use <host:port>
addr_in_use() { (exec 3<>"/dev/tcp/${1%:*}/${1##*:}") 2>/dev/null; }

healthy() {
  curl --silent --fail --max-time 2 "$TRUSTGRAPH_ENDPOINT/healthz" >/dev/null 2>&1 &&
    curl --silent --fail --max-time 2 "http://$LAB_API/healthz" >/dev/null 2>&1
}

pid_file() { printf '%s/%s.pid' "$RUN_DIR" "$1"; }
log_file() { printf '%s/%s.log' "$LOG_DIR" "$1"; }

# The pid of one of the lab's programs (ingest, collector or mock), if running.
running_pid() {
  local file pid
  file="$(pid_file "$1")"
  [ -f "$file" ] || return 1
  pid="$(cat "$file")"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
  printf '%s' "$pid"
}

start_ingest() {
  if pid="$(running_pid ingest)"; then
    fail "ingest is already running (pid $pid)"
    return 1
  fi
  if addr_in_use "$LAB_LISTEN"; then
    fail "$LAB_LISTEN is already in use; change LAB_LISTEN in .env"
    return 1
  fi
  if addr_in_use "$LAB_API"; then
    fail "$LAB_API is already in use; change LAB_API in .env"
    return 1
  fi
  mkdir -p "$RUN_DIR" "$LOG_DIR"
  nohup "$LAB_BIN/auditd" all >> "$(log_file ingest)" 2>&1 &
  echo $! > "$(pid_file ingest)"
  for _ in $(seq 1 100); do
    if healthy; then return 0; fi
    running_pid ingest >/dev/null || break
    sleep 0.2
  done
  fail "the service did not become healthy. Last lines of its log:"
  tail -n 20 "$(log_file ingest)" >&2 || true
  stop_program ingest TERM
  return 1
}

start_collector() {
  if [ ! -f "$COLLECTOR_ENV" ]; then
    fail "the collector has no credential yet. Run seed.sh first."
    return 1
  fi
  if pid="$(running_pid collector)"; then
    fail "the collector is already running (pid $pid)"
    return 1
  fi
  if addr_in_use "$LAB_COLLECTOR"; then
    fail "$LAB_COLLECTOR is already in use; change LAB_COLLECTOR in .env"
    return 1
  fi
  mkdir -p "$RUN_DIR" "$LOG_DIR" "$LINES_DIR"
  (
    set -a
    # shellcheck disable=SC1090
    . "$COLLECTOR_ENV"
    set +a
    nohup "$LAB_BIN/auditcol" --config "$COLLECTOR_CONFIG" >> "$(log_file collector)" 2>&1 &
    echo $! > "$(pid_file collector)"
  )
  for _ in $(seq 1 100); do
    if addr_in_use "$LAB_COLLECTOR"; then return 0; fi
    running_pid collector >/dev/null || break
    sleep 0.2
  done
  fail "the collector did not start. Last lines of its log:"
  tail -n 20 "$(log_file collector)" >&2 || true
  stop_program collector TERM
  return 1
}

start_mock() {
  if pid="$(running_pid mock)"; then
    fail "the mock is already running (pid $pid)"
    return 1
  fi
  if addr_in_use "$LAB_MOCK"; then
    fail "$LAB_MOCK is already in use; change LAB_MOCK in .env"
    return 1
  fi
  mkdir -p "$RUN_DIR" "$LOG_DIR" "$MOCK_DIR"
  nohup "$LAB_BIN/audit-sample" mock --listen "$LAB_MOCK" --dir "$MOCK_DIR" >> "$(log_file mock)" 2>&1 &
  echo $! > "$(pid_file mock)"
  for _ in $(seq 1 100); do
    if curl --silent --fail --max-time 2 "http://$LAB_MOCK/healthz" >/dev/null 2>&1; then return 0; fi
    running_pid mock >/dev/null || break
    sleep 0.2
  done
  fail "the mock did not start. Last lines of its log:"
  tail -n 20 "$(log_file mock)" >&2 || true
  stop_program mock TERM
  return 1
}

# stop_program <ingest|collector|mock> <TERM|KILL>
stop_program() {
  local pid
  if pid="$(running_pid "$1")"; then
    kill "-$2" "$pid" 2>/dev/null || true
    for _ in $(seq 1 100); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
      say "$1 did not stop when asked and was killed"
    fi
  fi
  rm -f "$(pid_file "$1")"
}
