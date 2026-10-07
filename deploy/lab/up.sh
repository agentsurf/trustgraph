#!/usr/bin/env bash
# Starts the lab and waits until it answers.
. "$(dirname "$0")/lib.sh"

say "lab version   ${LAB_VERSION:-unknown}"
say "data          $DATA_DIR"
say "ingest        $TRUSTGRAPH_ENDPOINT"
say "lab timings   settle $LAB_SETTLE, seal every $LAB_SEAL_INTERVAL (compressed for testing)"

if pid="$(service_pid)"; then
  fail "the lab is already running (pid $pid). Run down.sh first."
  exit 1
fi
if port_in_use; then
  fail "port $lab_port on $lab_host is already in use; change LAB_LISTEN in .env"
  exit 1
fi
if [ ! -x "$LAB_BIN/auditd" ]; then
  fail "auditd is not in $LAB_BIN; run preflight.sh"
  exit 1
fi

mkdir -p "$RUN_DIR" "$LOG_DIR"
nohup "$LAB_BIN/auditd" all >> "$SERVICE_LOG" 2>&1 &
echo $! > "$PID_FILE"

# Health is checked, not waited for.
for _ in $(seq 1 100); do
  if healthy; then
    say "service       healthy (pid $(cat "$PID_FILE")), log in $SERVICE_LOG"
    say "lab: up"
    exit 0
  fi
  if ! service_pid >/dev/null; then
    break
  fi
  sleep 0.2
done

fail "the service did not become healthy. Last lines of its log:"
tail -n 20 "$SERVICE_LOG" >&2 || true
if pid="$(service_pid)"; then kill "$pid" 2>/dev/null || true; fi
rm -f "$PID_FILE"
exit 1
