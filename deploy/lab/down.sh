#!/usr/bin/env bash
# Stops the lab and removes everything it created, so the next run starts
# from nothing. Collected log bundles are kept.
. "$(dirname "$0")/lib.sh"

if pid="$(service_pid)"; then
  kill "$pid" 2>/dev/null || true
  for _ in $(seq 1 100); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -9 "$pid" 2>/dev/null || true
    say "the service did not stop when asked and was killed"
  fi
fi

# Evidence files are read-only by design; make them removable first.
if [ -d "$DATA_DIR" ]; then
  chmod -R u+w "$DATA_DIR"
  rm -rf "$DATA_DIR"
fi
rm -rf "$RUN_DIR"
rm -f "$LAB_ENV_OUT" "$SERVICE_LOG"

left=""
[ -e "$DATA_DIR" ] && left="$left $DATA_DIR"
[ -e "$LAB_ENV_OUT" ] && left="$left $LAB_ENV_OUT"
if port_in_use; then left="$left port:$lab_port"; fi
if [ -n "$left" ]; then
  fail "still present:$left"
  exit 1
fi
say "lab: nothing left"
