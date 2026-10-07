#!/usr/bin/env bash
# Starts the lab and waits until it answers. The collector starts too once
# seed.sh has given it a credential.
. "$(dirname "$0")/lib.sh"

say "lab version   ${LAB_VERSION:-unknown}"
say "data          $DATA_DIR"
say "ingest        $TRUSTGRAPH_ENDPOINT"
say "collector     $TRUSTGRAPH_COLLECTOR"
say "read API      http://$LAB_API"
say "mock sources  http://$LAB_MOCK (identity provider and agent registry)"
say "lab timings   settle $LAB_SETTLE, seal every $LAB_SEAL_INTERVAL (compressed for testing)"

if [ ! -x "$LAB_BIN/auditd" ] || [ ! -x "$LAB_BIN/auditcol" ]; then
  fail "auditd or auditcol is not in $LAB_BIN; run preflight.sh"
  exit 1
fi
if pid="$(running_pid ingest)"; then
  fail "the lab is already running (ingest pid $pid). Run down.sh first."
  exit 1
fi
if addr_in_use "$LAB_MOCK"; then
  fail "$LAB_MOCK is already in use; change LAB_MOCK in .env"
  exit 1
fi
start_ingest
if ! start_mock; then
  stop_program ingest TERM
  chmod -R u+w "$DATA_DIR" 2>/dev/null && rm -rf "$DATA_DIR"
  exit 1
fi
say "ingest        healthy (pid $(running_pid ingest)), log in $(log_file ingest)"
if [ -f "$COLLECTOR_ENV" ]; then
  start_collector
  say "collector     listening (pid $(running_pid collector)), log in $(log_file collector)"
else
  say "collector     starts when seed.sh has given it a credential"
fi
say "mock sources  serving (pid $(running_pid mock)), log in $(log_file mock)"
say "lab: up"
