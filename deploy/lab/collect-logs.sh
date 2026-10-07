#!/usr/bin/env bash
# Bundles versions, service state and logs for a defect report. Run it straight
# after a failure, before anything else changes.
. "$(dirname "$0")/lib.sh"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
out="$work/lab-logs-$stamp"
mkdir -p "$out" "$LOG_DIR"

{
  echo "lab version: ${LAB_VERSION:-unknown}"
  echo "collected:   $stamp"
  echo "system:      $(uname -a)"
  echo "data:        $DATA_DIR"
  echo "ingest:      $TRUSTGRAPH_ENDPOINT"
  echo "collector:   $TRUSTGRAPH_COLLECTOR"
  echo "timings:     settle $LAB_SETTLE, seal every $LAB_SEAL_INTERVAL"
  for program in ingest collector mock; do
    if pid="$(running_pid "$program")"; then echo "$program: running, pid $pid"; else echo "$program: not running"; fi
  done
  if healthy; then echo "health:      ok"; else echo "health:      no answer"; fi
} > "$out/state.txt"
for program in ingest collector mock; do
  [ -f "$(log_file "$program")" ] && cp "$(log_file "$program")" "$out/$program.log"
done
# File names and sizes only: evidence content and keys stay where they are.
if [ -d "$DATA_DIR" ]; then
  (cd "$DATA_DIR" && find . -type f -exec ls -l {} \; | awk '{print $5, $NF}' | sort -k2) > "$out/files.txt" 2>&1 || true
fi
if [ -f "$LAB_ENV_OUT" ]; then
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  "$LAB_BIN/audit-verify" > "$out/verify.txt" 2>&1 || true
  "$LAB_BIN/auditd" completeness --tenant "$TENANT" > "$out/completeness.txt" 2>&1 || true
  "$LAB_BIN/auditd" findings --tenant "$TENANT" --all > "$out/findings.txt" 2>&1 || true
  "$LAB_BIN/auditd" connector list --tenant "$TENANT" > "$out/connectors.txt" 2>&1 || true
fi

bundle="$LOG_DIR/lab-logs-$stamp.tar.gz"
tar -czf "$bundle" -C "$work" "lab-logs-$stamp"
say "wrote $bundle"
