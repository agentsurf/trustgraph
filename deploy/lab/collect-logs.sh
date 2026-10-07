#!/usr/bin/env bash
# Bundles versions, service state and logs for a defect report.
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
  docker version --format 'docker:      {{.Server.Version}}' 2>&1 || true
  echo "compose:     $(docker compose version --short 2>&1 || true)"
} > "$out/versions.txt"
compose ps --all > "$out/services.txt" 2>&1 || true
compose logs --no-color --timestamps > "$out/logs.txt" 2>&1 || true

bundle="$LOG_DIR/lab-logs-$stamp.tar.gz"
tar -czf "$bundle" -C "$work" "lab-logs-$stamp"
say "wrote $bundle"
