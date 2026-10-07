#!/usr/bin/env bash
# Checks that this machine can run the lab. Prints every problem, then exits
# non-zero if there was one. Fix what it reports and run it again.
. "$(dirname "$0")/lib.sh"

problems=0
ok() { say "ok    $*"; }
bad() { fail "$*"; problems=$((problems + 1)); }

for tool in auditd audit-verify audit-sample; do
  if [ ! -x "$LAB_BIN/$tool" ]; then
    bad "$tool is not in $LAB_BIN. In a bundle it ships in bin/; in the repository run: make build"
  elif ! "$LAB_BIN/$tool" -h >/dev/null 2>&1 && [ "$tool" != audit-sample ]; then
    bad "$tool does not run on this machine (wrong operating system or architecture?)"
  else
    ok "$tool is present"
  fi
done

if command -v curl >/dev/null 2>&1; then ok "curl is installed"; else bad "curl is not installed"; fi

if service_pid >/dev/null; then
  bad "the lab is already running (pid $(service_pid)). Run down.sh first."
elif port_in_use; then
  bad "port $lab_port on $lab_host is already in use; change LAB_LISTEN in .env"
else
  ok "port $lab_port is free"
fi

parent="$(dirname "$DATA_DIR")"
if mkdir -p "$parent" 2>/dev/null && [ -w "$parent" ]; then
  ok "$parent is writable"
  disk_gb="$(df -Pk "$parent" | awk 'NR==2 {print int($4 / 1024 / 1024)}')"
  if [ "$disk_gb" -ge "$LAB_MIN_DISK_GB" ]; then
    ok "${disk_gb} GB of disk free"
  else
    bad "${disk_gb} GB of disk free; the lab needs ${LAB_MIN_DISK_GB} GB"
  fi
else
  bad "$parent cannot be written to; change LAB_DATA_DIR in .env"
fi

if [ -e "$DATA_DIR" ]; then
  bad "$DATA_DIR already exists, so this would not be a clean start. Run down.sh first."
else
  ok "no data left from an earlier run"
fi

if [ "$problems" -gt 0 ]; then
  say "preflight: $problems problem(s)"
  exit 1
fi
say "preflight: passed"
