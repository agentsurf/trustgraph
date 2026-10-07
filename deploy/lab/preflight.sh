#!/usr/bin/env bash
# Checks that this machine can run the lab. Prints every problem, then exits
# non-zero if there was one. Fix what it reports and run it again.
. "$(dirname "$0")/lib.sh"

problems=0
ok() { say "ok    $*"; }
bad() { fail "$*"; problems=$((problems + 1)); }

if ! command -v docker >/dev/null 2>&1; then
  bad "docker is not installed. Install Docker Engine with Compose v2."
  say "preflight: 1 problem"
  exit 1
fi
ok "docker is installed"

if ! docker info >/dev/null 2>&1; then
  bad "the docker daemon is not reachable. Start Docker and run preflight again."
  say "preflight: $problems problem(s)"
  exit 1
fi
ok "the docker daemon is running"

compose_version="$(docker compose version --short 2>/dev/null || true)"
case "$compose_version" in
  2.*|v2.*|[3-9].*|v[3-9].*) ok "docker compose $compose_version" ;;
  "") bad "docker compose v2 is not installed" ;;
  *) bad "docker compose $compose_version is too old; version 2 or newer is needed" ;;
esac

mem_bytes="$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)"
mem_gb=$((mem_bytes / 1024 / 1024 / 1024))
if [ "$mem_gb" -ge "$LAB_MIN_MEMORY_GB" ]; then
  ok "${mem_gb} GB of memory available to docker"
else
  bad "docker has ${mem_gb} GB of memory; the lab needs ${LAB_MIN_MEMORY_GB} GB"
fi

disk_gb="$(df -Pk "$LAB_DIR" | awk 'NR==2 {print int($4 / 1024 / 1024)}')"
if [ "$disk_gb" -ge "$LAB_MIN_DISK_GB" ]; then
  ok "${disk_gb} GB of disk free"
else
  bad "${disk_gb} GB of disk free; the lab needs ${LAB_MIN_DISK_GB} GB"
fi

for port in ${LAB_PORTS:-}; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    bad "port $port is already in use; change it in .env"
  else
    ok "port $port is free"
  fi
done

# A wrong clock makes every time-based expectation wrong.
daemon_time="$(docker info --format '{{.SystemTime}}' 2>/dev/null || true)"
daemon_epoch="$(date -u -d "$daemon_time" +%s 2>/dev/null || date -u -j -f '%Y-%m-%dT%H:%M:%S' "${daemon_time%%.*}" +%s 2>/dev/null || echo "")"
if [ -z "$daemon_epoch" ]; then
  bad "could not read the docker daemon's clock"
else
  skew=$(( $(date -u +%s) - daemon_epoch ))
  [ "$skew" -lt 0 ] && skew=$((-skew))
  if [ "$skew" -le "$LAB_MAX_CLOCK_SKEW_SECONDS" ]; then
    ok "clocks agree (within ${skew}s)"
  else
    bad "this machine and docker disagree on the time by ${skew}s"
  fi
fi

if [ "$problems" -gt 0 ]; then
  say "preflight: $problems problem(s)"
  exit 1
fi
say "preflight: passed"
