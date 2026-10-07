#!/usr/bin/env bash
# Checks the lab scripts' own logic against a stand-in docker, so they can be
# tested on a machine with no container runtime. It does not start containers.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
export LAB_LOG_DIR="$work/logs"

# The stand-in reads its behaviour from the environment.
cat > "$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
args="$*"
case "$args" in
  "info") [ "${STUB_DAEMON:-up}" = up ] ;;
  "info --format {{.MemTotal}}") echo "${STUB_MEM:-17179869184}" ;;
  "info --format {{.SystemTime}}") date -u -r "$(( $(date -u +%s) + ${STUB_SKEW:-0} ))" +%Y-%m-%dT%H:%M:%S.000000000Z 2>/dev/null \
      || date -u -d "@$(( $(date -u +%s) + ${STUB_SKEW:-0} ))" +%Y-%m-%dT%H:%M:%S.000000000Z ;;
  "compose version --short") echo "${STUB_COMPOSE-2.29.1}" ;;
  "version --format"*) echo "docker:      27.0.0" ;;
  compose*" config --services") printf '%s' "${STUB_SERVICES:-}" ;;
  compose*" up --detach --wait") echo "up" >> "$STUB_CALLS"; [ "${STUB_UP:-ok}" = ok ] ;;
  compose*" down "*) echo "down" >> "$STUB_CALLS" ;;
  compose*" ps"*) echo "NAME STATUS" ;;
  compose*" logs"*) echo "log line" ;;
  "ps --all --quiet --filter"*) printf '%s' "${STUB_LEFT:-}" ;;
  "volume ls"*|"network ls"*) : ;;
  *) echo "stub docker: unexpected call: $args" >&2; exit 97 ;;
esac
STUB
chmod +x "$work/bin/docker"
export STUB_CALLS="$work/calls"
: > "$STUB_CALLS"

failures=0
# expect <name> <want-exit> <want-text> <command...>
expect() {
  local name="$1" want_code="$2" want_text="$3"; shift 3
  local out code=0
  out="$("$@" 2>&1)" || code=$?
  if [ "$code" -ne "$want_code" ] || ! printf '%s' "$out" | grep -qF -- "$want_text"; then
    printf 'FAIL  %s: exit %s, want %s with "%s"\n%s\n' "$name" "$code" "$want_code" "$want_text" "$out"
    failures=$((failures + 1))
  else
    printf 'ok    %s\n' "$name"
  fi
}

real_path="$PATH"
with_stub="$work/bin:$PATH"

# A PATH with the usual tools but no docker.
mkdir -p "$work/nodocker"
for tool in bash sh env dirname date df awk sed grep uname tar mktemp rm mkdir cat printf; do
  src="$(command -v "$tool" 2>/dev/null || true)"
  case "$src" in /*) ln -sf "$src" "$work/nodocker/$tool" ;; esac
done

PATH="$work/nodocker" expect "preflight: docker missing" 1 "docker is not installed" "$LAB_DIR/preflight.sh"
export PATH="$with_stub"
expect "preflight: passes" 0 "preflight: passed" "$LAB_DIR/preflight.sh"
STUB_DAEMON=down expect "preflight: daemon down" 1 "daemon is not reachable" "$LAB_DIR/preflight.sh"
STUB_COMPOSE="" expect "preflight: no compose" 1 "compose v2 is not installed" "$LAB_DIR/preflight.sh"
STUB_COMPOSE="1.29.2" expect "preflight: old compose" 1 "too old" "$LAB_DIR/preflight.sh"
STUB_MEM=2147483648 expect "preflight: low memory" 1 "the lab needs" "$LAB_DIR/preflight.sh"
STUB_SKEW=600 expect "preflight: clock skew" 1 "disagree on the time" "$LAB_DIR/preflight.sh"

# Settings are read from an env file, so each case below writes its own.
env_with() { sed "s/^$1=.*/$1=$2/" "$LAB_DIR/.env.example" > "$work/case.env"; }

env_with LAB_MIN_DISK_GB 99999999
LAB_ENV_FILE="$work/case.env" expect "preflight: low disk" 1 "of disk free; the lab needs" "$LAB_DIR/preflight.sh"

# A port in use is reported. A listener holds one open for the check.
if command -v python3 >/dev/null 2>&1; then
  python3 - "$work/port" <<'PY' &
import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
time.sleep(20)
PY
  listener=$!
  disown "$listener"
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$work/port" ] && break; sleep 0.2; done
  port="$(cat "$work/port")"
  env_with LAB_PORTS "$port"
  LAB_ENV_FILE="$work/case.env" expect "preflight: port in use" 1 "port $port is already in use" "$LAB_DIR/preflight.sh"
  kill "$listener" 2>/dev/null || true
  sleep 0.5
  LAB_ENV_FILE="$work/case.env" expect "preflight: port free again" 0 "port $port is free" "$LAB_DIR/preflight.sh"
fi

expect "up: no services at this stage" 0 "no services to start" "$LAB_DIR/up.sh"
if grep -q '^up$' "$STUB_CALLS"; then
  printf 'FAIL  up started containers with no services\n'; failures=$((failures + 1))
fi
STUB_SERVICES="minio" expect "up: services become healthy" 0 "lab: up" "$LAB_DIR/up.sh"
STUB_SERVICES="minio" STUB_UP=bad expect "up: unhealthy service" 1 "did not become healthy" "$LAB_DIR/up.sh"

expect "down: nothing left" 0 "lab: nothing left" "$LAB_DIR/down.sh"
STUB_LEFT="abc123" expect "down: leftovers reported" 1 "still present" "$LAB_DIR/down.sh"
expect "down: twice is fine" 0 "lab: nothing left" "$LAB_DIR/down.sh"

expect "collect-logs: writes a bundle" 0 "lab-logs-" "$LAB_DIR/collect-logs.sh"
if ! ls "$LAB_LOG_DIR"/lab-logs-*.tar.gz >/dev/null 2>&1; then
  printf 'FAIL  collect-logs left no bundle\n'; failures=$((failures + 1))
fi
export PATH="$real_path"

if [ "$failures" -gt 0 ]; then
  printf 'lab selftest: %s failure(s)\n' "$failures"
  exit 1
fi
printf 'lab selftest: passed\n'
