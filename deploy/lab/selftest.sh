#!/usr/bin/env bash
# Runs the lab scripts for real, in a temporary directory and on a free port:
# clean start, seed, smoke, teardown, and the ways each can fail.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
port="$(free_port)"
collector_port="$(free_port)"
api_port="$(free_port)"
mock_port="$(free_port)"

export LAB_ENV_FILE="$work/lab-settings.env"
export LAB_RUN_DIR="$work/run" LAB_LOG_DIR="$work/logs" LAB_ENV_OUT="$work/lab.env"
sed -e "s|^LAB_DATA_DIR=.*|LAB_DATA_DIR=$work/data|" \
    -e "s|^LAB_LISTEN=.*|LAB_LISTEN=127.0.0.1:$port|" \
    -e "s|^LAB_COLLECTOR=.*|LAB_COLLECTOR=127.0.0.1:$collector_port|" \
    -e "s|^LAB_API=.*|LAB_API=127.0.0.1:$api_port|" \
    -e "s|^LAB_MOCK=.*|LAB_MOCK=127.0.0.1:$mock_port|" \
    -e "s|^LAB_PULL_INTERVAL=.*|LAB_PULL_INTERVAL=200ms|" \
    -e "s|^LAB_CHECK_EVERY=.*|LAB_CHECK_EVERY=500ms|" \
    -e "s|^LAB_SOURCE_SILENT_AFTER=.*|LAB_SOURCE_SILENT_AFTER=5s|" \
    -e "s|^LAB_VOLUME_WINDOW=.*|LAB_VOLUME_WINDOW=5s|" \
    -e "s|^LAB_DEFAULT_HORIZON=.*|LAB_DEFAULT_HORIZON=1s|" \
    -e "s|^LAB_CREDENTIAL_REFRESH=.*|LAB_CREDENTIAL_REFRESH=200ms|" \
    -e "s|^LAB_GRACE=.*|LAB_GRACE=2s|" \
    -e "s|^LAB_SILENT_AFTER=.*|LAB_SILENT_AFTER=2s|" \
    -e "s|^LAB_SETTLE=.*|LAB_SETTLE=300ms|" \
    -e "s|^LAB_SEAL_INTERVAL=.*|LAB_SEAL_INTERVAL=100ms|" \
    "$LAB_DIR/.env.example" > "$LAB_ENV_FILE"

cleanup() {
  "$LAB_DIR/down.sh" >/dev/null 2>&1 || true
  [ -n "${listener:-}" ] && kill "$listener" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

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
check() {
  local name="$1"; shift
  if "$@"; then printf 'ok    %s\n' "$name"; else printf 'FAIL  %s\n' "$name"; failures=$((failures + 1)); fi
}

# A demo run with the credential the mock provider issued; its chain should
# reach the grant by a credential edge.
grant_chain() {
  local out run
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  out="$("$LAB_DIR/demo-agent.sh" --agent-id crm-helper --owner pat@lab.example --credential cred-crm-helper)" || { printf '%s\n' "$out"; return 1; }
  run="$(printf '%s\n' "$out" | sed -n 's/^run_event=//p')"
  for _ in $(seq 1 100); do
    out="$(curl --silent --max-time 5 -H "Authorization: Bearer $TOKEN" "$API/v1/chains?event=$run")"
    if printf '%s' "$out" | grep -q '"class":"iam.grant"'; then
      printf '%s' "$out" | grep -o '"method":"credential"' | head -n 1
      return 0
    fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
gap_chain() {
  local out call
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  out="$("$LAB_DIR/demo-agent.sh" --integration legacy-erp)" || { printf '%s\n' "$out"; return 1; }
  call="$(printf '%s\n' "$out" | sed -n 's/^tool_call_event=//p')"
  for _ in $(seq 1 100); do
    out="$(curl --silent --max-time 5 -H "Authorization: Bearer $TOKEN" "$API/v1/chains?event=$call")"
    if printf '%s' "$out" | grep -q '"gap":true'; then printf '%s' "$out" | grep -o '"gap":true[^}]*'; return 0; fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
silence_found() {
  local out
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  for _ in $(seq 1 150); do
    out="$(auditd findings --tenant "$TENANT" 2>&1 || true)"
    if printf '%s' "$out" | grep -q 'source idp has gone quiet'; then printf '%s\n' "$out"; return 0; fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
silence_resolved() {
  local out
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  for _ in $(seq 1 150); do
    out="$(auditd findings --tenant "$TENANT" --all 2>&1 | grep 'source idp' || true)"
    if printf '%s' "$out" | grep -q 'reporting again' && ! printf '%s' "$out" | grep -q '\[open\]'; then printf '%s\n' "$out"; return 0; fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
pack_now() {
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  local now
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  curl --silent --max-time 5 -H "Authorization: Bearer $TOKEN" "$API/v1/questions/attestation?from=2020-01-01T00:00:00Z&to=$now" > "$work/pack.json" || return 1
  audit-verify --pack "$work/pack.json"
}
effect_chain() {
  local out call
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  out="$("$LAB_DIR/demo-agent.sh" "$@")" || { printf '%s\n' "$out"; return 1; }
  call="$(printf '%s\n' "$out" | sed -n 's/^tool_call_event=//p')"
  for _ in $(seq 1 100); do
    out="$(curl --silent --max-time 5 -H "Authorization: Bearer $TOKEN" "$API/v1/chains?event=$call")"
    if printf '%s' "$out" | grep -q '"class":"record.effect"'; then printf '%s' "$out" | grep -o '"method":"[a-z-]*"' | sort -u | tr '\n' ' '; return 0; fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
correction_found() {
  local out
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  for _ in $(seq 1 150); do
    out="$(auditd findings --tenant "$TENANT" 2>&1 || true)"
    if printf '%s' "$out" | grep -q 'correction  event'; then printf '%s\n' "$out"; return 0; fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
retention_held() {
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  auditd retention set --tenant "$TENANT" --class execution --keep 1s >/dev/null || return 1
  auditd hold place --tenant "$TENANT" --from 2020-01-01T00:00:00Z --to 2099-01-01T00:00:00Z --reason "selftest" > "$work/hold.env" || return 1
  sleep 2
  auditd retention run --tenant "$TENANT"
}
retention_released() {
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  auditd hold release --tenant "$TENANT" --id "$(sed -n 's/^hold_id=//p' "$work/hold.env")" >/dev/null || return 1
  auditd retention run --tenant "$TENANT"
}
verify_now() {
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  audit-verify --tenant "$TENANT"
}
ocsf_export() {
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  curl --silent --max-time 10 -H "Authorization: Bearer $TOKEN" "$API/v1/export?format=ocsf" > "$work/day.ocsf.jsonl" || return 1
  audit-verify --ocsf "$work/day.ocsf.jsonl"
}
project_now() {
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  # The index is written while this runs; ask until the two agree.
  for _ in $(seq 1 20); do
    if out="$(auditd project --tenant "$TENANT" 2>&1)"; then printf '%s\n' "$out"; return 0; fi
    sleep 0.5
  done
  printf '%s\n' "$out"
  return 1
}
orphan_found() {
  local out
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  "$LAB_DIR/identity.sh" orphan-agent >/dev/null || return 1
  for _ in $(seq 1 100); do
    out="$(auditd findings --tenant "$TENANT" 2>&1 || true)"
    if printf '%s' "$out" | grep -q 'batch-bot'; then printf '%s\n' "$out"; return 0; fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}

# Before anything is running.
expect "preflight passes on a clean machine" 0 "preflight: passed" "$LAB_DIR/preflight.sh"
mkdir "$work/empty"
LAB_BIN="$work/empty" expect "preflight names a missing binary" 1 "auditd is not in" "$LAB_DIR/preflight.sh"
expect "seed refuses when the lab is not running" 1 "Run up.sh first" "$LAB_DIR/seed.sh"
expect "smoke refuses when the lab is not seeded" 1 "Run seed.sh first" "$LAB_DIR/smoke.sh"
expect "identity refuses when the lab is not seeded" 1 "Run seed.sh first" "$LAB_DIR/identity.sh" grants-basic
expect "down on a clean machine is fine" 0 "lab: nothing left" "$LAB_DIR/down.sh"

# Something else holds the port. It accepts and closes, as a real server would.
python3 - "$port" <<'PY' &
import socket, sys
s = socket.socket()
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(16)
while True:
    s.accept()[0].close()
PY
listener=$!
disown "$listener"
sleep 0.5
expect "preflight reports the port in use" 1 "127.0.0.1:$port, for ingest, is already in use" "$LAB_DIR/preflight.sh"
expect "up refuses when the port is in use" 1 "already in use" "$LAB_DIR/up.sh"
check "a refused start leaves no data behind" [ ! -e "$work/data" ]
check "a refused start leaves no process behind" sh -c "! '$LAB_DIR/ctl.sh' status | grep -q 'running (pid'"
kill "$listener" 2>/dev/null || true
listener=""
sleep 0.5

# Two full runs from clean must behave the same.
for run in 1 2; do
  expect "run $run: preflight" 0 "preflight: passed" "$LAB_DIR/preflight.sh"
  expect "run $run: up" 0 "lab: up" "$LAB_DIR/up.sh"
  expect "run $run: up again is refused" 1 "already running" "$LAB_DIR/up.sh"
  expect "run $run: preflight sees it running" 1 "already running" "$LAB_DIR/preflight.sh"
  expect "run $run: the collector waits for its credential" 1 "Run seed.sh first" "$LAB_DIR/ctl.sh" collector start
  expect "run $run: seed" 0 "lab: seeded" "$LAB_DIR/seed.sh"
  expect "run $run: both programs are running" 0 "collector    running" "$LAB_DIR/ctl.sh" status
  expect "run $run: the mock sources are running" 0 "mock    running" "$LAB_DIR/ctl.sh" status
  first="$(grep '^export TENANT=' "$LAB_ENV_OUT")"
  expect "run $run: seed again changes nothing" 0 "already seeded" "$LAB_DIR/seed.sh"
  check "run $run: the tenant is the same after seeding twice" [ "$first" = "$(grep '^export TENANT=' "$LAB_ENV_OUT")" ]
  check "run $run: lab.env is private to the user" [ "$(stat -f %Lp "$LAB_ENV_OUT" 2>/dev/null || stat -c %a "$LAB_ENV_OUT")" = 600 ]
  expect "run $run: smoke" 0 "smoke: passed" "$LAB_DIR/smoke.sh"
  expect "run $run: smoke again" 0 "smoke: passed" "$LAB_DIR/smoke.sh"
  expect "run $run: collect-logs" 0 "lab-logs-" "$LAB_DIR/collect-logs.sh"
  bundle="$(ls "$LAB_LOG_DIR"/lab-logs-*.tar.gz | tail -n 1)"
  listing="$(tar -tzf "$bundle")"
  for part in state.txt ingest.log collector.log mock.log files.txt verify.txt connectors.txt; do
    check "run $run: the bundle holds $part" grep -q "$part" <<<"$listing"
  done
  check "run $run: the bundle does not hold the token" sh -c "! tar -xzOf '$bundle' | grep -q tge_"
  # The identity scripts: a grant pulled from the mock provider joins a run's chain.
  expect "run $run: identity refuses a script it does not know" 2 "usage: identity.sh" "$LAB_DIR/identity.sh" nothing
  expect "run $run: identity needs grants-basic first" 1 "play grants-basic first" "$LAB_DIR/identity.sh" owner-leaves
  expect "run $run: kill the mock sources" 0 "mock: killed" "$LAB_DIR/ctl.sh" mock kill
  expect "run $run: identity refuses when the mock is down" 1 "ctl.sh mock start" "$LAB_DIR/identity.sh" grants-basic
  expect "run $run: start the mock sources" 0 "mock: started" "$LAB_DIR/ctl.sh" mock start
  expect "run $run: identity grants-basic" 0 "identity: grants-basic written" "$LAB_DIR/identity.sh" grants-basic
  expect "run $run: a script is played once" 1 "already played" "$LAB_DIR/identity.sh" grants-basic
  expect "run $run: a run under the grant begins its chain at the grant" 0 "credential" grant_chain
  expect "run $run: an agent with no owner raises a finding on its own" 0 "no_owner" orphan_found
  # Coverage: a call into a system with no audit interface shows as a gap,
  # and a source that stops answering is found and then seen to recover.
  expect "run $run: a chain into an uncovered system holds a gap node" 0 '"reason":"no_audit_interface"' gap_chain
  expect "run $run: stop the mock sources" 0 "mock: stopped" "$LAB_DIR/ctl.sh" mock stop
  expect "run $run: the silent source is found" 0 "source idp has gone quiet" silence_found
  expect "run $run: a pack made meanwhile is provisional, and verifies" 0 "PROVISIONAL" pack_now
  expect "run $run: start the mock sources again" 0 "mock: started" "$LAB_DIR/ctl.sh" mock start
  expect "run $run: the silence finding is resolved" 0 "the source is reporting again" silence_resolved
  # Effects: the outbox, the join ladder, and a late contradiction.
  expect "run $run: a rolled-back change leaves no row and no record" 0 "outbox_rows=0" "$LAB_DIR/demo-outbox.sh" --rollback
  expect "run $run: demo-outbox refuses a flag it does not know" 2 "usage: demo-outbox.sh" "$LAB_DIR/demo-outbox.sh" --maybe
  expect "run $run: vendor refuses a script it does not know" 2 "usage: vendor.sh" "$LAB_DIR/vendor.sh" nothing
  expect "run $run: a change the vendor echoes is joined exactly" 0 '"method":"native-reference"' effect_chain --vendor echo
  expect "run $run: a silent change is joined by actor and time" 0 '"method":"actor-time"' effect_chain --vendor silent --competing 1
  expect "run $run: the vendor's late record" 0 "late-contradiction written" "$LAB_DIR/vendor.sh" late-contradiction
  expect "run $run: the contradiction raises a correction" 0 "correction  event" correction_found
  # Retention, export and the columnar projection.
  expect "run $run: retention under a hold removes nothing" 0 "kept under hold" retention_held
  expect "run $run: released, the rule removes and leaves tombstones" 0 "a signed tombstone stands in its place" retention_released
  expect "run $run: the verifier accounts for the tombstones" 0 "each with a signed tombstone in its place" verify_now
  expect "run $run: an OCSF export validates" 0 "OCSF validation passed" ocsf_export
  expect "run $run: the columnar projection agrees with the index" 0 "agree on all" project_now
  # Taking one program away and bringing it back, as the human tests do.
  expect "run $run: kill the collector" 0 "collector: killed" "$LAB_DIR/ctl.sh" collector kill
  expect "run $run: status shows it gone" 0 "collector    not running" "$LAB_DIR/ctl.sh" status
  expect "run $run: start the collector" 0 "collector: started" "$LAB_DIR/ctl.sh" collector start
  expect "run $run: starting it twice is refused" 1 "already running" "$LAB_DIR/ctl.sh" collector start
  expect "run $run: stop ingest" 0 "ingest: stopped" "$LAB_DIR/ctl.sh" ingest stop
  expect "run $run: start ingest" 0 "ingest: started" "$LAB_DIR/ctl.sh" ingest start
  expect "run $run: smoke after the restarts" 0 "smoke: passed" "$LAB_DIR/smoke.sh"
  expect "run $run: ctl refuses a command it does not know" 2 "usage: ctl.sh" "$LAB_DIR/ctl.sh" ingest restart
  if [ "$run" = 1 ]; then
    expect "run $run: the fault suite" 0 "the identity holds for all 8 faults" "$LAB_DIR/fault-suite.sh"
    expect "run $run: smoke after the fault suite" 0 "smoke: passed" "$LAB_DIR/smoke.sh"
  fi
  if [ "$run" = 2 ]; then
    # A dead program is reported by smoke, not mistaken for a product defect.
    "$LAB_DIR/ctl.sh" collector kill >/dev/null
    expect "run $run: smoke fails clearly when the collector is dead" 1 "deployment defect" "$LAB_DIR/smoke.sh"
  fi
  expect "run $run: down" 0 "lab: nothing left" "$LAB_DIR/down.sh"
  check "run $run: the data directory is gone" [ ! -e "$work/data" ]
  check "run $run: lab.env is gone" [ ! -e "$LAB_ENV_OUT" ]
  check "run $run: collected bundles are kept" [ -f "$bundle" ]
  expect "run $run: down twice is fine" 0 "lab: nothing left" "$LAB_DIR/down.sh"
done

if [ "$failures" -gt 0 ]; then
  printf 'lab selftest: %s failure(s)\n' "$failures"
  exit 1
fi
printf 'lab selftest: passed\n'
