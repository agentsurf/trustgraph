#!/usr/bin/env bash
# The fault suite. For each fault: run a steady load through the SDK and the
# collector, break one thing while it runs, put it back, and check the
# accounting identity: every fail-closed event the emitter issued is sealed,
# refused or reported dropped, and nothing it was told was recorded is
# missing. Prints one line per fault. Takes about two minutes.
. "$(dirname "$0")/lib.sh"

if [ ! -f "$LAB_ENV_OUT" ]; then
  fail "the lab is not seeded. Run up.sh and seed.sh first."
  exit 1
fi
# shellcheck disable=SC1090
. "$LAB_ENV_OUT"
if ! healthy || ! running_pid collector >/dev/null; then
  fail "ingest and the collector must both be running. Check ./ctl.sh status."
  exit 1
fi

work="$LOG_DIR/fault-suite-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$work"
results=()
failures=0

# start_load <name> <count> [more audit-sample load flags]
start_load() {
  local name="$1" count="$2"; shift 2
  "$LAB_BIN/audit-sample" load --count "$count" --rate 400 --heartbeat 300ms \
    --instance "$name" --ledger "$work/$name.ledger" "$@" > "$work/$name.load.txt" 2>&1 &
  load_pid=$!
}

# check <name> <fault> <what must also be true, as a grep pattern on the report or findings> [pattern file]
check() {
  local name="$1" fault="$2" also="${3:-}" where="${4:-account}"
  local out code=0 verdict="holds" note=""
  out="$("$LAB_BIN/audit-sample" account --ledger "$work/$name.ledger" --wait 60s 2>&1)" || code=$?
  printf '%s\n' "$out" > "$work/$name.account.txt"
  if [ "$code" -ne 0 ]; then verdict="DOES NOT HOLD"; fi
  if [ -n "$also" ]; then
    local text="$out" tries=0
    while :; do
      case "$where" in
        report) text="$("$LAB_BIN/auditd" completeness --tenant "$TENANT" 2>&1)" ;;
        findings) text="$("$LAB_BIN/auditd" findings --tenant "$TENANT" 2>&1)" ;;
      esac
      if printf '%s' "$text" | grep -qE -- "$also"; then break; fi
      tries=$((tries + 1))
      if [ "$tries" -ge 60 ]; then verdict="DOES NOT HOLD"; note=" (expected \"$also\" in the $where)"; break; fi
      sleep 0.5
    done
    printf '%s\n' "$text" > "$work/$name.$where.txt"
  fi
  local row
  row="$(printf '%s\n' "$out" | awk '$1 == "sample.action" {printf "fail-closed issued %s, sealed %s, refused %s, dropped %s, unaccounted %s", $2, $3, $4, $5, $6}')"
  results+=("$(printf '%-34s %-14s %s%s' "$fault" "$verdict" "$row" "$note")")
  if [ "$verdict" != "holds" ]; then failures=$((failures + 1)); fi
  say "$(printf '%-34s %s' "$fault" "$verdict")"
}

set_evidence_dirs() { find "$DATA_DIR/evidence" -type d -exec chmod "$1" {} + ; }

say "fault                              identity"

start_load baseline 300
wait "$load_pid" || true
check baseline "no fault"

start_load lossy 100 --withhold 41-45 --refuse 21-25
wait "$load_pid" || true
check lossy "5 events lost on purpose" "5 events of sample.action from lossy, sequence 41 to 45" findings

start_load collector-kill 600
sleep 0.8
stop_program collector KILL
sleep 0.7
start_collector
wait "$load_pid" || true
check collector-kill "kill -9 the collector" "dropped: collector_unavailable" report

start_load ingest-kill 600
sleep 0.8
stop_program ingest KILL
sleep 1
start_ingest
wait "$load_pid" || true
check ingest-kill "kill -9 ingest and the sealer"

start_load ingest-stall 600
sleep 0.8
kill -STOP "$(running_pid ingest)"
sleep 1.5
kill -CONT "$(running_pid ingest)"
wait "$load_pid" || true
check ingest-stall "ingest unreachable for 1.5s"

# A small spool, so that it fills while ingest is down.
stop_program collector TERM
cp "$COLLECTOR_ENV" "$COLLECTOR_ENV.suite"
sed -i.tmp 's/^AUDITCOL_QUEUE_SIZE=.*/AUDITCOL_QUEUE_SIZE="40"/' "$COLLECTOR_ENV" && rm -f "$COLLECTOR_ENV.tmp"
start_collector
start_load spool-full 800
sleep 0.5
stop_program ingest KILL
sleep 1.2
start_ingest
wait "$load_pid" || true
check spool-full "the spool fills, ingest down" "dropped: spool_full" report
stop_program collector TERM
mv "$COLLECTOR_ENV.suite" "$COLLECTOR_ENV"
start_collector

start_load store-fail 600
sleep 0.8
set_evidence_dirs a-w
sleep 1.2
set_evidence_dirs u+w
wait "$load_pid" || true
check store-fail "evidence store refuses writes"

start_load emitter-kill 100000
sleep 1.2
kill -9 "$load_pid" 2>/dev/null || true
wait "$load_pid" 2>/dev/null || true
check emitter-kill "kill -9 the emitter" "emitter-kill stopped reporting with no final heartbeat" findings

say ""
say "fault                              identity       detail"
for row in "${results[@]}"; do say "$row"; done
say ""
say "not run here: killing the sealer alone, and a database outage. The lab runs"
say "ingest and the sealer as one process on SQLite; both are in the automated tests."
say "details of each run are in $work"
if [ "$failures" -gt 0 ]; then
  say "fault suite: $failures of ${#results[@]} FAILED"
  exit 1
fi
say "fault suite: the identity holds for all ${#results[@]} faults"
