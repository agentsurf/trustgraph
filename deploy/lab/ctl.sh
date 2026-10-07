#!/usr/bin/env bash
# Starts, stops or kills one of the lab's programs, for the tests that take
# one away and bring it back.
#
#   ./ctl.sh ingest start|stop|kill
#   ./ctl.sh collector start|stop|kill
#   ./ctl.sh mock start|stop|kill        the mock identity provider and agent registry
#   ./ctl.sh status
#
# stop asks the program to finish cleanly. kill is "kill -9": no warning.
. "$(dirname "$0")/lib.sh"

status() {
  for program in ingest collector mock; do
    if pid="$(running_pid "$program")"; then say "$program    running (pid $pid)"; else say "$program    not running"; fi
  done
}

case "${1:-} ${2:-}" in
  "status ") status ;;
  "ingest start") start_ingest && say "ingest: started" ;;
  "collector start") start_collector && say "collector: started" ;;
  "mock start") start_mock && say "mock: started" ;;
  "ingest stop" | "collector stop" | "mock stop") stop_program "$1" TERM && say "$1: stopped" ;;
  "ingest kill" | "collector kill" | "mock kill") stop_program "$1" KILL && say "$1: killed" ;;
  *)
    fail "usage: ctl.sh <ingest|collector|mock> <start|stop|kill>, or ctl.sh status"
    exit 2
    ;;
esac
