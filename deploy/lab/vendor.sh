#!/usr/bin/env bash
# Plays a script against the mock system of record's audit log, which is a
# file you can read: $MOCK_DIR/vendor.jsonl.
#
#   ./vendor.sh late-contradiction   the vendor's own trace of the last change arrives, and
#                                    names a different request from the one that was inferred
#
# It reads the ids of the last demo run from run.env. Run it after
# ./demo-agent.sh --vendor silent --competing 1 (or more).
. "$(dirname "$0")/lib.sh"

if [ ! -f "$LAB_ENV_OUT" ]; then
  fail "the lab is not seeded. Run seed.sh first."
  exit 1
fi
case "${1:-}" in
  late-contradiction)
    if [ ! -f "$LAB_DIR/run.env" ]; then
      fail "there is no demo run to contradict. Run: ./demo-agent.sh --vendor silent --competing 1"
      exit 1
    fi
    # shellcheck disable=SC1091
    . "$LAB_DIR/run.env"
    if [ -z "${change_id:-}" ] || [ -z "${other_call_id:-}" ]; then
      fail "the last demo run made no change that another run could have made. Run: ./demo-agent.sh --vendor silent --competing 1"
      exit 1
    fi
    "$LAB_BIN/audit-sample" record --dir "$MOCK_DIR" --feed vendor --type change system="$system" record=account/42 operation=updated \
      change_id="$change_id" actor="$agent_id" actor_kind=agent request_id="$other_call_id"
    say "vendor: late-contradiction written; the connector pulls it within a few seconds"
    ;;
  *)
    fail "usage: vendor.sh late-contradiction"
    exit 2
    ;;
esac
