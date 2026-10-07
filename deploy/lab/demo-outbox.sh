#!/usr/bin/env bash
# Runs the demo service that keeps an outbox. It changes an account and
# writes the audit event for the change in one database transaction. The
# collector relays the outbox table.
#
#   ./demo-outbox.sh --commit      the change and its record are both kept
#   ./demo-outbox.sh --rollback    neither is: no row, no event
#
# The database is a file you can look at: $DEMO_DB. The ids are saved in
# outbox.env.
. "$(dirname "$0")/lib.sh"

if [ ! -f "$LAB_ENV_OUT" ]; then
  fail "the lab is not seeded. Run seed.sh first."
  exit 1
fi
# shellcheck disable=SC1090
. "$LAB_ENV_OUT"
case "${1:-}" in
  --commit | --rollback) ;;
  *)
    fail "usage: demo-outbox.sh --commit | --rollback"
    exit 2
    ;;
esac
out="$("$LAB_BIN/audit-sample" outbox --db "$DEMO_DB" "$@")" || { printf '%s\n' "$out"; exit 1; }
printf '%s\n' "$out"
printf '%s\n' "$out" > "$LAB_DIR/outbox.env"
say "saved in outbox.env; load it with: source outbox.env"
