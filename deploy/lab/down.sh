#!/usr/bin/env bash
# Stops the lab and removes everything it created, so the next run starts
# from nothing. Collected log bundles are kept.
. "$(dirname "$0")/lib.sh"

stop_program collector TERM
stop_program mock TERM
stop_program ingest TERM

# Evidence files are read-only by design; make them removable first.
if [ -d "$DATA_DIR" ]; then
  chmod -R u+w "$DATA_DIR"
  rm -rf "$DATA_DIR"
fi
rm -rf "$RUN_DIR"
rm -f "$LAB_ENV_OUT" "$LAB_DIR/run.env" "$LAB_DIR/outbox.env" "$(log_file ingest)" "$(log_file collector)" "$(log_file mock)"

left=""
[ -e "$DATA_DIR" ] && left="$left $DATA_DIR"
[ -e "$LAB_ENV_OUT" ] && left="$left $LAB_ENV_OUT"
if addr_in_use "$LAB_LISTEN"; then left="$left $LAB_LISTEN"; fi
if addr_in_use "$LAB_COLLECTOR"; then left="$left $LAB_COLLECTOR"; fi
if addr_in_use "$LAB_API"; then left="$left $LAB_API"; fi
if addr_in_use "$LAB_MOCK"; then left="$left $LAB_MOCK"; fi
if [ -n "$left" ]; then
  fail "still present:$left"
  exit 1
fi
say "lab: nothing left"
