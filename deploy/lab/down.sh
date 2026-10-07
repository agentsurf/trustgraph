#!/usr/bin/env bash
# Stops the lab and removes everything it created, so the next run starts
# from nothing.
. "$(dirname "$0")/lib.sh"

compose down --volumes --remove-orphans --timeout 20

left="$(leftovers)"
if [ -n "$left" ]; then
  fail "these lab resources are still present:"
  printf '%s\n' "$left" >&2
  exit 1
fi
say "lab: nothing left"
