#!/usr/bin/env bash
# Starts the lab and waits until every service is healthy.
. "$(dirname "$0")/lib.sh"

say "lab version: ${LAB_VERSION:-unknown}"

services="$(compose config --services | sed '/^$/d')"
if [ -z "$services" ]; then
  say "this stage has no services to start"
  say "lab: up"
  exit 0
fi

# --wait returns only when every service passes its health check, and fails
# if one does not.
if ! compose up --detach --wait; then
  fail "a service did not become healthy:"
  compose ps --all >&2 || true
  exit 1
fi
compose ps
say "lab: up"
