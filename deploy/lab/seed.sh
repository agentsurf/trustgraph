#!/usr/bin/env bash
# Creates the test tenants and an emitter credential, and writes lab.env.
# Running it again changes nothing and prints the same values.
. "$(dirname "$0")/lib.sh"

if ! healthy; then
  fail "the lab is not running. Run up.sh first."
  exit 1
fi

value() { printf '%s\n' "$1" | sed -n "s/^$2=//p"; }

if [ -f "$LAB_ENV_OUT" ] && "$LAB_BIN/auditd" tenant list | grep -q "	lab$"; then
  say "already seeded; values are in $LAB_ENV_OUT"
else
  tenant_out="$("$LAB_BIN/auditd" tenant create --name lab)"
  other_out="$("$LAB_BIN/auditd" tenant create --name other)"
  emitter_out="$("$LAB_BIN/auditd" emitter create --tenant lab --name sample 2>/dev/null)"
  umask 077
  cat > "$LAB_ENV_OUT" <<ENV
# Written by seed.sh. Load it with: source lab.env
export TRUSTGRAPH_DATA_DIR="$DATA_DIR"
export TRUSTGRAPH_ENDPOINT="$TRUSTGRAPH_ENDPOINT"
export TRUSTGRAPH_TENANT="$(value "$tenant_out" tenant_id)"
export TRUSTGRAPH_TOKEN="$(value "$emitter_out" token)"
export TENANT="$(value "$tenant_out" tenant_id)"
export OTHER_TENANT="$(value "$other_out" tenant_id)"
export TENANT_KEY_ID="$(value "$tenant_out" key_id)"
export TENANT_PUBLIC_KEY="$(value "$tenant_out" public_key)"
export PATH="$LAB_BIN:\$PATH"
ENV
  # Ingest reloads credentials on a timer; wait until it knows the new one.
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  for _ in $(seq 1 150); do
    code="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 2 \
      -X POST -H "Authorization: Bearer $TRUSTGRAPH_TOKEN" -H 'Content-Type: application/json' \
      --data '{}' "$TRUSTGRAPH_ENDPOINT/v1/logs" || true)"
    [ "$code" = 200 ] && break
    sleep 0.2
  done
  if [ "$code" != 200 ]; then
    fail "ingest did not accept the new credential (last answer: $code)"
    exit 1
  fi
fi

# shellcheck disable=SC1090
. "$LAB_ENV_OUT"
say "TENANT         $TENANT"
say "OTHER_TENANT   $OTHER_TENANT"
say "ENDPOINT       $TRUSTGRAPH_ENDPOINT"
say "token          in $LAB_ENV_OUT (shown once at creation; not printed here)"
say "public key     $TENANT_PUBLIC_KEY"
say "next: source $LAB_ENV_OUT"
say "lab: seeded"
