#!/usr/bin/env bash
# Proves the deployment end to end before any human test: an event goes from
# the SDK through the collector to ingest, a signed checkpoint comes out, and
# the verifier accepts it. Under two minutes.
. "$(dirname "$0")/lib.sh"

if [ ! -f "$LAB_ENV_OUT" ]; then
  fail "the lab is not seeded. Run seed.sh first."
  exit 1
fi
# shellcheck disable=SC1090
. "$LAB_ENV_OUT"

failures=0
step() {
  local name="$1" want="$2"; shift 2
  local out code=0
  out="$("$@" 2>&1)" || code=$?
  if printf '%s' "$out" | grep -qF -- "$want"; then
    say "ok    $name"
  else
    fail "$name: wanted \"$want\" (exit $code)"
    printf '%s\n' "$out" | sed 's/^/      /' >&2
    failures=$((failures + 1))
  fi
}

# The number of sealed events, or nothing before the first checkpoint.
events() { ("$LAB_BIN/audit-verify" 2>/dev/null || true) | sed -n 's/^events  *\([0-9]*\) sealed.*/\1/p'; }

# Wait until at least $1 events are sealed and the verifier passes. The
# connectors record a check every few seconds, so something is always
# waiting to be sealed; that is not waited for.
sealed_at_least() {
  local out n
  for _ in $(seq 1 150); do
    if out="$("$LAB_BIN/audit-verify" 2>&1)"; then
      n="$(printf '%s\n' "$out" | sed -n 's/^events  *\([0-9]*\) sealed.*/\1/p')"
      if [ "${n:-0}" -ge "$1" ]; then
        printf '%s\n' "$out"
        return 0
      fi
    fi
    sleep 0.2
  done
  printf '%s\n' "${out:-}"
  return 1
}

before="$(events)"
before="${before:-0}"

step "ingest is healthy" "ok" curl --silent --fail --max-time 2 "$TRUSTGRAPH_ENDPOINT/healthz"
step "the collector is running" "collector    running" "$LAB_DIR/ctl.sh" status
step "three fail-closed events are recorded through the collector" "recorded 3 of 3" "$LAB_BIN/audit-sample" emit --class sample.action --count 3 --note "smoke secret"
step "four fail-open events are handed off" "dropped 0" "$LAB_BIN/audit-sample" emit --class sample.view --count 4
# 3 + 4, and a final heartbeat from each of the two runs.
step "they are sealed and the verifier passes" "verification passed" sealed_at_least $((before + 9))
step "ten events posted straight to ingest are acknowledged" "accepted 10, rejected 0" "$LAB_BIN/audit-sample" send --direct --count 10
step "an unregistered class is refused with a reason" "is not a registered class" "$LAB_BIN/audit-sample" send --direct --count 1 --raw-class made.up.thing
# 10, and the refusal record.
step "the refusal is recorded and sealed" "verification passed" sealed_at_least $((before + 20))
step "a wrong credential is refused" "401" env TRUSTGRAPH_TOKEN=tge_wrong "$LAB_BIN/audit-sample" send --direct --count 1

# The read API: a lookup is served, it was itself recorded, and a read with
# no grant is refused.
lookup() { curl --silent --max-time 5 -H "Authorization: Bearer $TOKEN" "$API/v1/events?$1"; }
indexed() {
  for _ in $(seq 1 100); do
    if lookup "class=sample.action&limit=1" | grep -q '"count":1'; then lookup "class=sample.action&limit=1"; return 0; fi
    sleep 0.2
  done
  lookup "class=sample.action&limit=1"
  return 1
}
recorded() {
  for _ in $(seq 1 100); do
    if lookup "class=audit.query&limit=1" | grep -q '"count":1'; then echo "the read was recorded"; return 0; fi
    sleep 0.2
  done
  return 1
}
step "a lookup through the read API is served" '"class":"sample.action"' indexed
step "the lookup is itself in the tenant's log" "the read was recorded" recorded
step "a read with no grant is refused" '"reason":"no_grant"' curl --silent --max-time 5 "$API/v1/events"

# The agent pack: a demo run becomes one chain, joined by propagated ids.
agent_chain() {
  local out call
  out="$("$LAB_BIN/audit-sample" agent)" || { printf '%s\n' "$out"; return 1; }
  call="$(printf '%s\n' "$out" | sed -n 's/^tool_call_event=//p')"
  for _ in $(seq 1 100); do
    out="$(curl --silent --max-time 5 -H "Authorization: Bearer $TOKEN" "$API/v1/chains?event=$call")"
    if [ "$(printf '%s' "$out" | grep -o '"asserted_by"' | wc -l | tr -d ' ')" = 6 ]; then
      echo "chain complete: 6 links"
      return 0
    fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
step "a demo agent run assembles into one chain" "chain complete: 6 links" agent_chain

# A pull connector: a record written to the mock identity provider's audit
# log arrives as an attested event, with the provider named as the source.
pulled() {
  local id out
  id="g-smoke-$(date +%s)-$$"
  "$LAB_BIN/audit-sample" record --dir "$MOCK_DIR" --feed idp --type grant grant_id="$id" subject=smoke-subject permission=smoke:read standing=false >/dev/null || return 1
  for _ in $(seq 1 100); do
    out="$(lookup "class=iam.grant&source=idp&limit=1000" | tr '{' '\n' | grep -F "\"grant_id\":\"$id\"" || true)"
    if [ -n "$out" ]; then
      lookup "class=iam.grant&source=idp&limit=1000" | grep -o '"source_class":"[a-z]*"' | sort -u | tr '\n' ' '
      return 0
    fi
    sleep 0.2
  done
  echo "the grant $id was not pulled"
  return 1
}
step "the mock sources are running" "mock    running" "$LAB_DIR/ctl.sh" status
step "a grant in the identity provider's log is pulled, and marked attested" '"source_class":"attested" ' pulled

# Coverage: the manifest is served, and the connector's source is being heard.
covered() {
  local out
  for _ in $(seq 1 100); do
    out="$(curl --silent --max-time 5 -H "Authorization: Bearer $TOKEN" "$API/v1/coverage")"
    if printf '%s' "$out" | grep -qE '"source_id":"idp","state":"(reporting|idle)"'; then echo "idp is heard from"; return 0; fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}
step "coverage lists the identity provider as a source that is heard from" "idp is heard from" covered

# The outbox: a change committed with its record arrives as an effect.
outbox_effect() {
  local out change
  out="$("$LAB_BIN/audit-sample" outbox --db "$DEMO_DB" --commit)" || { printf '%s\n' "$out"; return 1; }
  change="$(printf '%s\n' "$out" | sed -n 's/^change_id=//p')"
  for _ in $(seq 1 100); do
    if lookup "class=record.effect&source=demo-ledger&limit=1000" | grep -qF "\"change_id\":\"$change\""; then echo "the committed change arrived as an effect"; return 0; fi
    sleep 0.2
  done
  echo "the change $change did not arrive"
  return 1
}
step "a change committed with its outbox record arrives as an effect" "arrived as an effect" outbox_effect

# The console: served by the same program, and it lets nobody in without a key.
step "the console's sign-in page is served" "Audit console" curl --silent --max-time 5 "$API/console/signin"
step "the console sends a visitor with no key to sign in" "303" curl --silent --max-time 5 --output /dev/null --write-out '%{http_code}' "$API/console/"
console_view() {
  curl --silent --max-time 5 --cookie "tg_console=$TOKEN" "$API/console/" | grep -o 'signed in as [^<]*' | head -n 1
}
step "the console shows traces to someone with a key" "signed in as auditor@lab.example" console_view

if [ "$failures" -gt 0 ]; then
  say "smoke: $failures failure(s). Do not start the human tests; run collect-logs.sh and report a deployment defect."
  exit 1
fi
say "smoke: passed"
