#!/usr/bin/env bash
# Proves the deployment end to end before any human test: events go in, a
# signed checkpoint comes out, and the verifier accepts it. Under two minutes.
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

# Wait until everything accepted so far is sealed and verifies.
sealed() {
  local out
  for _ in $(seq 1 150); do
    if out="$("$LAB_BIN/audit-verify" 2>&1)" && ! printf '%s' "$out" | grep -q 'not sealed'; then
      printf '%s\n' "$out"
      return 0
    fi
    sleep 0.2
  done
  printf '%s\n' "$out"
  return 1
}

step "service is healthy" "ok" curl --silent --fail --max-time 2 "$TRUSTGRAPH_ENDPOINT/healthz"
step "ten events are acknowledged" "accepted 10, rejected 0" "$LAB_BIN/audit-sample" send --direct --count 10
step "they are sealed and the verifier passes" "verification passed" sealed
step "an unregistered class is refused with a reason" "is not a registered class" "$LAB_BIN/audit-sample" send --direct --count 1 --raw-class made.up.thing
step "the refusal is recorded and sealed" "verification passed" sealed
step "a wrong credential is refused" "401" env TRUSTGRAPH_TOKEN=tge_wrong "$LAB_BIN/audit-sample" send --direct --count 1

if [ "$failures" -gt 0 ]; then
  say "smoke: $failures failure(s). Do not start the human tests; run collect-logs.sh and report a deployment defect."
  exit 1
fi
say "smoke: passed"
