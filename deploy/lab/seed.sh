#!/usr/bin/env bash
# Creates the test tenants and credentials, starts the collector with its
# own, and writes lab.env. Running it again changes nothing.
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
  # A credential with no enrolled key, for posting straight to ingest.
  direct_out="$("$LAB_BIN/auditd" emitter create --tenant lab --name direct 2>/dev/null)"
  # The collector's credential. Its signing key is made here, where the
  # collector runs, and only the public half is enrolled.
  mkdir -p "$COLLECTOR_DIR" "$RUN_DIR" "$LINES_DIR"
  key_out="$("$LAB_BIN/auditd" keygen --out "$COLLECTOR_DIR/signing.key")"
  collector_out="$("$LAB_BIN/auditd" emitter create --tenant lab --name collector --public-key "$(value "$key_out" public_key)" 2>/dev/null)"
  # Read grants. Each is scoped and expires on its own; none is permanent.
  grant() { "$LAB_BIN/auditd" grant create --granted-by lab-seed "$@" 2>/dev/null; }
  auditor_out="$(grant --tenant lab --grantee auditor@lab.example --ttl 24h)"
  team_out="$(grant --tenant lab --grantee service:audit-sample-team --source audit-sample --ttl 24h)"
  short_out="$(grant --tenant lab --grantee visitor@lab.example --ttl 45s)"
  staff_out="$(grant --tenant lab --grantee sre@vendor.example --staff --reason "lab support case 1" --ttl 1h)"
  other_grant_out="$(grant --tenant other --grantee auditor@other.example --ttl 24h)"
  operator_out="$(grant --tenant lab --grantee operator@lab.example --operator --reason "lab identity corrections" --ttl 24h)"
  # Two people who may decrypt sensitive fields, and one field that takes both.
  reid_out="$(grant --tenant lab --grantee investigator@lab.example --reidentify --reason "lab case 1" --ttl 24h)"
  reid2_out="$(grant --tenant lab --grantee supervisor@lab.example --reidentify --reason "lab case 1" --ttl 24h)"
  "$LAB_BIN/auditd" two-person --tenant lab --class sample.action --field note --by lab-seed >/dev/null
  # Pull connectors: the service reads two third parties' audit logs.
  "$LAB_BIN/auditd" connector add --tenant lab --name idp --kind idp-audit --url "http://$LAB_MOCK/idp/audit" >/dev/null
  "$LAB_BIN/auditd" connector add --tenant lab --name agent-registry --kind agent-registry --url "http://$LAB_MOCK/registry/audit" >/dev/null
  "$LAB_BIN/auditd" connector add --tenant lab --name crm-vendor --kind vendor-audit --url "http://$LAB_MOCK/vendor/audit" >/dev/null
  # The coverage manifest: what the lab's sources emit and cannot see. The
  # two connectors listed themselves when they were added. The demo services
  # run only when a tester runs them, so their silence is not a finding.
  declare_source() { "$LAB_BIN/auditd" coverage declare --tenant lab --by lab-seed --note "lab seed" "$@" >/dev/null; }
  declare_source --source audit-sample --arrives sdk --intermittent --emits sample.action,sample.view \
    --cannot-see "anything the service does without calling the SDK"
  declare_source --source agent-runtime --arrives sdk --intermittent \
    --emits agent.identity.registered,approval.granted,agent.run.start,policy.decision,agent.tool.call,agent.run.end \
    --cannot-see "what a tool did inside the system it called"
  declare_source --source tool-gateway --arrives sdk --intermittent --systems salesforce --emits agent.tool.result \
    --cannot-see "changes made in the system after the call returned"
  declare_source --source demo-ledger --arrives collector --intermittent --systems demo-ledger --emits record.effect \
    --cannot-see "anything changed outside a transaction that writes to the outbox"
  declare_source --source legacy-erp --arrives none --gap-reason no_audit_interface
  umask 077
  cat > "$COLLECTOR_ENV" <<ENV
AUDITCOL_LISTEN="$LAB_COLLECTOR"
AUDITCOL_SPOOL_DIR="$COLLECTOR_DIR/spool"
AUDITCOL_QUEUE_SIZE="$LAB_QUEUE_SIZE"
AUDITCOL_INGEST="$TRUSTGRAPH_ENDPOINT"
AUDITCOL_TOKEN="$(value "$collector_out" token)"
AUDITCOL_SIGNING_KEY_FILE="$COLLECTOR_DIR/signing.key"
AUDITCOL_REIDENTIFY_PUBLIC_KEY="$(value "$tenant_out" reidentify_public_key)"
AUDITCOL_LINES_GLOB="$LINES_DIR/*.log"
AUDITCOL_OUTBOX_DB="file:$DEMO_DB?mode=rw&_pragma=busy_timeout(5000)"
AUDITCOL_OUTBOX_INSTANCE="outbox/demo-ledger"
ENV
  cat > "$LAB_ENV_OUT" <<ENV
# Written by seed.sh. Load it with: source lab.env
export TRUSTGRAPH_DATA_DIR="$DATA_DIR"
export TRUSTGRAPH_COLLECTOR="$TRUSTGRAPH_COLLECTOR"
export TRUSTGRAPH_ENDPOINT="$TRUSTGRAPH_ENDPOINT"
# So that reports use the same silence window as the service.
export TRUSTGRAPH_SILENT_AFTER="$LAB_SILENT_AFTER"
# So that coverage reports use the same windows as the service.
export TRUSTGRAPH_SOURCE_SILENT_AFTER="$LAB_SOURCE_SILENT_AFTER"
export TRUSTGRAPH_VOLUME_WINDOW="$LAB_VOLUME_WINDOW"
export TRUSTGRAPH_DEFAULT_HORIZON="$LAB_DEFAULT_HORIZON"
export TRUSTGRAPH_TENANT="$(value "$tenant_out" tenant_id)"
export TRUSTGRAPH_TOKEN="$(value "$direct_out" token)"
# The read API, and one read grant of each kind.
export API="http://$LAB_API"
export TOKEN="$(value "$auditor_out" token)"
export TEAM_TOKEN="$(value "$team_out" token)"
export SHORT_TOKEN="$(value "$short_out" token)"
export STAFF_TOKEN="$(value "$staff_out" token)"
export OTHER_TOKEN="$(value "$other_grant_out" token)"
export OPERATOR_TOKEN="$(value "$operator_out" token)"
export REID_TOKEN="$(value "$reid_out" token)"
export REID2_TOKEN="$(value "$reid2_out" token)"
# The mock identity provider and agent registry, and where their records are.
export MOCK="http://$LAB_MOCK"
export MOCK_DIR="$MOCK_DIR"
# The demo service's own database, with its outbox table.
export DEMO_DB="$DEMO_DB"
export TENANT="$(value "$tenant_out" tenant_id)"
export OTHER_TENANT="$(value "$other_out" tenant_id)"
export TENANT_KEY_ID="$(value "$tenant_out" key_id)"
export TENANT_PUBLIC_KEY="$(value "$tenant_out" public_key)"
export COLLECTOR_KEY_ID="$(value "$key_out" key_id)"
export COLLECTOR_KEY_FILE="$COLLECTOR_DIR/signing.key"
export LINES_FILE="$LINES_DIR/service.log"
export PATH="$LAB_BIN:\$PATH"
ENV
  # Ingest reloads credentials on a timer; wait until it knows the new one.
  # shellcheck disable=SC1090
  . "$LAB_ENV_OUT"
  code=""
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

if ! running_pid collector >/dev/null; then
  start_collector
fi

# shellcheck disable=SC1090
. "$LAB_ENV_OUT"
say "TENANT         $TENANT"
say "OTHER_TENANT   $OTHER_TENANT"
say "collector      $TRUSTGRAPH_COLLECTOR (pid $(running_pid collector)), signing key $COLLECTOR_KEY_ID"
say "ingest         $TRUSTGRAPH_ENDPOINT"
say "API            $API"
say "console        $API/console/  (sign in with the value of TOKEN to look, or OPERATOR_TOKEN to change settings)"
say "read grants    TOKEN (auditor), TEAM_TOKEN (one service), SHORT_TOKEN (45 seconds), STAFF_TOKEN, OTHER_TOKEN (the other tenant), OPERATOR_TOKEN, REID_TOKEN and REID2_TOKEN (re-identification)"
say "coverage       a manifest of eight entries: three connectors, four demo services and one declared hole"
say "connectors     idp, agent-registry and crm-vendor, reading the mock sources at $MOCK"
say "tokens         in $LAB_ENV_OUT and $COLLECTOR_ENV (shown once at creation; not printed here)"
say "public key     $TENANT_PUBLIC_KEY"
say "next: source $LAB_ENV_OUT"
say "lab: seeded"
