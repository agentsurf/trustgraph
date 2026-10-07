#!/usr/bin/env bash
# Plays a script against the mock identity provider and agent registry: it
# appends records to their audit logs, which the service's connectors then
# pull. The records are files you can read: $MOCK_DIR/idp.jsonl and
# $MOCK_DIR/registry.jsonl.
#
#   ./identity.sh grants-basic     a person, an agent they own, and two grants to the agent
#   ./identity.sh reassign-email   the person's address is given to a new joiner, dated now
#   ./identity.sh owner-leaves     the person leaves the company, dated now
#   ./identity.sh orphan-agent     the registry records an agent with no owner
#   ./identity.sh revoke-unused    the grant that was never used is revoked
#   ./identity.sh late-event       a record an hour old arrives now: the grant the agent uses was revoked
. "$(dirname "$0")/lib.sh"

if [ ! -f "$LAB_ENV_OUT" ]; then
  fail "the lab is not seeded. Run seed.sh first."
  exit 1
fi
if ! running_pid mock >/dev/null; then
  fail "the mock sources are not running. Run: ./ctl.sh mock start"
  exit 1
fi

idp() { "$LAB_BIN/audit-sample" record --dir "$MOCK_DIR" --feed idp "$@"; }
registry() { "$LAB_BIN/audit-sample" record --dir "$MOCK_DIR" --feed registry "$@"; }
played() { [ -f "$MOCK_DIR/played-$1" ]; }
once() {
  if played "$1"; then
    fail "the script $1 was already played; a third party's audit log does not record the same thing twice"
    exit 1
  fi
}
needs() {
  if ! played "$1"; then
    fail "play grants-basic first: ./identity.sh grants-basic"
    exit 1
  fi
}

case "${1:-}" in
  grants-basic)
    once grants-basic
    # Dated in the past: the person joined 400 days ago, the agent was
    # registered 300 days ago and given its permissions 200 days ago.
    idp --type identifier.assigned --ago 9600h subject=u-pat system=email identifier=pat@lab.example display_name="Pat Shah"
    registry --type registered --ago 7200h agent_id=crm-helper owner=pat@lab.example credential_id=cred-crm-helper actor=pat@lab.example
    idp --type grant --ago 4800h grant_id=g-crm-write subject=crm-helper subject_kind=agent permission=crm:write standing=true credential_id=cred-crm-helper actor=it-admin@lab.example
    idp --type grant --ago 4800h grant_id=g-crm-delete subject=crm-helper subject_kind=agent permission=crm:delete standing=true credential_id=cred-crm-admin actor=it-admin@lab.example
    say "next: ./demo-agent.sh --agent-id crm-helper --owner pat@lab.example --credential cred-crm-helper"
    ;;
  reassign-email)
    needs grants-basic
    once reassign-email
    idp --type identifier.assigned subject=u-sam system=email identifier=pat@lab.example display_name="Sam Okoro" actor=it-admin@lab.example
    ;;
  owner-leaves)
    needs grants-basic
    once owner-leaves
    idp --type subject.deactivated subject=u-pat reason="left the company" actor=it-admin@lab.example
    ;;
  orphan-agent)
    once orphan-agent
    registry --type registered agent_id=batch-bot credential_id=cred-batch-bot
    ;;
  revoke-unused)
    needs grants-basic
    once revoke-unused
    idp --type revoke grant_id=g-crm-delete subject=crm-helper reason="never used" actor=it-admin@lab.example
    ;;
  late-event)
    needs grants-basic
    once late-event
    # The provider delivers this an hour after it happened.
    idp --type revoke --ago 1h grant_id=g-crm-write subject=crm-helper reason="access review" actor=it-admin@lab.example
    ;;
  *)
    fail "usage: identity.sh <grants-basic|reassign-email|owner-leaves|orphan-agent|revoke-unused|late-event>"
    exit 2
    ;;
esac
touch "$MOCK_DIR/played-$1"
say "identity: $1 written; the connectors pull it within a few seconds"
