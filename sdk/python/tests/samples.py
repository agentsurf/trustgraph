"""One draft of every platform class. Run as a script to print them, stamped, as JSON."""

from __future__ import annotations

import json
import sys
from typing import Any

from trustgraph_audit import Draft, PayloadRef, Principal, classes

HASH = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
WHO = [Principal("human", "alice@acme.test", "okta"), Principal("agent", "agent-7")]


def drafts() -> list[Draft]:
    return [
        classes.audit_query(
            principal=WHO, outcome="attempted", resource="events", authority="grant-0042",
            payload=PayloadRef("s3://bucket/key", HASH),
            query="principal=alice", scope={"service": "crm"}, as_of="2026-10-06T14:02:00Z",
        ),
        classes.audit_export(principal=WHO, outcome="succeeded", scope={}, format="jsonl", with_proofs=True),
        classes.audit_reidentify(
            principal=WHO, outcome="allowed", event_id="e1", field="arguments", reason="incident 12", approver="bob",
        ),
        classes.audit_staff_access(principal=WHO, outcome="allowed", scope={"tenant": "0199be00-0000-7000-8000-00000000ac3e"}, reason="support"),
        classes.audit_refusal(
            principal=WHO, outcome="denied", emitter_instance="pod-1", refused_seq=44,
            refused_class="made.up", reason="unregistered_class",
        ),
        classes.audit_drop(
            principal=WHO, outcome="failed", emitter_instance="pod-1", dropped_class="page.view",
            first_seq=1, last_seq=5, count=5, reason="spool_full",
        ),
        classes.audit_tombstone(
            principal=WHO, outcome="succeeded", segments=["t/a/seg/1"], retention_class="execution",
            rule="30d", rule_version=1, event_count=10,
        ),
        classes.audit_hold(principal=WHO, outcome="succeeded", hold_id="h1", operation="placed", scope={"days": 7}),
        classes.emitter_heartbeat(
            principal=WHO, outcome="succeeded", last_seq={"audit.query": 9}, state="running", dropped=3,
        ),
        classes.resolution_override(
            principal=WHO, outcome="succeeded", entity_id="ent-1", system="slack", external_id="U123",
            relation="same-as", reason="confirmed by HR",
        ),
        classes.source_checked(
            principal=WHO, outcome="succeeded", connector="idp", kind="idp-audit", position="42", records=3,
        ),
        classes.record_effect(
            principal=WHO, outcome="succeeded", system="salesforce", record="account/42", operation="updated",
            change_id="chg-1", actor="crm-helper",
        ),
        classes.sample_metric(principal=WHO, outcome="succeeded", name="latency_ms", value=12.5),
        classes.order_placed(principal=WHO, outcome="succeeded", order_id="ord-1", amount=42.5, currency="EUR"),
        classes.sample_action(principal=WHO, outcome="succeeded", operation="transfer", amount=12.5),
        classes.sample_view(principal=WHO, outcome="succeeded", page="/home"),
        classes.agent_identity_registered(
            principal=WHO, outcome="succeeded", agent_id="agent-7", owner="alice@acme.test", credential_id="cred-1",
        ),
        classes.agent_identity_rotated(
            principal=WHO, outcome="succeeded", agent_id="agent-7", credential_id="cred-2", previous_credential_id="cred-1",
        ),
        classes.agent_identity_retired(principal=WHO, outcome="succeeded", agent_id="agent-7"),
        classes.agent_run_start(principal=WHO, outcome="succeeded", run_id="run-1", agent_id="agent-7", task="update-crm"),
        classes.agent_run_end(principal=WHO, outcome="succeeded", run_id="run-1", agent_id="agent-7", status="completed"),
        classes.agent_tool_call(
            principal=WHO, outcome="attempted", run_id="run-1", call_id="call-1", agent_id="agent-7",
            tool="crm.update", integration="salesforce", decision="allowed",
            arguments=PayloadRef("s3://bucket/args", HASH),
        ),
        classes.agent_tool_result(
            principal=WHO, outcome="succeeded", call_id="call-1", tool="crm.update", integration="salesforce", status="succeeded",
        ),
        classes.policy_decision(principal=WHO, outcome="allowed", policy="tool-allowlist", decision="allowed", call_id="call-1"),
        classes.approval_granted(principal=WHO, outcome="allowed", approval_id="appr-1", task="update-crm"),
        classes.iam_grant(
            principal=WHO, outcome="succeeded", grant_id="g-1", subject="00u1", subject_kind="agent",
            permission="crm.write", standing=True, credential_id="cred-1",
        ),
        classes.iam_revoke(principal=WHO, outcome="succeeded", grant_id="g-1", subject="00u1"),
        classes.iam_identifier_assigned(
            principal=WHO, outcome="succeeded", subject="00u1", subject_kind="human", system="email", identifier="alice@acme.test",
        ),
        classes.iam_subject_deactivated(principal=WHO, outcome="succeeded", subject="00u1"),
    ]


def stamped() -> list[dict[str, Any]]:
    """Add what the emitter adds at stage 2, so audit-lint can check the whole event."""
    out = []
    for seq, draft in enumerate(drafts(), start=1):
        event = draft.to_dict()
        event.update(
            id="0199be2f-6a00-7c3a-9f41-2b6d8e0a1c55",
            tenant="0199be00-0000-7000-8000-00000000ac3e",
            source_id="python-test",
            emitter_instance="python-test-1",
            emitter_seq=seq,
            event_time="2026-10-06T14:02:00Z",
        )
        out.append(event)
    return out


if __name__ == "__main__":
    json.dump(stamped(), sys.stdout, indent=1)
