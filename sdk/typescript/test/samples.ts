// One draft of every platform class. Run as a script to print them, stamped, as JSON.

import * as audit from "../src/index.ts";
import type { Draft, Principal } from "../src/index.ts";

export const HASH = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
export const WHO: Principal[] = [
  { kind: "human", id: "alice@acme.test", system: "okta" },
  { kind: "agent", id: "agent-7" },
];

export function drafts(): Draft[] {
  return [
    audit.auditQuery({
      principal: WHO, outcome: "attempted", resource: "events", authority: "grant-0042",
      payload: { ref: "s3://bucket/key", hash: HASH },
      query: "principal=alice", scope: { service: "crm" }, as_of: "2026-10-06T14:02:00Z",
    }),
    audit.auditExport({ principal: WHO, outcome: "succeeded", scope: {}, format: "jsonl", with_proofs: true }),
    audit.auditReidentify({
      principal: WHO, outcome: "allowed", event_id: "e1", field: "arguments", reason: "incident 12", approver: "bob",
    }),
    audit.auditStaffAccess({ principal: WHO, outcome: "allowed", scope: { tenant: "0199be00-0000-7000-8000-00000000ac3e" }, reason: "support" }),
    audit.auditRefusal({
      principal: WHO, outcome: "denied", emitter_instance: "pod-1", refused_seq: 44,
      refused_class: "made.up", reason: "unregistered_class",
    }),
    audit.auditDrop({
      principal: WHO, outcome: "failed", emitter_instance: "pod-1", dropped_class: "page.view",
      first_seq: 1, last_seq: 5, count: 5, reason: "spool_full",
    }),
    audit.auditTombstone({
      principal: WHO, outcome: "succeeded", segments: ["t/a/seg/1"], retention_class: "execution",
      rule: "30d", rule_version: 1, event_count: 10,
    }),
    audit.auditHold({ principal: WHO, outcome: "succeeded", hold_id: "h1", operation: "placed", scope: { days: 7 } }),
    audit.emitterHeartbeat({
      principal: WHO, outcome: "succeeded", last_seq: { "audit.query": 9 }, state: "running", dropped: 3,
    }),
    audit.resolutionOverride({
      principal: WHO, outcome: "succeeded", entity_id: "ent-1", system: "slack", external_id: "U123",
      relation: "same-as", reason: "confirmed by HR",
    }),
    audit.sourceChecked({
      principal: WHO, outcome: "succeeded", connector: "idp", kind: "idp-audit", position: "42", records: 3,
    }),
    audit.recordEffect({
      principal: WHO, outcome: "succeeded", system: "salesforce", record: "account/42", operation: "updated",
      change_id: "chg-1", actor: "crm-helper",
    }),
    audit.sampleMetric({ principal: WHO, outcome: "succeeded", name: "latency_ms", value: 12.5 }),
    audit.orderPlaced({ principal: WHO, outcome: "succeeded", order_id: "ord-1", amount: 42.5, currency: "EUR" }),
    audit.sampleAction({ principal: WHO, outcome: "succeeded", operation: "transfer", amount: 12.5 }),
    audit.sampleView({ principal: WHO, outcome: "succeeded", page: "/home" }),
    audit.agentIdentityRegistered({
      principal: WHO, outcome: "succeeded", agent_id: "agent-7", owner: "alice@acme.test", credential_id: "cred-1",
    }),
    audit.agentIdentityRotated({
      principal: WHO, outcome: "succeeded", agent_id: "agent-7", credential_id: "cred-2", previous_credential_id: "cred-1",
    }),
    audit.agentIdentityRetired({ principal: WHO, outcome: "succeeded", agent_id: "agent-7" }),
    audit.agentRunStart({ principal: WHO, outcome: "succeeded", run_id: "run-1", agent_id: "agent-7", task: "update-crm" }),
    audit.agentRunEnd({ principal: WHO, outcome: "succeeded", run_id: "run-1", agent_id: "agent-7", status: "completed" }),
    audit.agentToolCall({
      principal: WHO, outcome: "attempted", run_id: "run-1", call_id: "call-1", agent_id: "agent-7",
      tool: "crm.update", integration: "salesforce", decision: "allowed",
      arguments: { ref: "s3://bucket/args", hash: HASH },
    }),
    audit.agentToolResult({
      principal: WHO, outcome: "succeeded", call_id: "call-1", tool: "crm.update", integration: "salesforce", status: "succeeded",
    }),
    audit.policyDecision({ principal: WHO, outcome: "allowed", policy: "tool-allowlist", decision: "allowed", call_id: "call-1" }),
    audit.approvalGranted({ principal: WHO, outcome: "allowed", approval_id: "appr-1", task: "update-crm" }),
    audit.iamGrant({
      principal: WHO, outcome: "succeeded", grant_id: "g-1", subject: "00u1", subject_kind: "agent",
      permission: "crm.write", standing: true, credential_id: "cred-1",
    }),
    audit.iamRevoke({ principal: WHO, outcome: "succeeded", grant_id: "g-1", subject: "00u1" }),
    audit.iamIdentifierAssigned({
      principal: WHO, outcome: "succeeded", subject: "00u1", subject_kind: "human", system: "email", identifier: "alice@acme.test",
    }),
    audit.iamSubjectDeactivated({ principal: WHO, outcome: "succeeded", subject: "00u1" }),
  ];
}

/** Add what the emitter adds at stage 2, so audit-lint can check the whole event. */
export function stamped(): Record<string, unknown>[] {
  return drafts().map((draft, i) => ({
    ...draft.toJSON(),
    id: "0199be2f-6a00-7c3a-9f41-2b6d8e0a1c55",
    tenant: "0199be00-0000-7000-8000-00000000ac3e",
    source_id: "typescript-test",
    emitter_instance: "typescript-test-1",
    emitter_seq: i + 1,
    event_time: "2026-10-06T14:02:00Z",
  }));
}

if (import.meta.main) {
  console.log(JSON.stringify(stamped(), null, 1));
}
