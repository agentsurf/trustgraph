package audit

import (
	"strings"
	"testing"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/registry"
)

var core = Core{
	Principal: []Principal{{Kind: "human", ID: "alice@acme.test", System: "okta"}, {Kind: "agent", ID: "agent-7"}},
	Outcome:   "attempted",
	Resource:  "events",
	Authority: "grant-0042",
}

func str(s string) *string { return &s }

// stamp adds what the emitter adds at stage 2, so the draft can be checked
// against the full contract.
func stamp(d Draft, seq int) map[string]any {
	m := d.Map()
	m["id"] = "0199be2f-6a00-7c3a-9f41-2b6d8e0a1c55"
	m["tenant"] = "0199be00-0000-7000-8000-00000000ac3e"
	m["source_id"] = "go-test"
	m["emitter_instance"] = "go-test-1"
	m["emitter_seq"] = seq
	m["event_time"] = "2026-10-06T14:02:00Z"
	return m
}

// Samples builds one draft of every platform class.
func samples(t *testing.T) []Draft {
	t.Helper()
	hash := "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	withPayload := core
	withPayload.Payload = &PayloadRef{Ref: "s3://bucket/key", Hash: hash}
	n := int64(3)
	seq := int64(44)
	build := []func() (Draft, error){
		func() (Draft, error) {
			return AuditQuery(AuditQueryParams{Core: withPayload, Query: "principal=alice", Scope: map[string]any{"service": "crm"}, AsOf: str("2026-10-06T14:02:00Z")})
		},
		func() (Draft, error) {
			return AuditExport(AuditExportParams{Core: core, Scope: map[string]any{}, Format: "jsonl", WithProofs: true})
		},
		func() (Draft, error) {
			return AuditReidentify(AuditReidentifyParams{Core: core, EventID: "e1", Field: "arguments", Reason: "incident 12", Approver: str("bob")})
		},
		func() (Draft, error) {
			return AuditStaffAccess(AuditStaffAccessParams{Core: core, Scope: map[string]any{"tenant": "0199be00-0000-7000-8000-00000000ac3e"}, Reason: "support"})
		},
		func() (Draft, error) {
			return AuditRefusal(AuditRefusalParams{Core: core, EmitterInstance: "pod-1", RefusedSeq: &seq, RefusedClass: "made.up", Reason: "unregistered_class"})
		},
		func() (Draft, error) {
			return AuditDrop(AuditDropParams{Core: core, EmitterInstance: "pod-1", DroppedClass: "page.view", FirstSeq: 1, LastSeq: 5, Count: 5, Reason: "spool_full"})
		},
		func() (Draft, error) {
			return AuditTombstone(AuditTombstoneParams{Core: core, Segments: []string{"t/a/seg/1"}, RetentionClass: "execution", Rule: "30d", RuleVersion: 1, EventCount: 10})
		},
		func() (Draft, error) {
			return AuditHold(AuditHoldParams{Core: core, HoldID: "h1", Operation: "placed", Scope: map[string]any{"days": 7}})
		},
		func() (Draft, error) {
			return EmitterHeartbeat(EmitterHeartbeatParams{Core: core, LastSeq: map[string]any{"audit.query": 9}, State: "running", Dropped: &n})
		},
		func() (Draft, error) {
			return ResolutionOverride(ResolutionOverrideParams{Core: core, EntityID: "ent-1", System: "slack", ExternalID: "U123", Relation: "same-as", Reason: "confirmed by HR"})
		},
		func() (Draft, error) {
			return SourceChecked(SourceCheckedParams{Core: core, Connector: "idp", Kind: "idp-audit", Position: "42", Records: 3})
		},
		func() (Draft, error) {
			return RecordEffect(RecordEffectParams{Core: core, System: "salesforce", Record: "account/42", Operation: "updated", ChangeID: "chg-1", Actor: "crm-helper"})
		},
		func() (Draft, error) {
			return SampleMetric(SampleMetricParams{Core: core, Name: "latency_ms", Value: 12.5})
		},
		func() (Draft, error) {
			return OrderPlaced(OrderPlacedParams{Core: core, OrderID: "ord-1", Amount: 42.5, Currency: "EUR"})
		},
		func() (Draft, error) {
			amount := 12.5
			return SampleAction(SampleActionParams{Core: core, Operation: "transfer", Amount: &amount})
		},
		func() (Draft, error) {
			return SampleView(SampleViewParams{Core: core, Page: "/home"})
		},
		func() (Draft, error) {
			return AgentIdentityRegistered(AgentIdentityRegisteredParams{Core: core, AgentID: "agent-7", Owner: "alice@acme.test", CredentialID: "cred-1"})
		},
		func() (Draft, error) {
			return AgentIdentityRotated(AgentIdentityRotatedParams{Core: core, AgentID: "agent-7", CredentialID: "cred-2", PreviousCredentialID: "cred-1"})
		},
		func() (Draft, error) {
			return AgentIdentityRetired(AgentIdentityRetiredParams{Core: core, AgentID: "agent-7"})
		},
		func() (Draft, error) {
			return AgentRunStart(AgentRunStartParams{Core: core, RunID: "run-1", AgentID: "agent-7", Task: str("update-crm")})
		},
		func() (Draft, error) {
			return AgentRunEnd(AgentRunEndParams{Core: core, RunID: "run-1", AgentID: "agent-7", Status: "completed"})
		},
		func() (Draft, error) {
			return AgentToolCall(AgentToolCallParams{Core: core, RunID: "run-1", CallID: "call-1", AgentID: "agent-7", Tool: "crm.update", Integration: "salesforce", Decision: "allowed",
				Arguments: &PayloadRef{Ref: "s3://bucket/args", Hash: hash}})
		},
		func() (Draft, error) {
			return AgentToolResult(AgentToolResultParams{Core: core, CallID: "call-1", Tool: "crm.update", Integration: "salesforce", Status: "succeeded"})
		},
		func() (Draft, error) {
			return PolicyDecision(PolicyDecisionParams{Core: core, Policy: "tool-allowlist", Decision: "allowed", CallID: str("call-1")})
		},
		func() (Draft, error) {
			return ApprovalGranted(ApprovalGrantedParams{Core: core, ApprovalID: "appr-1", Task: "update-crm"})
		},
		func() (Draft, error) {
			return IamGrant(IamGrantParams{Core: core, GrantID: "g-1", Subject: "00u1", SubjectKind: "agent", Permission: "crm.write", Standing: true, CredentialID: str("cred-1")})
		},
		func() (Draft, error) {
			return IamRevoke(IamRevokeParams{Core: core, GrantID: "g-1", Subject: "00u1"})
		},
		func() (Draft, error) {
			return IamIdentifierAssigned(IamIdentifierAssignedParams{Core: core, Subject: "00u1", SubjectKind: "human", System: "email", Identifier: "alice@acme.test"})
		},
		func() (Draft, error) {
			return IamSubjectDeactivated(IamSubjectDeactivatedParams{Core: core, Subject: "00u1"})
		},
	}
	var out []Draft
	for _, b := range build {
		d, err := b()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func TestEveryClassBuildsAValidEvent(t *testing.T) {
	reg, probs := registry.Load("../../../registry")
	if len(probs) > 0 {
		t.Fatalf("%v", probs)
	}
	ds := samples(t)
	if len(ds) != len(reg.LatestAll()) {
		t.Fatalf("%d samples for %d classes", len(ds), len(reg.LatestAll()))
	}
	seen := map[string]bool{}
	for i, d := range ds {
		seen[d.Class()] = true
		if d.ClassVersion() != 1 {
			t.Errorf("%s version %d", d.Class(), d.ClassVersion())
		}
		// Through canonical JSON and back, as it would travel.
		c, err := contract.Canonicalize(stamp(d, i+1))
		if err != nil {
			t.Fatalf("%s: %v", d.Class(), err)
		}
		parsed, err := contract.ParseJSON(c)
		if err != nil {
			t.Fatal(err)
		}
		if probs := contract.ValidateEmitted(parsed.(map[string]any), reg); len(probs) > 0 {
			t.Errorf("%s: %v", d.Class(), probs)
		}
	}
	for _, c := range reg.LatestAll() {
		if !seen[c.Name] {
			t.Errorf("no sample for %s", c.Name)
		}
	}
	if RegistryDigest != reg.Digest() {
		t.Errorf("SDK generated from %s, registry is %s", RegistryDigest, reg.Digest())
	}
}

func TestDefaultsAndCopies(t *testing.T) {
	d, err := AuditHold(AuditHoldParams{Core: Core{Principal: core.Principal, Outcome: "succeeded"}, HoldID: "h", Operation: "released", Scope: map[string]any{"a": map[string]any{"b": 1}}})
	if err != nil {
		t.Fatal(err)
	}
	m := d.Map()
	if m["action"] != "audit.hold" {
		t.Errorf("action defaults to the class name, got %v", m["action"])
	}
	for _, k := range []string{"resource", "authority", "payload_ref", "payload_hash"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s set when not given", k)
		}
	}
	m["extension"].(map[string]any)["scope"].(map[string]any)["a"] = "changed"
	if _, ok := d.Map()["extension"].(map[string]any)["scope"].(map[string]any)["a"].(map[string]any); !ok {
		t.Error("Map must return a copy")
	}
	if (Draft{}).Class() != "" {
		t.Error("zero Draft has a class")
	}
}

func TestRefusals(t *testing.T) {
	ok := AuditHoldParams{Core: core, HoldID: "h", Operation: "placed", Scope: map[string]any{}}
	cases := []struct {
		name   string
		change func(p *AuditHoldParams)
		want   string
	}{
		{"no principal", func(p *AuditHoldParams) { p.Principal = nil }, "principal must be a non-empty list"},
		{"principal kind", func(p *AuditHoldParams) { p.Principal = []Principal{{Kind: "robot", ID: "x"}} }, "principal[0].kind"},
		{"principal id", func(p *AuditHoldParams) { p.Principal = []Principal{{Kind: "human"}} }, "principal[0].id"},
		{"outcome", func(p *AuditHoldParams) { p.Outcome = "ok" }, "outcome must be one of"},
		{"enum", func(p *AuditHoldParams) { p.Operation = "paused" }, "operation must be one of"},
		{"required object", func(p *AuditHoldParams) { p.Scope = nil }, "scope is required"},
		{"payload hash", func(p *AuditHoldParams) { p.Payload = &PayloadRef{Ref: "x", Hash: "md5:1"} }, "payload must hold"},
	}
	for _, c := range cases {
		p := ok
		c.change(&p)
		if _, err := AuditHold(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := AuditQuery(AuditQueryParams{Core: core, Query: "q", Scope: map[string]any{}, AsOf: str("today")}); err == nil {
		t.Error("bad timestamp accepted")
	}
	if _, err := AuditDrop(AuditDropParams{Core: core, EmitterInstance: "i", DroppedClass: "c", FirstSeq: 1, LastSeq: 1 << 60, Count: 1, Reason: "spool_full"}); err == nil {
		t.Error("unsafe integer accepted")
	}
	// Several problems are reported together.
	_, err := AuditHold(AuditHoldParams{})
	if err == nil || strings.Count(err.Error(), ";") < 2 {
		t.Errorf("want several problems, got %v", err)
	}
}
