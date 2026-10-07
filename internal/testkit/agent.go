package testkit

import (
	"testing"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// AgentRun is the events of one agent run, as the agent pack's classes.
type AgentRun struct {
	Agent, RunID, Approval string
	Identity, Approved     map[string]any
	Start, End             map[string]any
	Decisions, Calls       []map[string]any
	Results                []map[string]any
}

// All returns the run's events in the order they happened.
func (r *AgentRun) All() []map[string]any {
	out := []map[string]any{r.Identity, r.Approved, r.Start}
	for i := range r.Calls {
		out = append(out, r.Decisions[i], r.Calls[i])
		if i < len(r.Results) {
			out = append(out, r.Results[i])
		}
	}
	return append(out, r.End)
}

// ID returns an event's id.
func ID(ev map[string]any) string { s, _ := ev[contract.FieldID].(string); return s }

var agentSeq int

// NewAgentRun builds a run by a named agent with a number of tool calls.
// With deny set, policy denies the first call and nothing comes back.
func NewAgentRun(t testing.TB, tenant, agent, run string, calls int, deny bool) *AgentRun {
	t.Helper()
	agentSeq++
	seq := agentSeq * 100
	next := func() int { seq++; return seq }
	human := []audit.Principal{{Kind: "human", ID: "alice@example.test", System: "okta"}}
	actors := append(append([]audit.Principal{}, human...), audit.Principal{Kind: "agent", ID: agent})
	chain := audit.NewChain()
	stamp := func(d audit.Draft, err error, source string, corr audit.Correlation) map[string]any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		ev := Stamp(t, d, tenant, source+"-1", next())
		ev[contract.FieldSourceID] = source
		c := map[string]any{contract.CorrChainID: corr.ChainID, contract.CorrTraceID: corr.TraceID, contract.CorrSpanID: corr.SpanID}
		if corr.RequestID != "" {
			c[contract.CorrRequestID] = corr.RequestID
		}
		ev[contract.FieldCorrelation] = c
		return ev
	}
	r := &AgentRun{Agent: agent, RunID: run, Approval: "appr-" + run}
	d, err := audit.AgentIdentityRegistered(audit.AgentIdentityRegisteredParams{
		Core:    audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "agent-registry"}}, Outcome: "succeeded"},
		AgentID: agent, Owner: "alice@example.test", CredentialID: "cred-" + agent,
	})
	r.Identity = stamp(d, err, "agent-runtime", chain)
	d, err = audit.ApprovalGranted(audit.ApprovalGrantedParams{
		Core: audit.Core{Principal: human, Outcome: "allowed"}, ApprovalID: r.Approval, Task: "update-crm", AgentID: &agent,
	})
	r.Approved = stamp(d, err, "agent-runtime", chain)
	task := "update-crm"
	d, err = audit.AgentRunStart(audit.AgentRunStartParams{
		Core: audit.Core{Principal: actors, Outcome: "succeeded", Authority: r.Approval}, RunID: run, AgentID: agent, ApprovalID: &r.Approval, Task: &task,
	})
	r.Start = stamp(d, err, "agent-runtime", chain)
	status := "completed"
	for i := 0; i < calls; i++ {
		call := chain.ForCall()
		decision, outcome := "allowed", "attempted"
		if deny {
			decision, outcome = "denied", "denied"
		}
		d, err = audit.PolicyDecision(audit.PolicyDecisionParams{
			Core: audit.Core{Principal: actors, Outcome: decision}, Policy: "tool-allowlist", Decision: decision, RunID: &run, CallID: &call.RequestID,
		})
		r.Decisions = append(r.Decisions, stamp(d, err, "agent-runtime", call))
		d, err = audit.AgentToolCall(audit.AgentToolCallParams{
			Core:  audit.Core{Principal: actors, Outcome: outcome, Resource: "crm/account-42", Authority: r.Approval},
			RunID: run, CallID: call.RequestID, AgentID: agent, Tool: "crm.update", Integration: "salesforce", Decision: decision,
		})
		r.Calls = append(r.Calls, stamp(d, err, "agent-runtime", call))
		if deny {
			status = "failed"
			break
		}
		d, err = audit.AgentToolResult(audit.AgentToolResultParams{
			Core:   audit.Core{Principal: []audit.Principal{{Kind: "agent", ID: agent}, {Kind: "service", ID: "tool-gateway"}}, Outcome: "succeeded", Resource: "crm/account-42"},
			CallID: call.RequestID, Tool: "crm.update", Integration: "salesforce", Status: "succeeded",
		})
		r.Results = append(r.Results, stamp(d, err, "tool-gateway", call))
	}
	d, err = audit.AgentRunEnd(audit.AgentRunEndParams{Core: audit.Core{Principal: actors, Outcome: "succeeded"}, RunID: run, AgentID: agent, Status: status})
	r.End = stamp(d, err, "agent-runtime", chain)
	return r
}
