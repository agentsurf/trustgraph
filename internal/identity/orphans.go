package identity

import (
	"context"

	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/pack"
)

// KindOrphan is the finding raised for an agent nobody answers for.
const KindOrphan = "orphan_agent"

// Evaluate looks for agents nobody answers for and keeps one open finding
// for each. Nobody has to ask: an agent whose owner has left is found on the
// next pass, and the finding is resolved when somebody answers for it again
// or the agent is retired.
func Evaluate(ctx context.Context, tx *db.Tx, tenant, now string) ([]completeness.Finding, error) {
	agents, err := Owned(ctx, tx, tenant, pack.AgentSystem, now, now)
	if err != nil {
		return nil, err
	}
	open := map[string]completeness.Finding{}
	all, err := completeness.Findings(ctx, tx, tenant, true)
	if err != nil {
		return nil, err
	}
	for _, f := range all {
		if f.Kind == KindOrphan {
			open[f.Subject] = f
		}
	}
	var raised []completeness.Finding
	for _, a := range agents {
		reason := a.Orphan()
		have, isOpen := open[a.ExternalID]
		delete(open, a.ExternalID)
		if reason == "" {
			if isOpen {
				if err := completeness.Resolve(ctx, tx, tenant, have.ID, now, "somebody answers for the agent again"); err != nil {
					return nil, err
				}
			}
			continue
		}
		if isOpen && have.Body["reason"] == reason {
			continue
		}
		body := map[string]any{"agent_id": a.ExternalID, "entity": a.Entity, "reason": reason}
		if a.OwnerRaw != "" {
			body["owner"] = a.OwnerRaw
		}
		if a.Owner != nil {
			body["owner_entity"] = a.Owner.ID
		}
		f := completeness.Finding{Kind: KindOrphan, Subject: a.ExternalID, AsOf: now, Body: body}
		if isOpen {
			f.Corrects = have.ID
		}
		if _, err := completeness.Raise(ctx, tx, tenant, &f); err != nil {
			return nil, err
		}
		raised = append(raised, f)
	}
	// What is left open belongs to agents that are no longer active.
	for _, f := range open {
		if err := completeness.Resolve(ctx, tx, tenant, f.ID, now, "the agent is no longer active"); err != nil {
			return nil, err
		}
	}
	return raised, nil
}
