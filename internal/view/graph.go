package view

import (
	"context"
	"time"

	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/pack"
)

// graph is what a question may look at, inside one transaction.
type graph struct {
	reader
}

// NewGraph gives a pack's question read-only access to a tenant's views.
func NewGraph(tx *db.Tx, tenant string) pack.Chains {
	return graph{reader{tx: tx, tenant: tenant}}
}

func (g graph) Chain(ctx context.Context, eventID string, asOf time.Time) (map[string]any, error) {
	return chain.Query(ctx, g.tx, g.tenant, eventID, asOf)
}

func (g graph) Owned(ctx context.Context, system string, asOf time.Time) ([]pack.Owned, error) {
	t := contract.FormatSortable(asOf)
	return identity.Owned(ctx, g.tx, g.tenant, system, t, t)
}

func (g graph) Coverage(ctx context.Context, asOf, through time.Time) (map[string]any, error) {
	res, err := coverage.Report(ctx, g.tx, g.tenant, asOf)
	if err != nil {
		return nil, err
	}
	out := res.Map()
	out["final"] = res.Provisional(through)
	return out, nil
}

func (g graph) Summary(ctx context.Context, from, to, asOf time.Time) (map[string]any, error) {
	return coverage.Summary(ctx, g.tx, g.tenant, from, to, asOf)
}

func (g graph) Calibration(ctx context.Context, asOf time.Time) (map[string]any, error) {
	return chain.Calibration(ctx, g.tx, g.tenant, asOf)
}

func (g graph) Findings(ctx context.Context, asOf time.Time) ([]any, error) {
	return coverage.FindingsAsOf(ctx, g.tx, g.tenant, asOf)
}
