// Package platform is the pack for the service's own classes. It carries
// what an operator decides by hand into the views.
package platform

import (
	"context"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/pack"
)

// Pack is the platform pack.
type Pack struct{}

func (Pack) Name() string                 { return "platform" }
func (Pack) Keys(pack.Event) []pack.Key   { return nil }
func (Pack) Linkers() []pack.Linker       { return nil }
func (Pack) Resolvers() []pack.Resolver   { return []pack.Resolver{Override{}} }
func (Pack) Connectors() []pack.Connector { return nil }
func (Pack) Questions() []pack.Question   { return nil }

// Override applies an operator's resolution override. The override is an
// event in the evidence log; the alias it yields is rebuilt from that event
// like any other, and never edits the alias it replaces.
type Override struct{}

func (Override) Name() string    { return "override" }
func (Override) Version() string { return "1" }

func (Override) Resolve(_ context.Context, ev pack.Event, _ pack.Reader) ([]pack.Alias, error) {
	if ev.Class != "resolution.override" {
		return nil, nil
	}
	from := ev.Extension("valid_from")
	if from == "" {
		from, _ = ev.Body[contract.FieldEventTime].(string)
	}
	return []pack.Alias{{
		EntityRef: ev.Extension("entity_id"), System: ev.Extension("system"), ExternalID: ev.Extension("external_id"),
		Relation: ev.Extension("relation"), Confidence: 1, ValidFrom: from, ValidTo: ev.Extension("valid_to"),
		Supersedes: ev.Extension("supersedes"), Reason: ev.Extension("reason"),
	}}, nil
}
