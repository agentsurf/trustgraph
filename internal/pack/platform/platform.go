// Package platform is the pack for the service's own classes. It carries
// what an operator decides by hand into the views, and answers the question
// an auditor asks of the log as a whole.
package platform

import (
	"context"
	"fmt"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/pack"
)

// Pack is the platform pack.
type Pack struct{}

func (Pack) Name() string { return "platform" }

// CheckedKey is the identifier a source.checked event shares with the
// source it checked. The coverage view reads it.
const CheckedKey = "checked_source"

func (Pack) Keys(ev pack.Event) []pack.Key {
	if ev.Class == "source.checked" {
		if v := ev.Extension("connector"); v != "" {
			return []pack.Key{{Name: CheckedKey, Value: v}}
		}
	}
	return nil
}

func (Pack) Reaches(pack.Event) []string  { return nil }
func (Pack) Linkers() []pack.Linker       { return nil }
func (Pack) Resolvers() []pack.Resolver   { return []pack.Resolver{Override{}} }
func (Pack) Connectors() []pack.Connector { return nil }
func (Pack) Questions() []pack.Question   { return []pack.Question{Attestation{}} }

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

// Attestation answers: for this period, what does the log hold, what could
// it not see, and is that final yet? The answer is a dated deliverable: it
// is signed and kept, and says on its face when it is provisional.
type Attestation struct{}

func (Attestation) Name() string { return "attestation" }

func (Attestation) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "pack", Description: "The evidence pack handed to an auditor for a period, with its gaps stated."}
}

func (Attestation) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	for k := range params {
		if k != "from" && k != "to" {
			return nil, fmt.Errorf("an attestation takes a period, from and to, and nothing else, not %q", k)
		}
	}
	if !contract.IsTimestamp(params["from"]) || !contract.IsTimestamp(params["to"]) {
		return nil, fmt.Errorf("an attestation needs a period: from and to, as RFC 3339 UTC times ending in Z")
	}
	from, _ := time.Parse(time.RFC3339Nano, params["from"])
	to, _ := time.Parse(time.RFC3339Nano, params["to"])
	if !from.Before(to) {
		return nil, fmt.Errorf("the period ends before it starts")
	}
	cov, err := c.Coverage(ctx, asOf, to)
	if err != nil {
		return nil, err
	}
	summary, err := c.Summary(ctx, from, to, asOf)
	if err != nil {
		return nil, err
	}
	findings, err := c.Findings(ctx, asOf)
	if err != nil {
		return nil, err
	}
	// What the log could not see, said in one place.
	gaps := []any{}
	sources, _ := cov["sources"].([]any)
	for _, s := range sources {
		m, _ := s.(map[string]any)
		switch {
		case m["state"] == "gap":
			gaps = append(gaps, map[string]any{"system": m["source_id"], "reason": m["gap_reason"]})
		case m["state"] == "never_seen":
			gaps = append(gaps, map[string]any{"source_id": m["source_id"], "reason": "not_enabled", "detail": "the manifest lists this source and nothing has arrived from it"})
		}
	}
	final, _ := cov["final"].(map[string]any)
	out := map[string]any{
		"period":      map[string]any{"from": params["from"], "to": params["to"]},
		"provisional": final["provisional"],
		"behind":      final["behind"],
		"coverage":    cov,
		"gaps":        gaps,
		"events":      summary,
		"findings":    findings,
	}
	return out, nil
}
