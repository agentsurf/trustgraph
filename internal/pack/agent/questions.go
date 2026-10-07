package agent

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/pack"
)

func window(params map[string]string, fallback time.Duration, allowed ...string) (time.Duration, error) {
	for k := range params {
		ok := k == "window"
		for _, a := range allowed {
			ok = ok || k == a
		}
		if !ok {
			return 0, fmt.Errorf("unknown parameter %q", k)
		}
	}
	if params["window"] == "" {
		return fallback, nil
	}
	w, err := time.ParseDuration(params["window"])
	if err != nil || w <= 0 {
		return 0, fmt.Errorf("window must be a duration such as 1h")
	}
	return w, nil
}

func agentOf(ev pack.Event) string {
	if id := ev.Extension("agent_id"); id != "" {
		return id
	}
	principals, _ := ev.Body[contract.FieldPrincipal].([]any)
	for _, p := range principals {
		if m, _ := p.(map[string]any); m["kind"] == "agent" {
			id, _ := m["id"].(string)
			return id
		}
	}
	return ""
}

// received keeps the events that had arrived by a time and happened in a period.
func received(events []pack.Event, from, to, asOf time.Time) []pack.Event {
	limit := contract.FormatSortable(asOf)
	var out []pack.Event
	for _, e := range events {
		if t := eventTime(e); e.Receipt <= limit && !t.Before(from) && t.Before(to) {
			out = append(out, e)
		}
	}
	return out
}

// Denials answers: which agents are being denied by policy far more than
// they were?
type Denials struct{}

func (Denials) Name() string { return "denials" }

func (Denials) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "alert", Description: "A spike in policy denials for an agent is looked at: the agent is misconfigured, or is trying what it should not."}
}

// DenialThreshold is how many denials in a window are worth an alert, when
// they are also at least three times the window before.
const DenialThreshold = 10

func (Denials) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	w, err := window(params, time.Hour)
	if err != nil {
		return nil, err
	}
	all, err := c.ByClass(ctx, "policy.decision")
	if err != nil {
		return nil, err
	}
	count := func(from, to time.Time) map[string]int {
		m := map[string]int{}
		for _, e := range received(all, from, to, asOf) {
			if e.Extension("decision") == "denied" {
				m[agentOf(e)]++
			}
		}
		return m
	}
	now, before := count(asOf.Add(-w), asOf.Add(time.Nanosecond)), count(asOf.Add(-2*w), asOf.Add(-w))
	agents := []any{}
	alerts := 0
	names := make([]string, 0, len(now))
	for a := range now {
		names = append(names, a)
	}
	sort.Strings(names)
	for _, a := range names {
		alert := now[a] >= DenialThreshold && now[a] >= 3*before[a]
		if alert {
			alerts++
		}
		// Policy decisions are a control class: the counts are exact.
		agents = append(agents, map[string]any{"agent_id": a, "denied": now[a], "denied_in_window_before": before[a], "alert": alert, "sampling_rate": 1})
	}
	return map[string]any{"window_seconds": w.Seconds(), "threshold": DenialThreshold, "agents": agents, "alerts": alerts}, nil
}

// Drift answers: which agents used a tool they had never used before?
type Drift struct{}

func (Drift) Name() string { return "drift" }

func (Drift) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "alert", Description: "An agent using a tool it never used before is checked against what it was approved to do."}
}

func (Drift) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	w, err := window(params, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	all, err := c.ByClass(ctx, "agent.tool.call")
	if err != nil {
		return nil, err
	}
	start := asOf.Add(-w)
	established := map[string]bool{} // agents that had acted before the window
	known := map[string]bool{}       // agent|tool pairs seen before the window
	for _, e := range received(all, time.Time{}, start, asOf) {
		established[agentOf(e)] = true
		known[agentOf(e)+"|"+e.Extension("tool")] = true
	}
	drift := []any{}
	flagged := map[string]bool{}
	for _, e := range received(all, start, asOf.Add(time.Nanosecond), asOf) {
		a, key := agentOf(e), agentOf(e)+"|"+e.Extension("tool")
		// A new agent's first tools are not drift: there is nothing to drift from.
		if !established[a] || known[key] || flagged[key] {
			continue
		}
		flagged[key] = true
		drift = append(drift, map[string]any{"agent_id": a, "tool": e.Extension("tool"), "integration": e.Extension("integration"),
			"first_used": e.Body[contract.FieldEventTime], "event": e.ID})
	}
	return map[string]any{"window_seconds": w.Seconds(), "drift": drift, "alerts": len(drift), "sampling_rate": 1}, nil
}

// Attributable answers the executive question: of the effects observed in
// systems of record, what share trace back to a named human? The share is
// never shown alone: the count of declared gaps stands beside it.
type Attributable struct{}

func (Attributable) Name() string { return "attributable-coverage" }

func (Attributable) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "report", Description: "The number reported upward: the share of effects that trace to a named human, with the gaps beside it. A fall is investigated."}
}

func (Attributable) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	w, err := window(params, 30*24*time.Hour)
	if err != nil {
		return nil, err
	}
	all, err := c.ByClass(ctx, "record.effect")
	if err != nil {
		return nil, err
	}
	effects := received(all, asOf.Add(-w), asOf.Add(time.Nanosecond), asOf)
	attributable, weakest := 0, 1.0
	unattributed := []any{}
	for _, e := range effects {
		chain, err := c.Chain(ctx, e.ID, asOf)
		if err != nil {
			return nil, err
		}
		human := false
		nodes, _ := chain["nodes"].([]any)
		for _, n := range nodes {
			node, _ := n.(map[string]any)
			if class := node[contract.FieldClass]; class != "approval.granted" && class != "agent.run.start" {
				continue
			}
			principals, _ := node[contract.FieldPrincipal].([]any)
			for _, p := range principals {
				if m, _ := p.(map[string]any); m["kind"] == "human" {
					human = true
				}
			}
		}
		if !human {
			if len(unattributed) < 50 {
				unattributed = append(unattributed, map[string]any{"event": e.ID, "system": e.Extension("system"), "record": e.Extension("record")})
			}
			continue
		}
		attributable++
		if wl, _ := chain["weakest_link"].(map[string]any); wl != nil {
			if conf, _ := wl["confidence"].(float64); conf < weakest {
				weakest = conf
			}
		}
	}
	cov, err := c.Coverage(ctx, asOf, asOf)
	if err != nil {
		return nil, err
	}
	gaps := []any{}
	sources, _ := cov["sources"].([]any)
	for _, s := range sources {
		if m, _ := s.(map[string]any); m["state"] == "gap" {
			gaps = append(gaps, map[string]any{"system": m["source_id"], "reason": m["gap_reason"]})
		}
	}
	out := map[string]any{
		"window_seconds": w.Seconds(), "effects": len(effects), "attributable": attributable,
		"declared_gaps": len(gaps), "gaps": gaps, "unattributed": unattributed,
		// Effects are a control class: the counts are exact.
		"sampling_rate": 1,
		"note":          "the share covers only effects the log can see; the declared gaps are systems it cannot",
	}
	if len(effects) > 0 {
		out["share"] = float64(attributable) / float64(len(effects))
		out["least_sure_attribution"] = weakest
	}
	return out, nil
}
