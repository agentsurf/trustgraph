// Package agent is the agent pack: the classes, links and questions for work
// done by agents under a human's authority. The chain it assembles runs from
// an approval, through an agent identity and a run, to each tool call and
// what came back.
package agent

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/pack"
)

// Pack is the agent pack.
type Pack struct{}

func (Pack) Name() string { return "agent" }

// keyFields lists, per class, the extension fields that are shared
// identifiers. The chain id comes from the correlation and is added for
// every class.
var keyFields = map[string][]string{
	"agent.identity.registered": {"agent_id", "credential_id"},
	"agent.identity.rotated":    {"agent_id", "credential_id"},
	"agent.identity.retired":    {"agent_id"},
	"agent.run.start":           {"run_id", "agent_id", "approval_id", "credential_id"},
	"agent.run.end":             {"run_id", "agent_id"},
	"agent.tool.call":           {"run_id", "call_id", "agent_id"},
	"agent.tool.result":         {"call_id"},
	"policy.decision":           {"run_id", "call_id"},
	"approval.granted":          {"approval_id", "agent_id"},
	"record.effect":             {"change_id", "fingerprint"},
}

func (Pack) Keys(ev pack.Event) []pack.Key {
	fields, ok := keyFields[ev.Class]
	if !ok {
		return nil
	}
	var keys []pack.Key
	for _, f := range fields {
		if v := ev.Extension(f); v != "" {
			keys = append(keys, pack.Key{Name: f, Value: v})
		}
	}
	if corr, _ := ev.Body["correlation"].(map[string]any); corr != nil {
		if v, _ := corr["chain_id"].(string); v != "" {
			keys = append(keys, pack.Key{Name: "chain_id", Value: v})
		}
	}
	if ev.Class == "agent.tool.call" {
		// What an agent did, apart from when: the same agent using the same
		// tool on the same integration.
		keys = append(keys, pack.Key{Name: "signature", Value: Signature(ev)})
		// What a system of record may have to go on when it names no request.
		keys = append(keys, pack.Key{Name: "actor_system", Value: ev.Extension("agent_id") + "|" + ev.Extension("integration")})
		if v := ev.Extension("fingerprint"); v != "" {
			keys = append(keys, pack.Key{Name: "fingerprint", Value: v})
		}
	}
	if ev.Class == "record.effect" {
		keys = append(keys, pack.Key{Name: "actor_system", Value: ev.Extension("actor") + "|" + ev.Extension("system")})
		if v := ev.Extension("request_id"); v != "" {
			// The request id the caller passed is the tool call's call id.
			keys = append(keys, pack.Key{Name: "call_id", Value: v})
		}
	}
	return keys
}

// Signature names what a tool call did, apart from when.
func Signature(ev pack.Event) string {
	return ev.Extension("agent_id") + "|" + ev.Extension("tool") + "|" + ev.Extension("integration")
}

func (Pack) Reaches(ev pack.Event) []string {
	if ev.Class != "agent.tool.call" {
		return nil
	}
	if v := ev.Extension("integration"); v != "" {
		return []string{v}
	}
	return nil
}

func (Pack) Linkers() []pack.Linker { return []pack.Linker{PropagatedID{}, Credential{}, Effects{}} }

func (Pack) Questions() []pack.Question {
	return []pack.Question{Incident{}, Orphans{}, Calibration{}, Denials{}, Drift{}, Attributable{}}
}

func (Pack) Resolvers() []pack.Resolver { return []pack.Resolver{Registry{}} }

func (Pack) Connectors() []pack.Connector { return []pack.Connector{RegistryFeed{}, VendorAudit{}} }

// rule joins two classes on an identifier both carry.
type rule struct {
	from, to string
	edgeType string
	key      string
	// toHasNo, when set, limits the rule to "to" events without that field.
	toHasNo string
}

var rules = []rule{
	{"agent.run.start", "agent.identity.registered", pack.ActedAs, "agent_id", ""},
	{"agent.run.start", "approval.granted", pack.AuthorisedBy, "approval_id", ""},
	{"agent.run.start", "agent.tool.call", pack.Caused, "run_id", ""},
	{"agent.run.start", "agent.run.end", pack.Caused, "run_id", ""},
	{"agent.tool.call", "policy.decision", pack.AuthorisedBy, "call_id", ""},
	{"agent.tool.call", "agent.tool.result", pack.Caused, "call_id", ""},
	// A decision about the run as a whole, not about one call.
	{"agent.run.start", "policy.decision", pack.AuthorisedBy, "run_id", "call_id"},
}

// PropagatedID links events that carry the same identifier because somebody
// passed it along: a run id, a call id, an approval id. The join is exact.
type PropagatedID struct{}

func (PropagatedID) Method() string  { return pack.MethodPropagatedID }
func (PropagatedID) Version() string { return "1" }

func (PropagatedID) Link(ctx context.Context, ev pack.Event, r pack.Reader) ([]pack.Edge, error) {
	var edges []pack.Edge
	for _, rl := range rules {
		isFrom, isTo := ev.Class == rl.from, ev.Class == rl.to
		if !isFrom && !isTo {
			continue
		}
		value := ev.Extension(rl.key)
		if value == "" {
			continue
		}
		others, err := r.ByKey(ctx, rl.key, value)
		if err != nil {
			return nil, err
		}
		for _, o := range others {
			from, to := ev, o
			if isTo {
				from, to = o, ev
			}
			if o.ID == ev.ID || from.Class != rl.from || to.Class != rl.to {
				continue
			}
			if rl.toHasNo != "" && to.Extension(rl.toHasNo) != "" {
				continue
			}
			edges = append(edges, pack.Edge{
				From: from.ID, To: to.ID, Type: rl.edgeType, Confidence: 1,
				Evidence:   map[string]any{"key": rl.key, "value": value},
				AssertedAt: pack.Later(from.Receipt, to.Receipt),
			})
		}
	}
	return edges, nil
}

// Incident answers: given this effect, what is the chain back to the human
// who authorised it, and what else has the same signature?
type Incident struct{}

func (Incident) Name() string { return "incident" }

func (Incident) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "investigation", Description: "The path an investigator walks from an effect back to the human who authorised it."}
}

func (Incident) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	id := params["event"]
	if id == "" {
		return nil, fmt.Errorf("the incident question needs an event: the effect to start from")
	}
	chain, err := c.Chain(ctx, id, asOf)
	if err != nil {
		return nil, err
	}
	nodes, _ := chain["nodes"].([]any)
	edges, _ := chain["edges"].([]any)
	byID := map[string]map[string]any{}
	for _, n := range nodes {
		node, _ := n.(map[string]any)
		nid, _ := node["id"].(string)
		byID[nid] = node
	}

	// The authorising humans: whoever approved, and failing that whoever
	// heads the actor chain of the run.
	var humans []any
	seen := map[string]bool{}
	addHumans := func(class string) {
		for _, n := range nodes {
			node, _ := n.(map[string]any)
			if node["class"] != class {
				continue
			}
			principals, _ := node["principal"].([]any)
			for _, p := range principals {
				pm, _ := p.(map[string]any)
				pid, _ := pm["id"].(string)
				if pm["kind"] == "human" && !seen[pid] {
					seen[pid] = true
					humans = append(humans, map[string]any{"principal": pm, "event": node["id"], "class": class})
				}
			}
		}
	}
	addHumans("approval.granted")
	if len(humans) == 0 {
		addHumans("agent.run.start")
	}

	// The path from the effect to the approval, by fewest links.
	path := []any{}
	if _, ok := byID[id]; ok {
		next := map[string][]string{}
		for _, e := range edges {
			em, _ := e.(map[string]any)
			f, _ := em["from"].(string)
			t, _ := em["to"].(string)
			next[f] = append(next[f], t)
			next[t] = append(next[t], f)
		}
		prev := map[string]string{id: ""}
		queue := []string{id}
		target := ""
		for len(queue) > 0 && target == "" {
			cur := queue[0]
			queue = queue[1:]
			if byID[cur]["class"] == "approval.granted" {
				target = cur
				break
			}
			sort.Strings(next[cur])
			for _, n := range next[cur] {
				if _, done := prev[n]; !done {
					prev[n] = cur
					queue = append(queue, n)
				}
			}
		}
		// Walking back from the approval gives the path effect first,
		// authority last.
		for cur := target; cur != ""; cur = prev[cur] {
			path = append([]any{map[string]any{"id": cur, "class": byID[cur]["class"]}}, path...)
		}
	}

	// Every other tool call with the same signature: the same agent, tool
	// and integration.
	same := []any{}
	var signature string
	for _, n := range nodes {
		node, _ := n.(map[string]any)
		if node["class"] == "agent.tool.call" {
			ext, _ := node["extension"].(map[string]any)
			a, _ := ext["agent_id"].(string)
			t, _ := ext["tool"].(string)
			i, _ := ext["integration"].(string)
			signature = a + "|" + t + "|" + i
			break
		}
	}
	if signature != "" {
		others, err := c.ByKey(ctx, "signature", signature)
		if err != nil {
			return nil, err
		}
		limit := pack.Later("", asOf.UTC().Format("2006-01-02T15:04:05.000000000Z"))
		for _, o := range others {
			if _, inChain := byID[o.ID]; inChain || o.Receipt > limit {
				continue
			}
			same = append(same, map[string]any{"event": o.ID, "run_id": o.Extension("run_id"), "receipt_time": o.Receipt})
		}
	}
	out := map[string]any{
		"effect":             id,
		"chain":              chain,
		"authorising_humans": humans,
		"path_to_authority":  path,
		"same_signature":     same,
	}
	if signature != "" {
		out["signature"] = signature
	}
	return out, nil
}
