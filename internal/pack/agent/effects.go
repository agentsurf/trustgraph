package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/feed"
)

// How sure each join to an effect is before candidates are counted. A
// fingerprint matches what was changed; actor and time match only who and
// when. Each is divided by the number of tool calls it could equally be.
const (
	FingerprintConfidence = 0.95
	ActorTimeConfidence   = 0.8
	// Window is how long before an effect a tool call may be and still be
	// taken as its cause by actor and time alone.
	Window = 5 * time.Minute
)

// Effects links a change in a system of record to the tool call that caused
// it. It climbs the join ladder: the request id the system kept, if it kept
// one; a fingerprint of what was changed; failing both, the same actor on
// the same system shortly before. An inferred link says so, with a number
// that was computed. When better evidence arrives the link is replaced, not
// edited: the old one is kept and superseded.
type Effects struct{}

func (Effects) Method() string  { return pack.MethodNativeReference }
func (Effects) Version() string { return "1" }

func eventTime(ev pack.Event) time.Time {
	s, _ := ev.Body[contract.FieldEventTime].(string)
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// seen keeps the events of a class that had been sealed by the time the
// event being linked was. Linking then gives the same edges whether events
// are linked as they arrive or all at once in a rebuild.
func seen(events []pack.Event, class string, upTo int64) []pack.Event {
	var out []pack.Event
	for _, e := range events {
		if e.Class == class && e.IngestSeq <= upTo {
			out = append(out, e)
		}
	}
	return out
}

func (l Effects) Link(ctx context.Context, ev pack.Event, r pack.Reader) ([]pack.Edge, error) {
	// The effects whose best link may have changed because of this event.
	touched := map[string]pack.Event{}
	add := func(name, value string) error {
		if value == "" {
			return nil
		}
		list, err := r.ByKey(ctx, name, value)
		for _, e := range seen(list, "record.effect", ev.IngestSeq) {
			touched[e.ID] = e
		}
		return err
	}
	var err error
	switch ev.Class {
	case "record.effect":
		// Another record of the same change may carry what this one lacks.
		err = add("change_id", ev.Extension("change_id"))
	case "agent.tool.call":
		for name, value := range map[string]string{
			"call_id":      ev.Extension("call_id"),
			"fingerprint":  ev.Extension("fingerprint"),
			"actor_system": ev.Extension("agent_id") + "|" + ev.Extension("integration"),
		} {
			if err == nil {
				err = add(name, value)
			}
		}
		// And the other records of those changes.
		for _, e := range touched {
			if err == nil {
				err = add("change_id", e.Extension("change_id"))
			}
		}
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var edges []pack.Edge
	for _, effect := range touched {
		edge, err := l.relink(ctx, effect, ev, r)
		if err != nil {
			return nil, err
		}
		if edge != nil {
			edges = append(edges, *edge)
		}
	}
	return edges, nil
}

type link struct {
	parent     pack.Event
	method     string
	confidence float64
	evidence   map[string]any
	variant    string
}

// best finds the strongest link an effect has, from what had been sealed
// when the trigger was.
func (Effects) best(ctx context.Context, effect, trigger pack.Event, r pack.Reader) (*link, error) {
	at := eventTime(effect)
	calls := func(name, value string, from time.Time) ([]pack.Event, error) {
		list, err := r.ByKey(ctx, name, value)
		var out []pack.Event
		for _, c := range seen(list, "agent.tool.call", trigger.IngestSeq) {
			if t := eventTime(c); !t.After(at) && !t.Before(from) {
				out = append(out, c)
			}
		}
		return out, err
	}
	nearest := func(list []pack.Event) pack.Event {
		best := list[0]
		for _, c := range list[1:] {
			if eventTime(c).After(eventTime(best)) {
				best = c
			}
		}
		return best
	}
	// 1. The request id, on this record or on another record of the same change.
	siblings, err := r.ByKey(ctx, "change_id", effect.Extension("change_id"))
	if err != nil {
		return nil, err
	}
	for _, s := range seen(siblings, "record.effect", trigger.IngestSeq) {
		id := s.Extension("request_id")
		if id == "" {
			continue
		}
		list, err := r.ByKey(ctx, "call_id", id)
		if err != nil {
			return nil, err
		}
		if found := seen(list, "agent.tool.call", trigger.IngestSeq); len(found) > 0 {
			return &link{parent: found[0], method: pack.MethodNativeReference, confidence: 1,
				evidence: map[string]any{"request_id": id, "record": s.ID}}, nil
		}
	}
	// 2. A fingerprint of what was changed.
	if fp := effect.Extension("fingerprint"); fp != "" {
		list, err := calls("fingerprint", fp, time.Time{})
		if err != nil {
			return nil, err
		}
		if n := len(list); n > 0 {
			return &link{parent: nearest(list), method: pack.MethodFingerprint, confidence: FingerprintConfidence / float64(n),
				evidence: map[string]any{"fingerprint": fp, "candidates": n}, variant: fmt.Sprint(n)}, nil
		}
	}
	// 3. The same actor on the same system, shortly before.
	list, err := calls("actor_system", effect.Extension("actor")+"|"+effect.Extension("system"), at.Add(-Window))
	if err != nil {
		return nil, err
	}
	if n := len(list); n > 0 {
		return &link{parent: nearest(list), method: pack.MethodActorTime, confidence: ActorTimeConfidence / float64(n),
			evidence: map[string]any{"actor": effect.Extension("actor"), "system": effect.Extension("system"), "candidates": n, "window_seconds": Window.Seconds()},
			variant:  fmt.Sprint(n)}, nil
	}
	return nil, nil
}

// relink asserts an effect's best link if it is not the one already held.
func (l Effects) relink(ctx context.Context, effect, trigger pack.Event, r pack.Reader) (*pack.Edge, error) {
	want, err := l.best(ctx, effect, trigger, r)
	if err != nil || want == nil {
		return nil, err
	}
	held, err := r.Into(ctx, effect.ID, pack.Caused)
	if err != nil {
		return nil, err
	}
	edge := &pack.Edge{
		From: want.parent.ID, To: effect.ID, Type: pack.Caused, Method: want.method, Confidence: want.confidence,
		Evidence: want.evidence, Variant: want.variant,
		AssertedAt: pack.Later(pack.Later(effect.Receipt, want.parent.Receipt), trigger.Receipt),
	}
	for _, h := range held {
		if h.Method != pack.MethodNativeReference && h.Method != pack.MethodFingerprint && h.Method != pack.MethodActorTime {
			continue
		}
		if h.From == edge.From && h.Method == edge.Method && h.Confidence == edge.Confidence {
			return nil, nil // already held
		}
		edge.Supersedes = h.ID
		switch {
		case h.From != edge.From && edge.Method == pack.MethodNativeReference:
			edge.Reason = fmt.Sprintf("the system's own record names request %v, which belongs to a different tool call than the one inferred by %s", want.evidence["request_id"], h.Method)
		case h.From != edge.From:
			edge.Reason = fmt.Sprintf("%s now points to a different tool call than %s did", edge.Method, h.Method)
		case h.Method != edge.Method:
			edge.Reason = fmt.Sprintf("the link inferred by %s was confirmed by %s", h.Method, edge.Method)
		default:
			edge.Reason = fmt.Sprintf("the number of tool calls it could be changed from %v to %v", h.Evidence["candidates"], want.evidence["candidates"])
		}
		break
	}
	return edge, nil
}

// VendorAudit pulls the audit log of a system of record.
type VendorAudit struct{}

func (VendorAudit) Manifest() pack.SourceManifest {
	return pack.SourceManifest{
		Kind:        "vendor-audit",
		Emits:       []string{"record.effect"},
		CannotSee:   []string{"why a change was made", "which agent run asked for it, unless the caller's request id was kept"},
		Description: "A system of record's audit log of changes, read over HTTP.",
	}
}

func (VendorAudit) Pull(ctx context.Context, config map[string]string, position string) ([]pack.Record, string, error) {
	raw, next, err := feed.Pull(ctx, config, position)
	if err != nil {
		return nil, "", err
	}
	var out []pack.Record
	for _, r := range raw {
		t, err := r.Time()
		if err != nil {
			return nil, "", err
		}
		if r.String("type") != "change" {
			return nil, "", fmt.Errorf("record %q has type %q, which this connector does not map", r.String("id"), r.String("type"))
		}
		actor := r.String("actor")
		ext := map[string]any{
			"system": r.String("system"), "record": r.String("record"), "operation": r.String("operation"),
			"change_id": r.String("change_id"), "actor": actor,
		}
		for _, n := range []string{"request_id", "fingerprint"} {
			if v := r.String(n); v != "" {
				ext[n] = v
			}
		}
		kind := r.String("actor_kind")
		if kind == "" {
			kind = "service"
		}
		out = append(out, pack.Record{
			SourceID: r.String("id"), Time: t, Class: "record.effect", Action: r.String("operation"), Outcome: "succeeded",
			Resource: r.String("record"), Principal: []map[string]any{{"kind": kind, "id": actor}}, Extension: ext,
		})
	}
	return out, next, nil
}

// Calibration answers: how often were the inferred joins right, where a
// later exact join settled it?
type Calibration struct{}

func (Calibration) Name() string { return "calibration" }

func (Calibration) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "report", Description: "A join method whose measured accuracy is below the confidence it states is retuned or turned off."}
}

func (Calibration) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	for k := range params {
		return nil, fmt.Errorf("the calibration question takes no parameter, not %q", k)
	}
	return c.Calibration(ctx, asOf)
}
