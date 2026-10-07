package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/feed"
)

// CredentialConfidence is how sure a join on a credential is. A credential
// is issued to one holder, but nothing passed an id along: the join rests on
// the credential not having been shared or replayed.
const CredentialConfidence = 0.9

// Credential links a run to the grant its credential was issued under. This
// is what makes a chain begin at the permission, not at the run.
type Credential struct{}

func (Credential) Method() string  { return pack.MethodCredential }
func (Credential) Version() string { return "1" }

func (Credential) Link(ctx context.Context, ev pack.Event, r pack.Reader) ([]pack.Edge, error) {
	if ev.Class != "agent.run.start" && ev.Class != "iam.grant" {
		return nil, nil
	}
	cred := ev.Extension("credential_id")
	if cred == "" {
		return nil, nil
	}
	others, err := r.ByKey(ctx, "credential_id", cred)
	if err != nil {
		return nil, err
	}
	var edges []pack.Edge
	for _, o := range others {
		run, grant := ev, o
		if ev.Class == "iam.grant" {
			run, grant = o, ev
		}
		if run.Class != "agent.run.start" || grant.Class != "iam.grant" {
			continue
		}
		edges = append(edges, pack.Edge{
			From: run.ID, To: grant.ID, Type: pack.AuthorisedBy, Confidence: CredentialConfidence,
			Evidence:   map[string]any{"key": "credential_id", "value": cred},
			AssertedAt: pack.Later(run.Receipt, grant.Receipt),
		})
	}
	return edges, nil
}

// Registry keeps who each agent is and who answers for it, from what the
// agent registry recorded.
type Registry struct{}

func (Registry) Name() string    { return "registry" }
func (Registry) Version() string { return "1" }

func (Registry) Resolve(_ context.Context, ev pack.Event, _ pack.Reader) ([]pack.Alias, error) {
	id := ev.Extension("agent_id")
	at, _ := ev.Body[contract.FieldEventTime].(string)
	self := pack.Alias{
		EntitySystem: pack.AgentSystem, EntityID: id, Kind: pack.KindPrincipal,
		System: pack.AgentSystem, ExternalID: id, Relation: pack.SameAs, Confidence: 1, ValidFrom: at,
	}
	switch ev.Class {
	case "agent.identity.registered":
		out := []pack.Alias{self}
		if owner := ev.Extension("owner"); owner != "" && owner != NoOwner {
			owned := self
			// The owner is kept as the registry wrote it and resolved when
			// asked for: the address may change hands, the person may leave.
			owned.System, owned.ExternalID, owned.Relation = pack.OwnerRef, owner, pack.OwnedBy
			out = append(out, owned)
		}
		return out, nil
	case "agent.identity.retired":
		self.Ends = true
		self.Reason = "the agent was retired"
		return []pack.Alias{self}, nil
	}
	return nil, nil
}

// NoOwner is what the registry feed writes when a registration names no
// owner. The class requires the field, and a gap is said, not left blank.
const NoOwner = "unassigned"

// RegistryFeed pulls the agent registry's log of registrations.
type RegistryFeed struct{}

func (RegistryFeed) Manifest() pack.SourceManifest {
	return pack.SourceManifest{
		Kind:        "agent-registry",
		Emits:       []string{"agent.identity.registered", "agent.identity.rotated", "agent.identity.retired"},
		CannotSee:   []string{"agents that run without being registered", "what a registered agent did"},
		Description: "The agent registry's log of registrations, credential rotations and retirements, read over HTTP.",
	}
}

func (RegistryFeed) Pull(ctx context.Context, config map[string]string, position string) ([]pack.Record, string, error) {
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
		rec := pack.Record{SourceID: r.String("id"), Time: t, Principal: feed.Actor(r, "agent-registry"), Outcome: "succeeded", Resource: r.String("agent_id")}
		ext := map[string]any{"agent_id": r.String("agent_id")}
		opt := func(names ...string) {
			for _, n := range names {
				if v := r.String(n); v != "" {
					ext[n] = v
				}
			}
		}
		switch r.String("type") {
		case "registered":
			rec.Class, rec.Action = "agent.identity.registered", "register"
			ext["owner"], ext["credential_id"] = r.String("owner"), r.String("credential_id")
			if ext["owner"] == "" {
				ext["owner"] = NoOwner
			}
			opt("display_name", "model")
		case "rotated":
			rec.Class, rec.Action = "agent.identity.rotated", "rotate"
			ext["credential_id"], ext["previous_credential_id"] = r.String("credential_id"), r.String("previous_credential_id")
		case "retired":
			rec.Class, rec.Action = "agent.identity.retired", "retire"
			opt("reason")
		default:
			return nil, "", fmt.Errorf("record %q has type %q, which this connector does not map", rec.SourceID, r.String("type"))
		}
		rec.Extension = ext
		out = append(out, rec)
	}
	return out, next, nil
}

// Orphans answers: which agent identities have no active human owner?
type Orphans struct{}

func (Orphans) Name() string { return "orphans" }

func (Orphans) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "alert", Description: "An agent nobody answers for is given an owner or retired. The same check raises a finding without being asked."}
}

func (Orphans) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	for k := range params {
		return nil, fmt.Errorf("the orphans question takes no parameter, not %q", k)
	}
	agents, err := c.Owned(ctx, pack.AgentSystem, asOf)
	if err != nil {
		return nil, err
	}
	orphans := []any{}
	unverified := 0
	for _, a := range agents {
		if a.Unverified {
			unverified++
		}
		reason := a.Orphan()
		if reason == "" {
			continue
		}
		row := map[string]any{"agent_id": a.ExternalID, "entity": a.Entity, "reason": reason}
		if a.OwnerRaw != "" {
			row["owner"] = a.OwnerRaw
		}
		if a.Owner != nil {
			row["owner_entity"] = a.Owner.ID
		}
		orphans = append(orphans, row)
	}
	out := map[string]any{"agents": len(agents), "orphans": orphans}
	if unverified > 0 {
		// Said, not hidden: with no directory there is nothing to check an owner against.
		out["owner_unverified"] = unverified
		out["note"] = "no identity provider's directory is known, so named owners cannot be checked"
	}
	return out, nil
}
