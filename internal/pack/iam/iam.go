// Package iam is the identity pack: what the identity provider's audit log
// says about who holds which permission, and which identifier names whom.
// Its events are attested: exactly as good as the provider's log.
package iam

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/feed"
)

// Pack is the identity pack.
type Pack struct{}

func (Pack) Name() string { return "iam" }

var keyFields = map[string][]string{
	"iam.grant":               {"grant_id", "subject", "credential_id"},
	"iam.revoke":              {"grant_id", "subject"},
	"iam.identifier.assigned": {"subject"},
	"iam.subject.deactivated": {"subject"},
}

func (Pack) Keys(ev pack.Event) []pack.Key {
	var keys []pack.Key
	for _, f := range keyFields[ev.Class] {
		if v := ev.Extension(f); v != "" {
			keys = append(keys, pack.Key{Name: f, Value: v})
		}
	}
	return keys
}

func (Pack) Reaches(pack.Event) []string  { return nil }
func (Pack) Linkers() []pack.Linker       { return []pack.Linker{Revocation{}} }
func (Pack) Resolvers() []pack.Resolver   { return []pack.Resolver{Directory{}} }
func (Pack) Connectors() []pack.Connector { return []pack.Connector{IDPAudit{}} }
func (Pack) Questions() []pack.Question   { return []pack.Question{AccessReview{}, Standing{}} }

// Revocation links a revocation to the grant it ends. The provider wrote the
// grant's id on both, so the join is exact.
type Revocation struct{}

func (Revocation) Method() string  { return pack.MethodPropagatedID }
func (Revocation) Version() string { return "1" }

func (Revocation) Link(ctx context.Context, ev pack.Event, r pack.Reader) ([]pack.Edge, error) {
	if ev.Class != "iam.grant" && ev.Class != "iam.revoke" {
		return nil, nil
	}
	id := ev.Extension("grant_id")
	others, err := r.ByKey(ctx, "grant_id", id)
	if err != nil {
		return nil, err
	}
	var edges []pack.Edge
	for _, o := range others {
		revoke, grant := ev, o
		if ev.Class == "iam.grant" {
			revoke, grant = o, ev
		}
		if revoke.Class != "iam.revoke" || grant.Class != "iam.grant" {
			continue
		}
		edges = append(edges, pack.Edge{
			From: revoke.ID, To: grant.ID, Type: pack.Targeted, Confidence: 1,
			Evidence:   map[string]any{"key": "grant_id", "value": id},
			AssertedAt: pack.Later(revoke.Receipt, grant.Receipt),
		})
	}
	return edges, nil
}

// Directory keeps the provider's view of who is who: each subject under the
// provider's own unchanging id, and the identifiers assigned to it over time.
type Directory struct{}

func (Directory) Name() string    { return "directory" }
func (Directory) Version() string { return "1" }

func (Directory) Resolve(_ context.Context, ev pack.Event, _ pack.Reader) ([]pack.Alias, error) {
	subject := ev.Extension("subject")
	at, _ := ev.Body[contract.FieldEventTime].(string)
	self := pack.Alias{
		EntitySystem: pack.IDPSystem, EntityID: subject, Kind: pack.KindPrincipal,
		System: pack.IDPSystem, ExternalID: subject, Relation: pack.SameAs, Confidence: 1, ValidFrom: at,
	}
	switch ev.Class {
	case "iam.identifier.assigned":
		named := self
		named.System, named.ExternalID = ev.Extension("system"), ev.Extension("identifier")
		// Assigning an identifier that somebody else holds ends their hold
		// on it from this moment. What they did while they held it stays theirs.
		return []pack.Alias{self, named}, nil
	case "iam.subject.deactivated":
		self.Ends = true
		self.Reason = "the subject was deactivated in the identity provider"
		return []pack.Alias{self}, nil
	}
	return nil, nil
}

// IDPAudit pulls an identity provider's audit log.
type IDPAudit struct{}

func (IDPAudit) Manifest() pack.SourceManifest {
	return pack.SourceManifest{
		Kind:        "idp-audit",
		Emits:       []string{"iam.grant", "iam.revoke", "iam.identifier.assigned", "iam.subject.deactivated"},
		CannotSee:   []string{"permissions granted outside the identity provider", "whether a granted permission was used"},
		Description: "The identity provider's audit log, read over HTTP.",
	}
}

func (IDPAudit) Pull(ctx context.Context, config map[string]string, position string) ([]pack.Record, string, error) {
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
		rec := pack.Record{SourceID: r.String("id"), Time: t, Principal: feed.Actor(r, "identity-provider"), Outcome: "succeeded"}
		ext := map[string]any{"subject": r.String("subject")}
		opt := func(names ...string) {
			for _, n := range names {
				if v := r.String(n); v != "" {
					ext[n] = v
				}
			}
		}
		kind := r.String("subject_kind")
		if kind == "" {
			kind = "human"
		}
		switch r.String("type") {
		case "grant":
			rec.Class, rec.Action, rec.Resource = "iam.grant", "grant", r.String("permission")
			ext["grant_id"], ext["permission"] = r.String("grant_id"), r.String("permission")
			ext["subject_kind"], ext["standing"] = kind, r.Bool("standing")
			opt("credential_id", "expires_at")
		case "revoke":
			rec.Class, rec.Action = "iam.revoke", "revoke"
			ext["grant_id"] = r.String("grant_id")
			opt("reason")
		case "identifier.assigned":
			rec.Class, rec.Action = "iam.identifier.assigned", "assign"
			ext["subject_kind"], ext["system"], ext["identifier"] = kind, r.String("system"), r.String("identifier")
			opt("display_name")
		case "subject.deactivated":
			rec.Class, rec.Action = "iam.subject.deactivated", "deactivate"
			opt("reason")
		default:
			// A record this connector does not understand is not dropped in
			// silence: the pull stops, and says where.
			return nil, "", fmt.Errorf("record %q has type %q, which this connector does not map", rec.SourceID, r.String("type"))
		}
		rec.Extension = ext
		out = append(out, rec)
	}
	return out, next, nil
}

// AccessReview answers: what permissions are held, when was each last used,
// and which have never been used?
type AccessReview struct{}

func (AccessReview) Name() string { return "access-review" }

func (AccessReview) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "report", Description: "The periodic access review: a permission that is held and never used is taken away."}
}

func (AccessReview) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	for k := range params {
		if k != "subject" {
			return nil, fmt.Errorf("the access review takes a subject and nothing else, not %q", k)
		}
	}
	limit := contract.FormatSortable(asOf)
	var grants []pack.Event
	var err error
	if s := params["subject"]; s != "" {
		grants, err = c.ByKey(ctx, "subject", s)
	} else {
		grants, err = c.ByClass(ctx, "iam.grant")
	}
	if err != nil {
		return nil, err
	}
	held, unused, revoked := []any{}, 0, 0
	for _, g := range grants {
		if g.Class != "iam.grant" || g.Receipt > limit {
			continue
		}
		row := map[string]any{
			"grant": g.ID, "grant_id": g.Extension("grant_id"), "subject": g.Extension("subject"),
			"permission": g.Extension("permission"), "granted_at": g.Body[contract.FieldEventTime],
		}
		ext, _ := g.Body[contract.FieldExtension].(map[string]any)
		row["standing"], _ = ext["standing"].(bool)
		related, err := c.ByKey(ctx, "grant_id", g.Extension("grant_id"))
		if err != nil {
			return nil, err
		}
		isRevoked := false
		for _, o := range related {
			if o.Class == "iam.revoke" && o.Receipt <= limit {
				isRevoked = true
				row["revoked_at"] = o.Body[contract.FieldEventTime]
			}
		}
		if isRevoked {
			revoked++
			continue // no longer held
		}
		// Use is a run that started with the credential issued under the grant.
		uses, last := 0, ""
		if cred := g.Extension("credential_id"); cred != "" {
			row["credential_id"] = cred
			runs, err := c.ByKey(ctx, "credential_id", cred)
			if err != nil {
				return nil, err
			}
			for _, o := range runs {
				if o.Class != "agent.run.start" || o.Receipt > limit {
					continue
				}
				uses++
				if at, _ := o.Body[contract.FieldEventTime].(string); contract.SortableTime(at) > contract.SortableTime(last) || last == "" {
					last = at
				}
			}
		}
		row["uses"] = uses
		row["never_used"] = uses == 0
		if uses == 0 {
			unused++
		} else {
			row["last_used"] = last
		}
		held = append(held, row)
	}
	sort.SliceStable(held, func(i, j int) bool {
		a, b := held[i].(map[string]any), held[j].(map[string]any)
		return a["subject"].(string) < b["subject"].(string)
	})
	return map[string]any{"held": held, "held_count": len(held), "never_used_count": unused, "revoked_count": revoked}, nil
}

// Standing answers: how much access is held all the time, and how much is
// granted for one piece of work?
type Standing struct{}

func (Standing) Name() string { return "standing-access" }

func (Standing) Consequence() pack.Consequence {
	return pack.Consequence{Kind: "report", Description: "Standing grants are reviewed each quarter and moved to just-in-time where the work allows."}
}

func (Standing) Answer(ctx context.Context, c pack.Chains, params map[string]string, asOf time.Time) (map[string]any, error) {
	for k := range params {
		return nil, fmt.Errorf("the standing-access question takes no parameter, not %q", k)
	}
	review, err := AccessReview{}.Answer(ctx, c, nil, asOf)
	if err != nil {
		return nil, err
	}
	standing, jit, standingUnused := 0, 0, 0
	for _, r := range review["held"].([]any) {
		row := r.(map[string]any)
		if row["standing"] == true {
			standing++
			if row["never_used"] == true {
				standingUnused++
			}
		} else {
			jit++
		}
	}
	out := map[string]any{"standing": standing, "just_in_time": jit, "standing_never_used": standingUnused,
		// Grants are a control class: the counts are exact.
		"sampling_rate": 1}
	if standing+jit > 0 {
		out["standing_share"] = float64(standing) / float64(standing+jit)
	}
	return out, nil
}
