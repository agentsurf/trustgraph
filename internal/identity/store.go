package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/pack"
)

func aliasID(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return "als_" + hex.EncodeToString(h.Sum(nil)[:16])
}

type openAlias struct {
	id, entity, system, external, relation, source, validFrom string
	confidence                                                float64
}

// open returns the bindings of an identifier that are open and not
// superseded, as the store stands now.
func open(ctx context.Context, tx *db.Tx, tenant, where string, args ...any) ([]openAlias, error) {
	rows, err := tx.Query(ctx, `select a.id, a.entity_id, a.system, a.external_id, a.relation, a.source, a.valid_from, a.confidence from aliases a
		where a.tenant_id = ? and a.valid_to is null and `+where+`
		  and not exists (select 1 from aliases s where s.tenant_id = a.tenant_id and s.supersedes = a.id) order by a.id`, append([]any{tenant}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []openAlias
	for rows.Next() {
		var o openAlias
		if err := rows.Scan(&o.id, &o.entity, &o.system, &o.external, &o.relation, &o.source, &o.validFrom, &o.confidence); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// closeAlias ends a binding at a moment by adding a row that supersedes it.
// The earlier row is kept: nothing is edited.
func closeAlias(ctx context.Context, tx *db.Tx, tenant string, o openAlias, at, assertedAt, reason string) error {
	if at < o.validFrom {
		at = o.validFrom
	}
	_, err := tx.Exec(ctx, `insert into aliases (id, tenant_id, entity_id, system, external_id, relation, confidence, source, valid_from, valid_to, asserted_at, supersedes, supersede_reason)
		values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict (id) do nothing`,
		aliasID(tenant, "close", o.id, at), tenant, o.entity, o.system, o.external, o.relation, o.confidence, o.source, o.validFrom, at, assertedAt, o.id, reason)
	return err
}

// Store applies one alias a resolver returned for an event. assertedAt is
// when the service received that event: the earliest the claim could have
// been made. Applying the same alias twice changes nothing, so replaying the
// evidence rebuilds the same rows.
func Store(ctx context.Context, tx *db.Tx, tenant string, a pack.Alias, source, assertedAt string) error {
	entity := a.EntityRef
	if entity == "" {
		entity = EntityID(tenant, a.EntitySystem, a.EntityID)
	}
	kind := a.Kind
	if kind == "" {
		kind = pack.KindPrincipal
	}
	if _, err := tx.Exec(ctx, `insert into entities (id, tenant_id, kind) values (?, ?, ?) on conflict (id) do nothing`, entity, tenant, kind); err != nil {
		return err
	}
	from := contract.SortableTime(a.ValidFrom)
	if a.EntityRef == "" && a.System == a.EntitySystem && a.ExternalID == a.EntityID {
		// The entity's own stable identifier. While this binding is open
		// the entity is active.
		source = "self:" + source
	}
	if a.Supersedes != "" {
		return replace(ctx, tx, tenant, entity, a, source, from, assertedAt)
	}
	if a.Ends {
		// The subject left, or the agent was retired: close what is open.
		list, err := open(ctx, tx, tenant, `a.entity_id = ? and a.system = ? and a.external_id = ? and a.relation = ?`, entity, a.System, a.ExternalID, a.Relation)
		if err != nil {
			return err
		}
		reason := a.Reason
		if reason == "" {
			reason = "ended"
		}
		for _, o := range list {
			if err := closeAlias(ctx, tx, tenant, o, from, assertedAt, reason); err != nil {
				return err
			}
		}
		return nil
	}

	// An identifier names one entity at a time. Binding it to another ends
	// the binding it had; binding it to the same entity again changes nothing.
	current, err := open(ctx, tx, tenant, `a.system = ? and a.external_id = ? and a.relation = ?`, a.System, a.ExternalID, a.Relation)
	if err != nil {
		return err
	}
	if a.Relation == pack.OwnedBy {
		// An entity has one owner reference at a time.
		if current, err = open(ctx, tx, tenant, `a.entity_id = ? and a.relation = ?`, entity, pack.OwnedBy); err != nil {
			return err
		}
	}
	for _, o := range current {
		if o.entity == entity && o.external == a.ExternalID && a.ValidTo == "" {
			return nil
		}
		reason := a.Reason
		if reason == "" {
			reason = fmt.Sprintf("%s %s was bound again from %s", a.System, a.ExternalID, from)
			if a.Relation == pack.OwnedBy {
				reason = "the owner changed"
			}
		}
		if err := closeAlias(ctx, tx, tenant, o, from, assertedAt, reason); err != nil {
			return err
		}
	}
	var validTo any
	if a.ValidTo != "" {
		validTo = contract.SortableTime(a.ValidTo)
	}
	confidence := a.Confidence
	if confidence == 0 {
		confidence = 1
	}
	_, err = tx.Exec(ctx, `insert into aliases (id, tenant_id, entity_id, system, external_id, relation, confidence, source, valid_from, valid_to, asserted_at)
		values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict (id) do nothing`,
		aliasID(tenant, entity, a.System, a.ExternalID, a.Relation, from, source, a.ValidTo), tenant, entity, a.System, a.ExternalID, a.Relation, confidence, source, from, validTo, assertedAt)
	return err
}

// replace adds a binding that supersedes a named one. The named row stays;
// from the moment this one was asserted, answers use this one.
func replace(ctx context.Context, tx *db.Tx, tenant, entity string, a pack.Alias, source, from, assertedAt string) error {
	var validTo any
	if a.ValidTo != "" {
		validTo = contract.SortableTime(a.ValidTo)
	}
	confidence := a.Confidence
	if confidence == 0 {
		confidence = 1
	}
	_, err := tx.Exec(ctx, `insert into aliases (id, tenant_id, entity_id, system, external_id, relation, confidence, source, valid_from, valid_to, asserted_at, supersedes, supersede_reason)
		values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict (id) do nothing`,
		aliasID(tenant, "replace", a.Supersedes, entity, a.System, a.ExternalID, from, a.ValidTo), tenant, entity, a.System, a.ExternalID, a.Relation,
		confidence, source, from, validTo, assertedAt, a.Supersedes, a.Reason)
	return err
}
