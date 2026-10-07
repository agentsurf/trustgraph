// Package identity resolves the identifiers events carry to entities. One
// actor is named differently in every system; resolution is what lets a
// chain cross a system boundary.
//
// Resolution is time-aware. An identifier is bound to an entity for a
// period, so an email address given to a new joiner never re-attributes last
// year's actions. And it is as-of: a binding learned today does not change
// what was known yesterday.
package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"

	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/pack"
)

// EntityID is the identity of an entity: the same stable identifier always
// names the same entity.
func EntityID(tenant, system, id string) string {
	sum := sha256.Sum256([]byte(tenant + "\x00" + system + "\x00" + id))
	return "ent_" + hex.EncodeToString(sum[:12])
}

// asOfAliases is the as-of filter for aliases, the same as for edges: a row
// counts if it had been asserted by then and nothing asserted by then
// supersedes it.
const asOfAliases = `a.asserted_at <= ? and not exists (select 1 from aliases s where s.tenant_id = a.tenant_id and s.supersedes = a.id and s.asserted_at <= ?)`

// holds is the validity filter: the binding held at a moment.
const holds = `a.valid_from <= ? and (a.valid_to is null or ? < a.valid_to)`

// Resolve finds the entity an identifier named at a moment, as known at
// asOf. Both times are in sortable form. An empty system matches the
// identifier in any identity space.
func Resolve(ctx context.Context, tx *db.Tx, tenant, system, externalID, at, asOf string) (*pack.Entity, error) {
	q := `select a.entity_id, e.kind, a.id, a.confidence, a.source from aliases a join entities e on e.id = a.entity_id
		where a.tenant_id = ? and a.external_id = ? and a.relation = ? and ` + holds + ` and ` + asOfAliases
	args := []any{tenant, externalID, pack.SameAs, at, at, asOf, asOf}
	if system != "" {
		q += ` and a.system = ?`
		args = append(args, system)
	}
	var r pack.Entity
	// The most recently asserted binding wins; an override is asserted last.
	err := tx.QueryRow(ctx, q+` order by a.asserted_at desc, a.id limit 1`, args...).Scan(&r.ID, &r.Kind, &r.Alias, &r.Confidence, &r.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// Active reports whether an entity was active at a moment: its own stable
// identifier was bound and the binding had not been ended. Ending it is how
// a departure or a retirement is recorded.
func Active(ctx context.Context, tx *db.Tx, tenant, entity, at, asOf string) (bool, error) {
	var n int
	err := tx.QueryRow(ctx, `select count(*) from aliases a
		where a.tenant_id = ? and a.entity_id = ? and a.relation = ? and a.source like 'self:%' and `+holds+` and `+asOfAliases,
		tenant, entity, pack.SameAs, at, at, asOf, asOf).Scan(&n)
	return n > 0, err
}

// OwnerOf fills in who answered for an entity at a moment, as known at asOf.
//
// The registry named the owner when it recorded the registration, so the
// name is resolved as of that moment: an address that later passes to
// somebody else does not hand them the agent. Whether that owner is still
// active is then asked of the moment in question.
func OwnerOf(ctx context.Context, tx *db.Tx, tenant string, o *pack.Owned, at, asOf string) error {
	var named string
	err := tx.QueryRow(ctx, `select a.external_id, a.valid_from from aliases a
		where a.tenant_id = ? and a.entity_id = ? and a.relation = ? and `+holds+` and `+asOfAliases+`
		order by a.asserted_at desc, a.id limit 1`, tenant, o.Entity, pack.OwnedBy, at, at, asOf, asOf).Scan(&o.OwnerRaw, &named)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if o.Owner, err = Resolve(ctx, tx, tenant, "", o.OwnerRaw, named, asOf); err != nil {
		return err
	}
	if o.Owner == nil {
		// The directory may have learned the name only later.
		if o.Owner, err = Resolve(ctx, tx, tenant, "", o.OwnerRaw, at, asOf); err != nil {
			return err
		}
	}
	if o.Owner == nil {
		var known int
		err = tx.QueryRow(ctx, `select count(*) from aliases a where a.tenant_id = ? and a.system = ? and a.asserted_at <= ?`, tenant, pack.IDPSystem, asOf).Scan(&known)
		o.Unverified = known == 0
		return err
	}
	o.OwnerActive, err = Active(ctx, tx, tenant, o.Owner.ID, at, asOf)
	return err
}

// Owned lists the entities of an identity space that were active at a
// moment, each with who answered for it.
func Owned(ctx context.Context, tx *db.Tx, tenant, system, at, asOf string) ([]pack.Owned, error) {
	rows, err := tx.Query(ctx, `select a.entity_id, a.external_id from aliases a
		where a.tenant_id = ? and a.system = ? and a.relation = ? and a.source like 'self:%' and `+holds+` and `+asOfAliases+`
		order by a.external_id`, tenant, system, pack.SameAs, at, at, asOf, asOf)
	if err != nil {
		return nil, err
	}
	var out []pack.Owned
	for rows.Next() {
		var o pack.Owned
		if err := rows.Scan(&o.Entity, &o.ExternalID); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if err := OwnerOf(ctx, tx, tenant, &out[i], at, asOf); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Row is one alias as stored, for showing its history.
type Row struct {
	ID, Entity, System, ExternalID, Relation, Source string
	ValidFrom, ValidTo, AssertedAt                   string
	Supersedes, Reason                               string
	Confidence                                       float64
}

// Map renders the row for an answer.
func (r Row) Map() map[string]any {
	m := map[string]any{
		"id": r.ID, "entity": r.Entity, "system": r.System, "identifier": r.ExternalID, "relation": r.Relation,
		"source": r.Source, "confidence": r.Confidence, "valid_from": r.ValidFrom, "asserted_at": r.AssertedAt,
	}
	if r.ValidTo != "" {
		m["valid_to"] = r.ValidTo
	}
	if r.Supersedes != "" {
		m["supersedes"] = r.Supersedes
		m["supersede_reason"] = r.Reason
	}
	return m
}

// ResolvePrincipal resolves a principal as an event names it. A source
// names the system in its own words, which need not be the name of an
// identity space here, so a miss in that system falls back to the
// identifier in any.
func ResolvePrincipal(ctx context.Context, tx *db.Tx, tenant, system, id, at, asOf string) (*pack.Entity, error) {
	ent, err := Resolve(ctx, tx, tenant, system, id, at, asOf)
	if err != nil || ent != nil || system == "" {
		return ent, err
	}
	return Resolve(ctx, tx, tenant, "", id, at, asOf)
}

// History returns every binding of an identifier to an entity ever
// asserted, oldest first, including those since superseded. Nothing is ever
// removed from it. Who answers for an entity is not a binding of the
// identifier and is not listed.
func History(ctx context.Context, tx *db.Tx, tenant, system, externalID string) ([]Row, error) {
	q := `select id, entity_id, system, external_id, relation, source, confidence, valid_from, coalesce(valid_to, ''), asserted_at,
		coalesce(supersedes, ''), coalesce(supersede_reason, '') from aliases where tenant_id = ? and external_id = ? and relation = ?`
	args := []any{tenant, externalID, pack.SameAs}
	if system != "" {
		q += ` and system = ?`
		args = append(args, system)
	}
	rows, err := tx.Query(ctx, q+` order by asserted_at, valid_from, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ID, &r.Entity, &r.System, &r.ExternalID, &r.Relation, &r.Source, &r.Confidence, &r.ValidFrom, &r.ValidTo, &r.AssertedAt, &r.Supersedes, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Find returns one alias by its id.
func Find(ctx context.Context, tx *db.Tx, tenant, id string) (*Row, error) {
	var r Row
	err := tx.QueryRow(ctx, `select id, entity_id, system, external_id, relation from aliases where tenant_id = ? and id = ?`, tenant, id).
		Scan(&r.ID, &r.Entity, &r.System, &r.ExternalID, &r.Relation)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// Exists reports whether an entity is known.
func Exists(ctx context.Context, tx *db.Tx, tenant, entity string) (bool, error) {
	var n int
	err := tx.QueryRow(ctx, `select count(*) from entities where tenant_id = ? and id = ?`, tenant, entity).Scan(&n)
	return n > 0, err
}
