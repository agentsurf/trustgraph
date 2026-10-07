// Package chain assembles one account of what happened from events and the
// edges asserted between them. A chain is a query, never a stored object:
// it is computed from the events and edges that were known as of a time.
package chain

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/pack"
)

func strOf(v any) string { s, _ := v.(string); return s }

// MaxNodes bounds one chain.
const MaxNodes = 5000

type edge struct {
	id, from, to, kind, method, evidence, assertedAt, assertedBy string
	confidence                                                   float64
}

// asOfEdges is the one as-of filter, written once: an edge counts if it had
// been asserted by then and nothing asserted by then supersedes it.
const asOfEdges = `select e.id, e.from_event, e.to_event, e.type, e.method, e.confidence, e.evidence, e.asserted_at, e.asserted_by
	from edges e
	where e.tenant_id = ? and (e.from_event = ? or e.to_event = ?) and e.asserted_at <= ?
	  and not exists (select 1 from edges s where s.tenant_id = e.tenant_id and s.supersedes = e.id and s.asserted_at <= ?)`

// Query returns the chain an event belongs to, as it stood at asOf: every
// event reachable through edges that were valid then. An event the service
// had not received by then is not in it; asked about a time before the start
// event arrived, the chain is empty.
func Query(ctx context.Context, tx *db.Tx, tenant, start string, asOf time.Time) (map[string]any, error) {
	t := contract.FormatSortable(asOf)
	out := map[string]any{"as_of": contract.FormatTime(asOf), "start": start, "nodes": []any{}, "edges": []any{}}

	type node struct {
		seq  int64
		body string
		src  string
	}
	load := func(id string) (*node, error) {
		var n node
		err := tx.QueryRow(ctx, `select ingest_seq, body, source_id from events_idx where tenant_id = ? and id = ? and receipt_time <= ?`, tenant, id, t).Scan(&n.seq, &n.body, &n.src)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return &n, err
	}
	first, err := load(start)
	if err != nil || first == nil {
		return out, err
	}
	nodes := map[string]*node{start: first}
	edges := map[string]edge{}
	// An authority is something many chains share: an agent identity, an
	// approval, later a grant. The walk goes up to an authority and on to
	// what authorised it, and does not come back down into everything else
	// that relied on it. Otherwise one agent's every run would be one chain.
	upOnly := map[string]bool{}
	isAuthority := func(kind string) bool { return kind != "caused" && kind != "targeted" }
	queue := []string{start}
	for len(queue) > 0 && len(nodes) < MaxNodes {
		cur := queue[0]
		queue = queue[1:]
		rows, err := tx.Query(ctx, asOfEdges, tenant, cur, cur, t, t)
		if err != nil {
			return nil, err
		}
		var found []edge
		for rows.Next() {
			var e edge
			if err := rows.Scan(&e.id, &e.from, &e.to, &e.kind, &e.method, &e.confidence, &e.evidence, &e.assertedAt, &e.assertedBy); err != nil {
				rows.Close()
				return nil, err
			}
			found = append(found, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, e := range found {
			other := e.to
			if other == cur {
				other = e.from
			}
			// Upwards means towards what authorised or caused this event.
			goingUp := (isAuthority(e.kind) && cur == e.from) || (!isAuthority(e.kind) && cur == e.to)
			if upOnly[cur] && !goingUp {
				continue
			}
			restricted := isAuthority(e.kind) && cur == e.from
			if upOnly[cur] {
				restricted = true
			}
			_, have := nodes[other]
			if !have {
				n, err := load(other)
				if err != nil {
					return nil, err
				}
				if n == nil {
					continue // the other end was not yet received as of then
				}
				nodes[other] = n
				upOnly[other] = restricted
				queue = append(queue, other)
			} else if upOnly[other] && !restricted {
				// Reached again by a path that may go on in every direction.
				upOnly[other] = false
				queue = append(queue, other)
			}
			edges[e.id] = e
		}
	}

	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return nodes[ids[i]].seq < nodes[ids[j]].seq })
	sources := map[string]bool{}
	var nodeList []any
	for _, id := range ids {
		v, err := contract.ParseJSON([]byte(nodes[id].body))
		if err != nil {
			return nil, err
		}
		ev := v.(map[string]any)
		ev[contract.FieldIngestSeq] = nodes[id].seq
		// Who each principal was when the event happened, as known then.
		at := contract.SortableTime(strOf(ev[contract.FieldEventTime]))
		principals, _ := ev[contract.FieldPrincipal].([]any)
		var resolved []any
		for pos, p := range principals {
			pm, _ := p.(map[string]any)
			ent, err := identity.ResolvePrincipal(ctx, tx, tenant, strOf(pm["system"]), strOf(pm["id"]), at, t)
			if err != nil {
				return nil, err
			}
			if ent == nil {
				continue
			}
			m := ent.Map()
			m["position"] = pos
			owned := pack.Owned{Entity: ent.ID}
			if err := identity.OwnerOf(ctx, tx, tenant, &owned, at, t); err != nil {
				return nil, err
			}
			if owned.OwnerRaw != "" {
				owner := map[string]any{"named": owned.OwnerRaw, "active": owned.OwnerActive}
				if owned.Owner != nil {
					owner["entity"] = owned.Owner.ID
					owner["alias"] = owned.Owner.Alias
				}
				m["owner"] = owner
			}
			resolved = append(resolved, m)
		}
		if resolved != nil {
			ev["resolved_principal"] = resolved
		}
		nodeList = append(nodeList, ev)
		sources[nodes[id].src] = true
	}

	list := make([]edge, 0, len(edges))
	for _, e := range edges {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if nodes[a.from].seq != nodes[b.from].seq {
			return nodes[a.from].seq < nodes[b.from].seq
		}
		if nodes[a.to].seq != nodes[b.to].seq {
			return nodes[a.to].seq < nodes[b.to].seq
		}
		return a.id < b.id
	})
	var edgeList []any
	var weakest map[string]any
	for _, e := range list {
		var evidence map[string]any
		json.Unmarshal([]byte(e.evidence), &evidence)
		m := map[string]any{
			"id": e.id, "from": e.from, "to": e.to, "type": e.kind, "method": e.method, "confidence": e.confidence,
			"evidence": evidence, "asserted_at": e.assertedAt, "asserted_by": e.assertedBy,
		}
		edgeList = append(edgeList, m)
		// A chain is as sure as its least sure link.
		if weakest == nil || e.confidence < weakest["confidence"].(float64) {
			weakest = map[string]any{"edge": e.id, "confidence": e.confidence, "method": e.method}
		}
	}

	// How far each source in the chain had been heard from as of then.
	names := make([]string, 0, len(sources))
	for s := range sources {
		names = append(names, s)
	}
	sort.Strings(names)
	var marks []any
	for _, s := range names {
		var last string
		if err := tx.QueryRow(ctx, `select max(receipt_time) from events_idx where tenant_id = ? and source_id = ? and receipt_time <= ?`, tenant, s, t).Scan(&last); err != nil {
			return nil, err
		}
		marks = append(marks, map[string]any{"source_id": s, "received_through": last})
	}

	out["nodes"] = nodeList
	if edgeList != nil {
		out["edges"] = edgeList
	}
	if weakest != nil {
		out["weakest_link"] = weakest
	}
	out["watermarks"] = marks
	return out, nil
}
