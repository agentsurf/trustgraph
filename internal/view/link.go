package view

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/pack"
)

// EdgeView names the edges in the cursors table.
const EdgeView = "edges"

// Linker runs every pack's resolvers and linkers over newly indexed events
// and stores the aliases and edges they assert. Both are derived: they can
// be dropped and rebuilt, and a better linker can be re-run over the same
// evidence.
type Linker struct {
	DB  *db.DB
	Log *slog.Logger
	Now func() time.Time
}

func (l *Linker) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Pass links every tenant's new events.
func (l *Linker) Pass(ctx context.Context) error {
	tenants, err := control.Tenants(ctx, l.DB)
	if err != nil {
		return err
	}
	var first error
	for _, t := range tenants {
		_, err := l.LinkTenant(ctx, t.ID)
		if err == nil {
			err = l.Watch(ctx, t.ID)
		}
		if err != nil && first == nil {
			first = fmt.Errorf("tenant %s: %w", t.ID, err)
		}
	}
	return first
}

// Watch raises the findings nobody has to ask for: agents that nobody
// answers for, and sources that have gone quiet.
func (l *Linker) Watch(ctx context.Context, tenant string) error {
	return l.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		raised, err := identity.Evaluate(ctx, tx, tenant, contract.FormatSortable(l.now()))
		if err == nil {
			var quiet []completeness.Finding
			quiet, err = coverage.Watch(ctx, tx, tenant, l.now())
			raised = append(raised, quiet...)
		}
		for _, f := range raised {
			l.Log.Warn("finding raised", "tenant", tenant, "kind", f.Kind, "subject", f.Subject, "reason", f.Body["reason"])
		}
		return err
	})
}

// reader is the read-only view of the index a linker gets.
type reader struct {
	tx     *db.Tx
	tenant string
}

const eventColumns = `e.id, e.class, e.ingest_seq, e.receipt_time, e.body`

func scanEvents(rows *sql.Rows) ([]pack.Event, error) {
	defer rows.Close()
	var out []pack.Event
	for rows.Next() {
		var ev pack.Event
		var body string
		if err := rows.Scan(&ev.ID, &ev.Class, &ev.IngestSeq, &ev.Receipt, &body); err != nil {
			return nil, err
		}
		v, err := contract.ParseJSON([]byte(body))
		if err != nil {
			return nil, err
		}
		ev.Body, _ = v.(map[string]any)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (r reader) ByKey(ctx context.Context, name, value string) ([]pack.Event, error) {
	rows, err := r.tx.Query(ctx, `select `+eventColumns+` from event_keys k join events_idx e on e.tenant_id = k.tenant_id and e.id = k.event_id
		where k.tenant_id = ? and k.name = ? and k.value = ? order by e.ingest_seq`, r.tenant, name, value)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

func (r reader) ByClass(ctx context.Context, class string) ([]pack.Event, error) {
	rows, err := r.tx.Query(ctx, `select `+eventColumns+` from events_idx e where e.tenant_id = ? and e.class = ? order by e.ingest_seq`, r.tenant, class)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

// NewReader returns the read-only view of a tenant's index that packs use.
func NewReader(tx *db.Tx, tenant string) pack.Reader { return reader{tx: tx, tenant: tenant} }

// EdgeID is the identity of a claim: the same two events, joined the same way
// by the same linker version, are the same edge however often it is asserted.
func EdgeID(tenant string, e pack.Edge, method, version string) string {
	sum := sha256.Sum256([]byte(tenant + "\x00" + e.From + "\x00" + e.To + "\x00" + e.Type + "\x00" + method + "\x00" + version))
	return "edg_" + hex.EncodeToString(sum[:16])
}

const linkBatch = 500

// LinkTenant links the events indexed since the tenant's cursor, in sealed
// order, and returns how many edges it added.
func (l *Linker) LinkTenant(ctx context.Context, tenant string) (int, error) {
	added := 0
	for ctx.Err() == nil {
		more := false
		err := l.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			var cursor int64
			err := tx.QueryRow(ctx, `select checkpoint_seq from cursors where view = ? and tenant_id = ?`, EdgeView, tenant).Scan(&cursor)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			rows, err := tx.Query(ctx, `select `+eventColumns+` from events_idx e where e.tenant_id = ? and e.ingest_seq > ? order by e.ingest_seq limit ?`, tenant, cursor, linkBatch)
			if err != nil {
				return err
			}
			events, err := scanEvents(rows)
			if err != nil || len(events) == 0 {
				return err
			}
			r := reader{tx: tx, tenant: tenant}
			for _, ev := range events {
				// Who is who comes first: an alias is asserted when the
				// event that states it was received.
				for _, p := range pack.All() {
					for _, res := range p.Resolvers() {
						aliases, err := res.Resolve(ctx, ev, r)
						if err != nil {
							return fmt.Errorf("%s/%s on event %s: %w", p.Name(), res.Name(), ev.ID, err)
						}
						for _, a := range aliases {
							source := p.Name() + "/" + res.Name() + "@" + res.Version() + " " + ev.ID
							if err := identity.Store(ctx, tx, tenant, a, source, ev.Receipt); err != nil {
								return fmt.Errorf("%s/%s on event %s: %w", p.Name(), res.Name(), ev.ID, err)
							}
						}
					}
				}
				for _, p := range pack.All() {
					for _, linker := range p.Linkers() {
						edges, err := linker.Link(ctx, ev, r)
						if err != nil {
							return fmt.Errorf("%s/%s on event %s: %w", p.Name(), linker.Method(), ev.ID, err)
						}
						for _, e := range edges {
							evidence, err := json.Marshal(e.Evidence)
							if err != nil {
								return err
							}
							res, err := tx.Exec(ctx, `insert into edges (id, tenant_id, from_event, to_event, type, method, confidence, evidence, asserted_at, asserted_by)
								values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict (id) do nothing`,
								EdgeID(tenant, e, linker.Method(), linker.Version()), tenant, e.From, e.To, e.Type, linker.Method(), e.Confidence,
								string(evidence), e.AssertedAt, p.Name()+"/"+linker.Method()+"@"+linker.Version())
							if err != nil {
								return err
							}
							if n, _ := res.RowsAffected(); n > 0 {
								added++
							}
						}
					}
				}
			}
			last := events[len(events)-1].IngestSeq
			if _, err := tx.Exec(ctx, `delete from cursors where view = ? and tenant_id = ?`, EdgeView, tenant); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `insert into cursors (view, tenant_id, checkpoint_seq) values (?, ?, ?)`, EdgeView, tenant, last); err != nil {
				return err
			}
			more = len(events) == linkBatch
			return nil
		})
		if err != nil {
			return added, err
		}
		if !more {
			break
		}
	}
	return added, nil
}
