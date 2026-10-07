// Package view builds the views that are read from: today the hot index.
// A view is fed only from sealed checkpoints in the evidence log, so it can
// be dropped and rebuilt, and a rebuild gives the same answers.
package view

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/control"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/objstore"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// IndexView names the hot index in the cursors table.
const IndexView = "events_idx"

// Indexer reads sealed checkpoints in order and writes each event to the hot
// index. It trusts nothing but the evidence log: the checkpoint says which
// segments, in which order, and which lines are duplicates.
type Indexer struct {
	Evidence objstore.Store
	DB       *db.DB
	Log      *slog.Logger
}

// Run indexes every tenant on each tick until the context ends.
func (ix *Indexer) Run(ctx context.Context, interval time.Duration) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	failing := false
	linker := &Linker{DB: ix.DB, Log: ix.Log}
	for {
		err := ix.Pass(ctx)
		if err == nil {
			// Edges are asserted over what has just been indexed.
			err = linker.Pass(ctx)
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && !failing {
			ix.Log.Error("indexing is paused", "error", err)
		} else if err == nil && failing {
			ix.Log.Info("indexing resumed")
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Pass brings the index of every tenant up to the latest checkpoint.
func (ix *Indexer) Pass(ctx context.Context) error {
	tenants, err := control.Tenants(ctx, ix.DB)
	if err != nil {
		return err
	}
	var first error
	for _, t := range tenants {
		if _, err := ix.IndexTenant(ctx, t.ID); err != nil && first == nil {
			first = fmt.Errorf("tenant %s: %w", t.ID, err)
		}
	}
	return first
}

// IndexTenant indexes the checkpoints after the tenant's cursor and returns
// how many it took in. Each checkpoint and its cursor move commit together,
// so an event is indexed exactly once.
func (ix *Indexer) IndexTenant(ctx context.Context, tenant string) (int, error) {
	done := 0
	for ctx.Err() == nil {
		advanced := false
		err := ix.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			var cursor int64
			err := tx.QueryRow(ctx, `select checkpoint_seq from cursors where view = ? and tenant_id = ?`, IndexView, tenant).Scan(&cursor)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			data, err := ix.Evidence.Get(ctx, segment.CheckpointKey(tenant, cursor+1))
			if errors.Is(err, objstore.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			cp, err := seal.ParseCheckpoint(data)
			if err != nil {
				return fmt.Errorf("checkpoint %d: %w", cursor+1, err)
			}
			if cp.Tenant != tenant || cp.Seq != cursor+1 {
				return fmt.Errorf("checkpoint %d names tenant %s sequence %d", cursor+1, cp.Tenant, cp.Seq)
			}
			for _, e := range cp.Segments {
				if err := ix.indexSegment(ctx, tx, tenant, cp.Seq, e); err != nil {
					return fmt.Errorf("segment %s: %w", e.Key, err)
				}
			}
			if _, err := tx.Exec(ctx, `delete from cursors where view = ? and tenant_id = ?`, IndexView, tenant); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `insert into cursors (view, tenant_id, checkpoint_seq) values (?, ?, ?)`, IndexView, tenant, cp.Seq)
			advanced = err == nil
			return err
		})
		if err != nil {
			return done, err
		}
		if !advanced {
			break
		}
		done++
	}
	return done, nil
}

func (ix *Indexer) indexSegment(ctx context.Context, tx *db.Tx, tenant string, checkpoint int64, e seal.SegmentEntry) error {
	data, err := ix.Evidence.Get(ctx, e.Key)
	if errors.Is(err, objstore.ErrNotFound) {
		// Removed under a retention rule: its tombstone stands in its
		// place, and there is nothing of it to index.
		if _, terr := ix.Evidence.Get(ctx, segment.TombstoneKey(tenant, e.Key)); terr == nil {
			return nil
		}
	}
	if err != nil {
		return err
	}
	lines, err := segment.Decode(data)
	if err != nil {
		return err
	}
	if int64(len(lines)) != e.Lines {
		return errors.New("it no longer matches its checkpoint")
	}
	duplicate := map[int64]bool{}
	for _, d := range e.Duplicates {
		duplicate[d] = true
	}
	for i, line := range lines {
		n := int64(i + 1)
		if duplicate[n] {
			continue // the first copy is the one that counts
		}
		v, err := contract.ParseJSON(line)
		ev, _ := v.(map[string]any)
		if err != nil || ev == nil {
			return fmt.Errorf("line %d is not an event", n)
		}
		if err := insertEvent(ctx, tx, tenant, ev, line, e.Key, n, e.FirstIngestSeq+int64(i), checkpoint); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return nil
}

func insertEvent(ctx context.Context, tx *db.Tx, tenant string, ev map[string]any, line []byte, key string, lineNo, ingestSeq, checkpoint int64) error {
	str := func(k string) string { s, _ := ev[k].(string); return s }
	opt := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	num := func(k string) int64 { f, _ := ev[k].(float64); return int64(f) }
	corr, _ := ev[contract.FieldCorrelation].(map[string]any)
	cs := func(k string) any { s, _ := corr[k].(string); return opt(s) }
	// The time columns are sorted and filtered on as text.
	id, receipt := str(contract.FieldID), contract.SortableTime(str(contract.FieldReceiptTime))

	_, err := tx.Exec(ctx, `insert into events_idx (tenant_id, id, class, class_version, source_id, source_class, retention_class,
		emitter_instance, emitter_seq, event_time, receipt_time, ingest_seq, action, outcome, resource_raw, authority_raw,
		chain_id, trace_id, request_id, segment_key, line, leaf_hash, checkpoint_seq, body)
		values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		on conflict (tenant_id, id) do nothing`,
		tenant, id, str(contract.FieldClass), num(contract.FieldClassVersion), str(contract.FieldSourceID), str(contract.FieldSourceClass),
		str(contract.FieldRetentionClass), str(contract.FieldEmitterInstance), num(contract.FieldEmitterSeq), contract.SortableTime(str(contract.FieldEventTime)),
		receipt, ingestSeq, str(contract.FieldAction), str(contract.FieldOutcome), opt(str(contract.FieldResource)), opt(str(contract.FieldAuthority)),
		cs(contract.CorrChainID), cs(contract.CorrTraceID), cs(contract.CorrRequestID), key, lineNo, segment.LeafHash(line).String(), checkpoint, string(line))
	if err != nil {
		return err
	}
	// The identifiers each pack says this event shares with others.
	pe := pack.Event{ID: id, Class: str(contract.FieldClass), IngestSeq: ingestSeq, Receipt: receipt, Body: ev}
	for _, p := range pack.All() {
		for _, k := range p.Keys(pe) {
			if _, err := tx.Exec(ctx, `insert into event_keys (tenant_id, event_id, name, value) values (?, ?, ?, ?)
				on conflict (tenant_id, event_id, name) do nothing`, tenant, id, k.Name, k.Value); err != nil {
				return err
			}
		}
	}
	principals, _ := ev[contract.FieldPrincipal].([]any)
	for pos, p := range principals {
		m, _ := p.(map[string]any)
		kind, _ := m["kind"].(string)
		pid, _ := m["id"].(string)
		system, _ := m["system"].(string)
		if _, err := tx.Exec(ctx, `insert into event_principals (tenant_id, event_id, position, kind, principal, system, receipt_time) values (?, ?, ?, ?, ?, ?, ?)
			on conflict (tenant_id, event_id, position) do nothing`, tenant, id, pos, kind, pid, opt(system), receipt); err != nil {
			return err
		}
	}
	return nil
}

// Rebuild empties a tenant's index, aliases and edges and fills them again
// from the evidence log.
func (ix *Indexer) Rebuild(ctx context.Context, tenant string) (int, error) {
	err := ix.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		for _, q := range []string{
			// Edges and aliases refuse a delete unless the tenant is named here.
			`insert into view_rebuilds (tenant_id) values (?)`,
			`delete from edges where tenant_id = ?`,
			`delete from aliases where tenant_id = ?`,
			`delete from entities where tenant_id = ?`,
			`delete from event_keys where tenant_id = ?`,
			`delete from event_principals where tenant_id = ?`,
			`delete from events_idx where tenant_id = ?`,
			`delete from cursors where tenant_id = ?`,
			`delete from view_rebuilds where tenant_id = ?`,
		} {
			if _, err := tx.Exec(ctx, q, tenant); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n, err := ix.IndexTenant(ctx, tenant)
	if err != nil {
		return n, err
	}
	// Aliases and edges are derived from the index, so they are rebuilt with it.
	_, err = (&Linker{DB: ix.DB, Log: ix.Log}).LinkTenant(ctx, tenant)
	return n, err
}

// Watermark returns the last checkpoint the tenant's index has taken in.
func Watermark(ctx context.Context, tx *db.Tx, tenant string) (int64, error) {
	var seq int64
	err := tx.QueryRow(ctx, `select checkpoint_seq from cursors where view = ? and tenant_id = ?`, IndexView, tenant).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}
