// Package completeness turns "we may have lost events" into a measurement.
// It rebuilds each emitter's sequence per class from sealed events, and says
// which numbers are missing and what, if anything, accounts for each.
//
// Three records account for a missing number: a refusal written by ingest, a
// drop reported by the emitter, or nothing, which becomes a loss finding.
package completeness

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Reasons a missing sequence number is accounted for.
const (
	ReasonRefused = "refused" // ingest refused the event and recorded why
	ReasonDropped = "dropped" // the emitter reported that it did not hand the event off
)

// Track records what one sealed event says about sequences. It is called for
// every event that is not a duplicate, in sealed order, and may be called
// again for the same event: replaying the evidence log gives the same state.
func Track(ctx context.Context, tx *db.Tx, tenant string, ev map[string]any) error {
	instance, _ := ev[contract.FieldEmitterInstance].(string)
	class, _ := ev[contract.FieldClass].(string)
	seq, _ := ev[contract.FieldEmitterSeq].(float64)
	id, _ := ev[contract.FieldID].(string)
	source, _ := ev[contract.FieldSourceID].(string)
	receipt, _ := ev[contract.FieldReceiptTime].(string)
	// Compared as text below, so it must sort in time order.
	receipt = contract.SortableTime(receipt)
	if instance == "" || class == "" || seq < 1 {
		return nil
	}
	if err := addSeq(ctx, tx, tenant, instance, class, int64(seq)); err != nil {
		return err
	}
	if err := seeInstance(ctx, tx, tenant, instance, source, receipt); err != nil {
		return err
	}

	ext, _ := ev[contract.FieldExtension].(map[string]any)
	str := func(k string) string { s, _ := ext[k].(string); return s }
	num := func(k string) int64 { f, _ := ext[k].(float64); return int64(f) }
	switch class {
	case "audit.refusal":
		// Explains one number of the refused event's own emitter and class.
		if n := num("refused_seq"); n >= 1 && str("emitter_instance") != "" {
			return explain(ctx, tx, tenant, str("emitter_instance"), str("refused_class"), n, n, ReasonRefused, str("reason"), id)
		}
	case "audit.drop":
		first, last := num("first_seq"), num("last_seq")
		if first >= 1 && last >= first && str("emitter_instance") != "" {
			return explain(ctx, tx, tenant, str("emitter_instance"), str("dropped_class"), first, last, ReasonDropped, str("reason"), id)
		}
	case "emitter.heartbeat":
		last, _ := json.Marshal(ext["last_seq"])
		_, err := tx.Exec(ctx, `update emitter_instances set last_heartbeat = ?, heartbeat_state = ?, heartbeat_last_seq = ?
			where tenant_id = ? and emitter_instance = ? and (last_heartbeat is null or last_heartbeat <= ?)`,
			receipt, str("state"), string(last), tenant, instance, receipt)
		return err
	}
	return nil
}

// addSeq adds one number to the instance and class's merged ranges.
func addSeq(ctx context.Context, tx *db.Tx, tenant, instance, class string, seq int64) error {
	key := []any{tenant, instance, class}
	var n int
	if err := tx.QueryRow(ctx, `select count(*) from seq_ranges where tenant_id = ? and emitter_instance = ? and class = ? and first_seq <= ? and last_seq >= ?`,
		append(key, seq, seq)...).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil // already seen
	}
	var before, afterLast sql.NullInt64
	err := tx.QueryRow(ctx, `select first_seq from seq_ranges where tenant_id = ? and emitter_instance = ? and class = ? and last_seq = ?`,
		append(key, seq-1)...).Scan(&before)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	err = tx.QueryRow(ctx, `select last_seq from seq_ranges where tenant_id = ? and emitter_instance = ? and class = ? and first_seq = ?`,
		append(key, seq+1)...).Scan(&afterLast)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	switch {
	case before.Valid && afterLast.Valid:
		// The number joins two ranges into one.
		if _, err := tx.Exec(ctx, `delete from seq_ranges where tenant_id = ? and emitter_instance = ? and class = ? and first_seq = ?`, append(key, seq+1)...); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update seq_ranges set last_seq = ? where tenant_id = ? and emitter_instance = ? and class = ? and first_seq = ?`,
			afterLast.Int64, tenant, instance, class, before.Int64)
	case before.Valid:
		_, err = tx.Exec(ctx, `update seq_ranges set last_seq = ? where tenant_id = ? and emitter_instance = ? and class = ? and first_seq = ?`,
			seq, tenant, instance, class, before.Int64)
	case afterLast.Valid:
		_, err = tx.Exec(ctx, `update seq_ranges set first_seq = ? where tenant_id = ? and emitter_instance = ? and class = ? and first_seq = ?`,
			seq, tenant, instance, class, seq+1)
	default:
		_, err = tx.Exec(ctx, `insert into seq_ranges (tenant_id, emitter_instance, class, first_seq, last_seq) values (?, ?, ?, ?, ?)`,
			tenant, instance, class, seq, seq)
	}
	return err
}

func seeInstance(ctx context.Context, tx *db.Tx, tenant, instance, source, receipt string) error {
	res, err := tx.Exec(ctx, `update emitter_instances set last_seen = ? where tenant_id = ? and emitter_instance = ? and last_seen < ?`, receipt, tenant, instance, receipt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	_, err = tx.Exec(ctx, `insert into emitter_instances (tenant_id, emitter_instance, source_id, first_seen, last_seen) values (?, ?, ?, ?, ?)
		on conflict (tenant_id, emitter_instance) do nothing`, tenant, instance, source, receipt, receipt)
	return err
}

func explain(ctx context.Context, tx *db.Tx, tenant, instance, class string, first, last int64, reason, detail, eventID string) error {
	if class == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `insert into seq_explained (tenant_id, emitter_instance, class, first_seq, last_seq, reason, detail, event_id) values (?, ?, ?, ?, ?, ?, ?, ?)
		on conflict (tenant_id, emitter_instance, class, first_seq, event_id) do nothing`, tenant, instance, class, first, last, reason, detail, eventID)
	return err
}
