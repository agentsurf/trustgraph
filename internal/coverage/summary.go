package coverage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
)

// Summary counts the events that happened in a period, by source and
// class, as received by asOf. It names the last checkpoint signed by then,
// which ties the count to the evidence log.
func Summary(ctx context.Context, tx *db.Tx, tenant string, from, to, asOf time.Time) (map[string]any, error) {
	t := contract.FormatSortable(asOf)
	rows, err := tx.Query(ctx, `select source_id, source_class, class, count(*) from events_idx
		where tenant_id = ? and event_time >= ? and event_time < ? and receipt_time <= ?
		group by source_id, source_class, class order by source_id, class`, tenant, contract.FormatSortable(from), contract.FormatSortable(to), t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var total int64
	list := []any{}
	for rows.Next() {
		var source, sourceClass, class string
		var n int64
		if err := rows.Scan(&source, &sourceClass, &class, &n); err != nil {
			return nil, err
		}
		total += n
		list = append(list, map[string]any{"source_id": source, "source_class": sourceClass, "class": class, "count": n})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]any{"total": total, "by_source_and_class": list}
	// The checkpoint that seals the last event received by then.
	var seq sql.NullInt64
	if err := tx.QueryRow(ctx, `select max(checkpoint_seq) from events_idx where tenant_id = ? and receipt_time <= ?`, tenant, t).Scan(&seq); err != nil {
		return nil, err
	}
	if seq.Valid {
		var root, key, signedAt string
		err := tx.QueryRow(ctx, `select chain_root, key_id, signed_at from checkpoints where tenant_id = ? and seq = ?`, tenant, seq.Int64).Scan(&root, &key, &signedAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			out["checkpoint"] = map[string]any{"seq": seq.Int64, "chain_root": root, "key_id": key, "signed_at": signedAt}
		}
	}
	return out, nil
}

// FindingsAsOf returns the findings that were open at a time: raised by
// then, and not resolved by then.
func FindingsAsOf(ctx context.Context, tx *db.Tx, tenant string, asOf time.Time) ([]any, error) {
	t := contract.FormatSortable(asOf)
	rows, err := tx.Query(ctx, `select id, kind, subject, body, as_of from findings
		where tenant_id = ? and as_of <= ? and (resolved_at is null or resolved_at > ?) order by as_of, id`, tenant, t, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var id, kind, subject, body, at string
		if err := rows.Scan(&id, &kind, &subject, &body, &at); err != nil {
			return nil, err
		}
		var detail map[string]any
		json.Unmarshal([]byte(body), &detail)
		m := map[string]any{"id": id, "kind": kind, "subject": subject, "raised_at": at}
		if r, ok := detail["reason"].(string); ok {
			m["reason"] = r
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
