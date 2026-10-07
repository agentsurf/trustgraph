package view_test

import (
	"context"
	"testing"

	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/internal/view"
)

var ctx = context.Background()

func count(t *testing.T, d *db.DB, tenant, table string) (n int) {
	t.Helper()
	err := d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from `+table+` where tenant_id = ?`, tenant).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func dump(t *testing.T, d *db.DB, tenant string) []string {
	t.Helper()
	var out []string
	err := d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select id || '|' || ingest_seq || '|' || segment_key || '|' || line || '|' || leaf_hash || '|' || checkpoint_seq || '|' || receipt_time || '|' || body
			from events_idx where tenant_id = ? order by ingest_seq`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIndexing(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		env := testkit.NewEnv(t, d)
		clock := testkit.NewClock()
		srv := env.Ingest(t, clock)
		sealer := env.Sealer(clock)
		tenant := env.Tenant.ID
		ix := env.Indexer()

		// Nothing sealed: nothing to index, and no error.
		if n, err := ix.IndexTenant(ctx, tenant); err != nil || n != 0 {
			t.Fatalf("%d %v", n, err)
		}
		batch := testkit.Events(t, tenant, "pod-1", 1, 4)
		env.Send(t, srv, batch)
		env.Send(t, srv, batch) // resent: the second copy must not be indexed
		// Accepted but not sealed is not indexed.
		ix.IndexTenant(ctx, tenant)
		if count(t, d, tenant, "events_idx") != 0 {
			t.Fatal("an unsealed event was indexed")
		}
		env.Seal(t, sealer, clock)
		env.Send(t, srv, testkit.Events(t, tenant, "pod-1", 3, 2))
		env.Seal(t, sealer, clock)

		n, err := ix.IndexTenant(ctx, tenant)
		if err != nil || n != 2 {
			t.Fatalf("indexed %d checkpoints: %v", n, err)
		}
		if got := count(t, d, tenant, "events_idx"); got != 6 {
			t.Fatalf("%d events indexed, want 6: each event once", got)
		}
		// Two actors in each event's chain.
		if got := count(t, d, tenant, "event_principals"); got != 12 {
			t.Fatalf("%d principals", got)
		}
		var mark int64
		d.TenantTx(ctx, tenant, func(tx *db.Tx) (err error) { mark, err = view.Watermark(ctx, tx, tenant); return err })
		if mark != 2 {
			t.Fatalf("watermark %d", mark)
		}
		// Running again changes nothing.
		if n, _ := ix.IndexTenant(ctx, tenant); n != 0 || count(t, d, tenant, "events_idx") != 6 {
			t.Fatal("a second pass indexed something")
		}
		// A pass over every tenant, including one with no events.
		env.AddTenant(t, "beta")
		if err := ix.Pass(ctx); err != nil {
			t.Fatal(err)
		}

		// The index is a view: dropped and rebuilt, it is the same.
		before := dump(t, d, tenant)
		n, err = ix.Rebuild(ctx, tenant)
		if err != nil || n != 2 {
			t.Fatalf("rebuilt from %d checkpoints: %v", n, err)
		}
		after := dump(t, d, tenant)
		if len(before) != 6 || len(after) != 6 {
			t.Fatalf("%d before, %d after", len(before), len(after))
		}
		for i := range before {
			if before[i] != after[i] {
				t.Fatalf("row %d differs after rebuild\n was %s\n now %s", i, before[i], after[i])
			}
		}
		if count(t, d, tenant, "event_principals") != 12 {
			t.Fatal("principals differ after rebuild")
		}
	})
}

// A checkpoint that does not belong, or a segment that changed, stops the
// index rather than filling it with something unverified.
func TestIndexRefusesWhatDoesNotMatch(t *testing.T) {
	d := testkit.SQLite(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	tenant := env.Tenant.ID
	env.Send(t, env.Ingest(t, clock), testkit.Events(t, tenant, "pod-1", 1, 2))
	cp := env.Seal(t, env.Sealer(clock), clock)

	other := env.AddTenant(t, "beta")
	file, _ := cp.Marshal()
	env.Evidence.Put(ctx, "t/"+other.ID+"/ckpt/00000000000000000001.json", file)
	if _, err := env.Indexer().IndexTenant(ctx, other.ID); err == nil {
		t.Fatal("a checkpoint of another tenant was indexed")
	}
	if count(t, d, other.ID, "events_idx") != 0 {
		t.Fatal("rows written for the wrong tenant")
	}
}
