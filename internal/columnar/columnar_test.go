package columnar_test

import (
	"context"
	"strings"
	"testing"

	"github.com/agentsurf/trustgraph/internal/columnar"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

// The columnar store and the row index agree on a fixed set of queries.
func TestColumnarAgreesWithTheIndex(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		ctx := context.Background()
		env := testkit.NewEnv(t, d)
		clock := testkit.NewClock()
		gw, sealer := env.Ingest(t, clock), env.Sealer(clock)
		env.Send(t, gw, testkit.Events(t, env.Tenant.ID, "svc-1", 1, 40))
		env.Send(t, gw, testkit.NewAgentRun(t, env.Tenant.ID, "crm-helper", "run-1", 2, false).All())
		env.Send(t, gw, testkit.NewAgentRun(t, env.Tenant.ID, "crm-helper", "run-2", 1, true).All()[1:])
		env.Seal(t, sealer, clock)
		env.Index(t)
		dir := t.TempDir()
		var n int
		var diffs []string
		err := d.TenantTx(ctx, env.Tenant.ID, func(tx *db.Tx) (err error) {
			if n, err = columnar.Project(ctx, tx, env.Tenant.ID, dir); err != nil {
				return err
			}
			diffs, err = columnar.Agree(ctx, tx, env.Tenant.ID, dir)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if n < 50 || len(diffs) != 0 {
			t.Fatalf("projected %d events; differences: %v", n, diffs)
		}
		byClass, err := columnar.FromFile(columnar.File(dir, env.Tenant.ID), "class")
		if err != nil || byClass["sample.action"] != 20 || byClass["agent.tool.call"] != 3 {
			t.Fatalf("columnar counts by class: %v %v", byClass, err)
		}
		// New events since the projection: the two now differ, and the check says so.
		env.Send(t, gw, testkit.Events(t, env.Tenant.ID, "svc-2", 1, 4))
		env.Seal(t, sealer, clock)
		env.Index(t)
		d.TenantTx(ctx, env.Tenant.ID, func(tx *db.Tx) (err error) {
			diffs, err = columnar.Agree(ctx, tx, env.Tenant.ID, dir)
			return err
		})
		if len(diffs) == 0 || !strings.Contains(diffs[0], "count by class") {
			t.Fatalf("a stale projection was not noticed: %v", diffs)
		}
		if _, err := columnar.FromFile(columnar.File(dir, env.Tenant.ID), "password"); err == nil {
			t.Fatal("a query outside the fixed set was answered")
		}
	})
}
