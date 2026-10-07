package retention_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/retention"
	"github.com/agentsurf/trustgraph/internal/segment"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

var ctx = context.Background()

// A delete under hold is refused and the refusal recorded. A delete without
// a hold leaves a signed tombstone the verifier accepts. Control-class
// events are never removed.
func TestRetentionHoldsAndTombstones(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		env := testkit.NewEnv(t, d)
		clock := testkit.NewClock()
		gw, sealer := env.Ingest(t, clock), env.Sealer(clock)
		rec := &ingest.Local{Registry: testkit.Registry(t), Store: env.Evidence, SourceID: "audit-retention", Instance: "retention-test", Now: clock.Now}
		job := &retention.Job{DB: d, Evidence: env.Evidence, Signer: env.Signer, Recorder: rec, Now: clock.Now}
		tenant := env.Tenant.ID

		// Ten events: half control class, half execution class.
		start := clock.Now()
		env.Send(t, gw, testkit.Events(t, tenant, "svc-1", 1, 10))
		env.Seal(t, sealer, clock)
		env.Index(t)
		count := func(class string) (n int) {
			d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
				return tx.QueryRow(ctx, `select count(*) from events_idx where tenant_id = ? and retention_class = ?`, tenant, class).Scan(&n)
			})
			return
		}
		if count("control") != 5 || count("execution") != 5 {
			t.Fatalf("indexed %d control and %d execution events", count("control"), count("execution"))
		}

		// Rules: the control class cannot have one.
		if _, err := retention.SetRule(ctx, d, tenant, "control", time.Hour, "ops", clock.Now()); err == nil || !strings.Contains(err.Error(), "kept whole") {
			t.Fatalf("a rule for the control class: %v", err)
		}
		for _, bad := range []struct {
			class string
			keep  time.Duration
			by    string
		}{{"forever", time.Hour, "ops"}, {"execution", 0, "ops"}, {"execution", time.Hour, ""}} {
			if _, err := retention.SetRule(ctx, d, tenant, bad.class, bad.keep, bad.by, clock.Now()); err == nil {
				t.Fatalf("rule %+v was accepted", bad)
			}
		}
		if _, err := retention.SetRule(ctx, d, tenant, "execution", 48*time.Hour, "ops", clock.Now()); err != nil {
			t.Fatal(err)
		}
		rule, err := retention.SetRule(ctx, d, tenant, "execution", 24*time.Hour, "ops", clock.Now())
		if err != nil || rule.Version != 2 {
			t.Fatalf("rule: %+v %v", rule, err)
		}
		// Inside the period nothing is removed.
		res, err := job.Run(ctx, tenant, "ops")
		if err != nil || len(res.Deleted) != 0 || len(res.Held) != 0 {
			t.Fatalf("a run inside the retention period: %+v %v", res, err)
		}

		// A hold is placed today over data the rule will reach tomorrow.
		hold, err := retention.PlaceHold(ctx, d, rec, tenant, start.Add(-time.Hour), start.Add(time.Hour), "litigation 42", "counsel", clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(25 * time.Hour)
		res, err = job.Run(ctx, tenant, "ops")
		if err != nil || len(res.Deleted) != 0 || len(res.Held) != 1 {
			t.Fatalf("a run under hold: %+v %v", res, err)
		}
		held := res.Held[0]
		if _, err := env.Evidence.Get(ctx, held); err != nil {
			t.Fatalf("a segment under hold was removed: %v", err)
		}
		// The refusal is in the log, naming the hold.
		env.Seal(t, sealer, clock)
		env.Index(t)
		var refusal string
		d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			return tx.QueryRow(ctx, `select body from events_idx where tenant_id = ? and class = 'audit.tombstone' and outcome = 'denied'`, tenant).Scan(&refusal)
		})
		testkit.Contains(t, refusal, `"authority":"`+hold.ID+`"`, held, `"rule_version":2`, `"id":"ops"`)

		// Released, the rule applies.
		if err := retention.ReleaseHold(ctx, d, rec, tenant, hold.ID, "counsel", clock.Now()); err != nil {
			t.Fatal(err)
		}
		if err := retention.ReleaseHold(ctx, d, rec, tenant, hold.ID, "counsel", clock.Now()); err == nil {
			t.Fatal("a hold was released twice")
		}
		res, err = job.Run(ctx, tenant, "ops")
		if err != nil || len(res.Deleted) != 1 || res.Deleted[0] != held || res.Events != 5 {
			t.Fatalf("a run after the release: %+v %v", res, err)
		}
		if _, err := env.Evidence.Get(ctx, held); err == nil {
			t.Fatal("the segment is still there")
		}
		// A signed tombstone stands in its place, and says what, when, under which rule and by whom.
		pub, _ := env.Signer.PublicKey(ctx, tenant)
		raw, err := env.Evidence.Get(ctx, segment.TombstoneKey(tenant, held))
		if err != nil {
			t.Fatal(err)
		}
		testkit.Contains(t, string(raw), `"segment":"`+held+`"`, `"deleted_by":"ops"`, `"rule":"keep execution for 24h0m0s"`, `"rule_version":2`, `"deleted_at":"`, `"signature":{"alg":"ed25519"`)

		// The verifier accepts the tombstone; it is accounted for, not a hole.
		env.Seal(t, sealer, clock)
		env.Index(t)
		report := env.Verify(t)
		if !report.OK() || report.Tombstoned != 1 || report.TombstonedEvents != 5 {
			t.Fatalf("verification after a deletion: %+v", report)
		}
		// The index follows the evidence. Control-class events are all still there.
		if count("execution") != 0 || count("control") < 5 {
			t.Fatalf("after the deletion: %d execution and %d control events indexed", count("execution"), count("control"))
		}
		// A second run removes nothing more, and a rebuild copes with the gap.
		if res, _ := job.Run(ctx, tenant, "ops"); len(res.Deleted) != 0 {
			t.Fatalf("a second run removed %v", res.Deleted)
		}
		if _, err := env.Indexer().Rebuild(ctx, tenant); err != nil {
			t.Fatalf("rebuild after a deletion: %v", err)
		}
		if count("execution") != 0 || count("control") < 5 {
			t.Fatal("the rebuilt index disagrees with the evidence")
		}

		// A segment that is simply gone, with no tombstone, is still a failure.
		var other string
		d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			return tx.QueryRow(ctx, `select segment_key from segments where tenant_id = ? and retention_class = 'control' order by first_ingest_seq limit 1`, tenant).Scan(&other)
		})
		// A tombstone forged for it, signed by nobody, does not help.
		forged := strings.Replace(string(raw), held, other, 1)
		env.Evidence.Put(ctx, segment.TombstoneKey(tenant, other), []byte(forged))
		env.Evidence.Delete(ctx, other)
		bad := env.Verify(t)
		if bad.OK() || !strings.Contains(strings.Join(bad.Problems, "\n"), "its tombstone does not hold") {
			t.Fatalf("a missing segment with a forged tombstone: %v", bad.Problems)
		}
		_ = pub
		_ = contract.FieldID

		// Holds are listed with their history.
		holds, _ := retention.Holds(ctx, d, tenant, false)
		if len(holds) != 1 || holds[0].ReleasedBy != "counsel" || holds[0].Reason != "litigation 42" {
			t.Fatalf("holds: %+v", holds)
		}
		if _, err := retention.PlaceHold(ctx, d, rec, tenant, start, start.Add(-time.Hour), "x", "y", clock.Now()); err == nil {
			t.Fatal("a hold that ends before it starts was accepted")
		}
	})
}
