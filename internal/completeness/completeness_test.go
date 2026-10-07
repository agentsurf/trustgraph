package completeness_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/testkit"
)

var ctx = context.Background()

// harness seals what is sent and reads the completeness state back.
type harness struct {
	t      *testing.T
	env    *testkit.Env
	clock  *testkit.Clock
	srv    *ingest.Server
	sealer *seal.Sealer
}

func newHarness(t *testing.T, d *db.DB) *harness {
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	h := &harness{t: t, env: env, clock: clock, srv: env.Ingest(t, clock), sealer: env.Sealer(clock)}
	h.sealer.Grace = time.Minute
	h.sealer.SilentAfter = 2 * time.Minute
	return h
}

// send posts events and seals them. The clock moves two seconds.
func (h *harness) send(events ...[]map[string]any) {
	h.t.Helper()
	for _, batch := range events {
		h.env.Send(h.t, h.srv, batch)
	}
	h.env.Seal(h.t, h.sealer, h.clock)
}

// pass runs a sealing pass with nothing new, after moving the clock.
func (h *harness) pass(advance time.Duration) {
	h.t.Helper()
	h.clock.Advance(advance)
	if _, err := h.sealer.SealTenant(ctx, h.env.Tenant.ID); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) report() []completeness.EmitterReport {
	h.t.Helper()
	var res *completeness.Result
	err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) (err error) {
		res, err = completeness.Evaluate(ctx, tx, h.env.Tenant.ID, completeness.Options{
			Grace: h.sealer.Grace, SilentAfter: h.sealer.SilentAfter, Now: h.clock.Now(), ReadOnly: true,
		})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return res.Emitters
}

func (h *harness) class(instance, class string) completeness.ClassReport {
	h.t.Helper()
	for _, e := range h.report() {
		if e.Instance == instance {
			for _, c := range e.Classes {
				if c.Class == class {
					return c
				}
			}
		}
	}
	h.t.Fatalf("no report for %s %s", instance, class)
	return completeness.ClassReport{}
}

func (h *harness) emitter(instance string) completeness.EmitterReport {
	h.t.Helper()
	for _, e := range h.report() {
		if e.Instance == instance {
			return e
		}
	}
	h.t.Fatalf("no report for %s", instance)
	return completeness.EmitterReport{}
}

func (h *harness) findings(openOnly bool) []completeness.Finding {
	h.t.Helper()
	var out []completeness.Finding
	err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) (err error) {
		out, err = completeness.Findings(ctx, tx, h.env.Tenant.ID, openOnly)
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func ranges(holes []completeness.Hole) [][2]int64 {
	var out [][2]int64
	for _, h := range holes {
		out = append(out, [2]int64{h.First, h.Last})
	}
	return out
}

func TestContiguousSequences(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		tenant := h.env.Tenant.ID
		// Out of order, in two batches, from two instances and two classes.
		h.send(testkit.Views(t, tenant, "pod-1", 3, 1, 2), testkit.Views(t, tenant, "pod-2", 1))
		h.send(testkit.Views(t, tenant, "pod-1", 5, 4), testkit.Events(t, tenant, "pod-1", 6, 2))

		c := h.class("pod-1", "sample.view")
		if c.Seen != 6 || c.Expected != 6 || c.ContiguousThrough != 6 || len(c.Holes) != 0 || c.Missing() != 0 {
			t.Fatalf("%+v", c)
		}
		if a := h.class("pod-1", "sample.action"); a.Seen != 1 || len(a.Holes) != 1 || a.Holes[0].Range != (completeness.Range{First: 1, Last: 5}) {
			t.Fatalf("an instance whose first event is number 6 is missing 1 to 5: %+v", a)
		}
		if c := h.class("pod-2", "sample.view"); c.Seen != 1 || c.ContiguousThrough != 1 {
			t.Fatalf("%+v", c)
		}
		// A resent event counts once.
		h.send(testkit.Views(t, tenant, "pod-3", 1, 2))
		dup := testkit.Views(t, tenant, "pod-3", 3)
		h.send(dup, dup)
		if c := h.class("pod-3", "sample.view"); c.Seen != 3 || len(c.Holes) != 0 {
			t.Fatalf("%+v", c)
		}
		if e := h.emitter("pod-1"); e.State != completeness.StateUnknown || e.SourceID != "svc" || e.LastSeen == "" {
			t.Fatalf("%+v", e)
		}
	})
}

// A hole is a measurement: which numbers, from which instance. It becomes a
// finding only after the grace period, and the finding is resolved, not
// erased, when the events arrive late.
func TestHolesAndLossFindings(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		tenant := h.env.Tenant.ID
		h.send(testkit.Views(t, tenant, "pod-1", 1, 2, 3, 6, 7, 10))

		c := h.class("pod-1", "sample.view")
		if !reflect.DeepEqual(ranges(c.Holes), [][2]int64{{4, 5}, {8, 9}}) || c.ContiguousThrough != 3 || c.Missing() != 4 || c.Expected != 10 {
			t.Fatalf("%+v", c)
		}
		if len(h.findings(false)) != 0 {
			t.Fatal("a finding was raised inside the grace period")
		}
		noticed := c.Holes[0].NoticedAt

		h.pass(30 * time.Second)
		if len(h.findings(false)) != 0 {
			t.Fatal("a finding was raised inside the grace period")
		}
		h.pass(40 * time.Second) // now past the one-minute grace
		open := h.findings(true)
		if len(open) != 2 {
			t.Fatalf("%d findings, want one per hole", len(open))
		}
		var first completeness.Finding
		for _, f := range open {
			if f.Body["first_seq"] == float64(4) {
				first = f
			}
		}
		if first.Kind != completeness.KindLoss || first.Subject != "pod-1/sample.view" || first.Body["last_seq"] != float64(5) || first.Body["count"] != float64(2) ||
			first.Body["emitter_instance"] != "pod-1" || first.Body["class"] != "sample.view" || first.Body["noticed_at"] != noticed {
			t.Fatalf("%+v", first)
		}
		// More passes do not raise the same finding again.
		h.pass(time.Minute)
		if len(h.findings(false)) != 2 {
			t.Fatalf("%d findings after another pass", len(h.findings(false)))
		}
		if got := h.class("pod-1", "sample.view").Holes[0]; got.FindingID != first.ID || got.NoticedAt != noticed {
			t.Fatalf("the hole lost its finding or its age: %+v", got)
		}

		// One of the two missing events of the first hole arrives late: the
		// hole changes shape, and a new finding corrects the old one.
		h.send(testkit.Views(t, tenant, "pod-1", 4))
		c = h.class("pod-1", "sample.view")
		if !reflect.DeepEqual(ranges(c.Holes), [][2]int64{{5, 5}, {8, 9}}) || c.ContiguousThrough != 4 {
			t.Fatalf("%+v", c)
		}
		var corrected completeness.Finding
		for _, f := range h.findings(true) {
			if f.Body["first_seq"] == float64(5) {
				corrected = f
			}
		}
		if corrected.Corrects != first.ID || corrected.Body["noticed_at"] != noticed {
			t.Fatalf("the narrowed hole should correct the first finding and keep its age: %+v", corrected)
		}
		all := h.findings(false)
		for _, f := range all {
			if f.ID == first.ID && (f.ResolvedAt == "" || !strings.Contains(f.Resolution, corrected.ID)) {
				t.Fatalf("the replaced finding should be resolved and point at its correction: %+v", f)
			}
		}

		// The rest arrive: every hole closes, every finding is resolved, and
		// all of them remain on record.
		h.send(testkit.Views(t, tenant, "pod-1", 5, 8, 9))
		if c := h.class("pod-1", "sample.view"); len(c.Holes) != 0 || c.ContiguousThrough != 10 || c.Seen != 10 {
			t.Fatalf("%+v", c)
		}
		if open := h.findings(true); len(open) != 0 {
			t.Fatalf("%d findings still open: %+v", len(open), open)
		}
		if all := h.findings(false); len(all) != 3 {
			t.Fatalf("%d findings on record, want 3", len(all))
		}
	})
}

// A refusal at ingest and a drop reported by the emitter each account for
// missing numbers. Neither is a loss.
func TestExplainedHoles(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		tenant := h.env.Tenant.ID
		batch := testkit.Views(t, tenant, "pod-1", 1, 2, 3, 4, 5, 10)
		// Number 3 is refused at ingest: it carries a field its class does not have.
		batch[2][contract.FieldExtension].(map[string]any)["surprise"] = "x"
		// Numbers 6 to 8 were never handed off, and the emitter says so.
		drop := testkit.Drop(t, tenant, "pod-1", 1, "sample.view", 6, 8, "spool_full")
		h.send(batch, []map[string]any{drop})

		c := h.class("pod-1", "sample.view")
		if c.Seen != 5 || c.Refused != 1 || c.Dropped != 3 || c.Expected != 10 {
			t.Fatalf("%+v", c)
		}
		// Only number 9 is unaccounted for.
		if !reflect.DeepEqual(ranges(c.Holes), [][2]int64{{9, 9}}) || c.ContiguousThrough != 8 {
			t.Fatalf("%+v", c)
		}
		want := []completeness.Explained{
			{Range: completeness.Range{First: 3, Last: 3}, Reason: completeness.ReasonRefused, Detail: "invalid_extension"},
			{Range: completeness.Range{First: 6, Last: 8}, Reason: completeness.ReasonDropped, Detail: "spool_full"},
		}
		if !reflect.DeepEqual(c.Explained, want) {
			t.Fatalf("%+v", c.Explained)
		}
		h.pass(2 * time.Minute)
		open := h.findings(true)
		if len(open) != 1 || open[0].Body["first_seq"] != float64(9) {
			t.Fatalf("only number 9 is a loss: %+v", open)
		}
		// The record that accounts for it arrives late: the finding resolves.
		h.send([]map[string]any{testkit.Drop(t, tenant, "pod-1", 2, "sample.view", 9, 9, "collector_unavailable")})
		if c := h.class("pod-1", "sample.view"); len(c.Holes) != 0 || c.Dropped != 4 || c.ContiguousThrough != 10 {
			t.Fatalf("%+v", c)
		}
		if open := h.findings(true); len(open) != 0 {
			t.Fatalf("%+v", open)
		}
		// A drop record that overlaps numbers that did arrive explains only
		// the ones that are missing.
		h.send(testkit.Views(t, tenant, "pod-2", 1, 2, 5), []map[string]any{testkit.Drop(t, tenant, "pod-2", 1, "sample.view", 1, 9, "spool_full")})
		if c := h.class("pod-2", "sample.view"); c.Seen != 3 || c.Dropped != 2 || len(c.Holes) != 0 {
			t.Fatalf("%+v", c)
		}
	})
}

// The heartbeat names the last number issued, so events lost at the tail,
// after the last one that arrived, are found too. It also tells a quiet
// emitter from a dead one.
func TestHeartbeats(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		tenant := h.env.Tenant.ID
		h.send(testkit.Views(t, tenant, "pod-1", 1, 2, 3),
			[]map[string]any{testkit.Heartbeat(t, tenant, "pod-1", 1, "running", map[string]any{"sample.view": 5, "emitter.heartbeat": 1})})

		c := h.class("pod-1", "sample.view")
		if c.Expected != 5 || !reflect.DeepEqual(ranges(c.Holes), [][2]int64{{4, 5}}) {
			t.Fatalf("the heartbeat says 5 were issued and 3 arrived: %+v", c)
		}
		e := h.emitter("pod-1")
		if e.State != completeness.StateRunning || e.LastHeartbeat == "" {
			t.Fatalf("%+v", e)
		}

		// No heartbeat for longer than the silence window, and no goodbye.
		h.pass(3 * time.Minute)
		if e := h.emitter("pod-1"); e.State != completeness.StateSilent {
			t.Fatalf("state %s", e.State)
		}
		var silent completeness.Finding
		for _, f := range h.findings(true) {
			if f.Kind == completeness.KindSilent {
				silent = f
			}
		}
		if silent.Subject != "pod-1" || silent.Body["last_heartbeat"] != e.LastHeartbeat {
			t.Fatalf("%+v", silent)
		}
		h.pass(time.Minute)
		count := 0
		for _, f := range h.findings(false) {
			if f.Kind == completeness.KindSilent {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("%d silence findings for one emitter", count)
		}

		// It reports again: the finding is resolved.
		h.send([]map[string]any{testkit.Heartbeat(t, tenant, "pod-1", 2, "running", map[string]any{"sample.view": 5, "emitter.heartbeat": 2})})
		if e := h.emitter("pod-1"); e.State != completeness.StateRunning {
			t.Fatalf("state %s", e.State)
		}
		for _, f := range h.findings(false) {
			if f.ID == silent.ID && !strings.Contains(f.Resolution, "reporting again") {
				t.Fatalf("%+v", f)
			}
		}

		// A final heartbeat: quiet, however long ago.
		h.send([]map[string]any{testkit.Heartbeat(t, tenant, "pod-1", 3, "final", map[string]any{"sample.view": 5, "emitter.heartbeat": 3})})
		h.pass(time.Hour)
		if e := h.emitter("pod-1"); e.State != completeness.StateQuiet {
			t.Fatalf("state %s", e.State)
		}
		for _, f := range h.findings(true) {
			if f.Kind == completeness.KindSilent {
				t.Fatalf("a cleanly stopped emitter has an open silence finding: %+v", f)
			}
		}

		// Killed: its last word was "running".
		h.send(testkit.Views(t, tenant, "pod-2", 1),
			[]map[string]any{testkit.Heartbeat(t, tenant, "pod-2", 1, "running", map[string]any{"sample.view": 1, "emitter.heartbeat": 1})})
		h.pass(3 * time.Minute)
		if h.emitter("pod-2").State != completeness.StateSilent || h.emitter("pod-1").State != completeness.StateQuiet {
			t.Fatal("a killed emitter and a stopped one must look different")
		}
		// An older heartbeat arriving late does not overwrite a newer one.
		h.send([]map[string]any{testkit.Heartbeat(t, tenant, "pod-1", 4, "final", map[string]any{"sample.view": 5, "emitter.heartbeat": 4})})
		if h.emitter("pod-1").State != completeness.StateQuiet {
			t.Fatal("state changed")
		}
	})
}

// The completeness state is a view: with its tables emptied it is rebuilt
// from the evidence log and says the same thing.
func TestRebuild(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		tenant := h.env.Tenant.ID
		batch := testkit.Views(t, tenant, "pod-1", 1, 2, 4, 5, 9)
		batch[1][contract.FieldExtension].(map[string]any)["surprise"] = "x"
		h.send(batch, []map[string]any{
			testkit.Drop(t, tenant, "pod-1", 1, "sample.view", 6, 7, "spool_full"),
			testkit.Heartbeat(t, tenant, "pod-1", 1, "final", map[string]any{"sample.view": 10}),
		})
		h.send(testkit.Views(t, tenant, "pod-1", 3))
		before := h.report()

		tables := []string{"segments", "checkpoints", "sealed_events", "duplicates", "seq_ranges", "seq_explained", "emitter_instances", "seq_holes", "findings"}
		err := d.TenantTx(ctx, tenant, func(tx *db.Tx) error {
			for _, table := range tables {
				if _, err := tx.Exec(ctx, `delete from `+table+` where tenant_id = ?`, tenant); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		h.sealer = h.env.Sealer(h.clock)
		h.sealer.Grace, h.sealer.SilentAfter = time.Minute, 2*time.Minute
		h.pass(time.Second)
		after := h.report()
		// When each hole was noticed is not in the evidence; everything else is.
		for _, list := range [][]completeness.EmitterReport{before, after} {
			for i := range list {
				for j := range list[i].Classes {
					for k := range list[i].Classes[j].Holes {
						list[i].Classes[j].Holes[k].NoticedAt = ""
					}
				}
			}
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("the rebuilt report differs\nbefore %+v\nafter  %+v", before, after)
		}
	})
}

// A report asked for by a person changes nothing, however impatient its
// settings.
func TestReadOnlyReport(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	tenant := h.env.Tenant.ID
	h.send(testkit.Views(t, tenant, "pod-1", 1, 5),
		[]map[string]any{testkit.Heartbeat(t, tenant, "pod-1", 1, "running", map[string]any{"sample.view": 5})})
	h.clock.Advance(time.Hour)
	err := h.env.DB.TenantTx(ctx, tenant, func(tx *db.Tx) error {
		res, err := completeness.Evaluate(ctx, tx, tenant, completeness.Options{Grace: 0, SilentAfter: time.Second, Now: h.clock.Now(), ReadOnly: true})
		if err != nil {
			return err
		}
		if len(res.Raised) != 0 || len(res.Emitters) != 1 || res.Emitters[0].State != completeness.StateSilent {
			t.Errorf("%+v", res)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(h.findings(false)) != 0 {
		t.Fatal("a read-only report raised a finding")
	}
}

// One tenant's accounting never sees another's events.
func TestTenantsAreSeparate(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	other := h.env.AddTenant(t, "beta")
	h.send(testkit.Views(t, h.env.Tenant.ID, "pod-1", 1, 3))
	var res *completeness.Result
	h.env.DB.TenantTx(ctx, other.ID, func(tx *db.Tx) (err error) {
		res, err = completeness.Evaluate(ctx, tx, other.ID, completeness.Options{Now: h.clock.Now()})
		return err
	})
	if len(res.Emitters) != 0 {
		t.Fatalf("the other tenant sees %+v", res.Emitters)
	}
}
