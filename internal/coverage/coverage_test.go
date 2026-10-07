package coverage_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/connect"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/evidencepack"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/pack/platform"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/internal/view"
)

var ctx = context.Background()

type harness struct {
	t      *testing.T
	env    *testkit.Env
	clock  *testkit.Clock
	gw     *ingest.Server
	sealer *seal.Sealer
	runner *connect.Runner
	idp    *testkit.Feed
}

// settings puts the coverage settings on a scale a test can step through.
func settings(t *testing.T) {
	old := coverage.Config
	coverage.Config = coverage.Settings{DefaultHorizon: 10 * time.Second, SilentAfter: 2 * time.Minute, VolumeWindow: time.Minute}
	t.Cleanup(func() { coverage.Config = old })
}

func newHarness(t *testing.T, d *db.DB) *harness {
	settings(t)
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	h := &harness{t: t, env: env, clock: clock, gw: env.Ingest(t, clock), sealer: env.Sealer(clock), idp: testkit.NewFeed(t)}
	local := &ingest.Local{Registry: testkit.Registry(t), Store: env.Evidence, Now: clock.Now, SourceID: "audit-connectors", Instance: "connectors-test"}
	h.runner = &connect.Runner{DB: d, Log: testkit.Log(), Recorder: local, Checks: local, Now: clock.Now}
	return h
}

func (h *harness) addConnector() {
	h.t.Helper()
	err := connect.Add(ctx, h.env.DB, connect.Config{Tenant: h.env.Tenant.ID, Name: "idp", Kind: "idp-audit", Settings: map[string]string{"url": h.idp.URL}})
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) tx(fn func(tx *db.Tx) error) {
	h.t.Helper()
	if err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, fn); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) declare(s coverage.Source) coverage.Manifest {
	h.t.Helper()
	var m coverage.Manifest
	h.tx(func(tx *db.Tx) (err error) {
		m, err = coverage.Declare(ctx, tx, h.env.Tenant.ID, s, "tester", "test", h.clock.Now())
		return err
	})
	return m
}

// settle pulls, seals, indexes and watches for silence.
func (h *harness) settle() {
	h.t.Helper()
	h.runner.Pass(ctx)
	h.env.Seal(h.t, h.sealer, h.clock)
	h.env.Index(h.t)
	h.tx(func(tx *db.Tx) error {
		_, err := coverage.Watch(ctx, tx, h.env.Tenant.ID, h.clock.Now())
		return err
	})
}

func (h *harness) report(asOf time.Time) *coverage.Result {
	h.t.Helper()
	var res *coverage.Result
	h.tx(func(tx *db.Tx) (err error) {
		res, err = coverage.Report(ctx, tx, h.env.Tenant.ID, asOf)
		return err
	})
	return res
}

func state(res *coverage.Result, id string) coverage.SourceState {
	for _, s := range res.Sources {
		if s.SourceID == id {
			return s
		}
	}
	return coverage.SourceState{}
}

func (h *harness) silence(openOnly bool) []completeness.Finding {
	h.t.Helper()
	var out []completeness.Finding
	h.tx(func(tx *db.Tx) error {
		all, err := completeness.Findings(ctx, tx, h.env.Tenant.ID, openOnly)
		for _, f := range all {
			if f.Kind == coverage.KindSilent {
				out = append(out, f)
			}
		}
		return err
	})
	return out
}

// The manifest is versioned: a change produces a new version, and what was
// reported under an old one still cites it.
func TestManifestIsVersioned(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		if res := h.report(h.clock.Now()); res.Manifest.Version != 0 || len(res.Sources) != 0 {
			t.Fatalf("before anything is declared: %+v", res.Manifest)
		}
		m := h.declare(coverage.Source{SourceID: "billing", Arrives: coverage.ArrivesSDK, Emits: []string{"sample.action"}, CannotSee: []string{"refunds made by hand"}})
		if m.Version != 1 {
			t.Fatalf("first version is %d", m.Version)
		}
		first := h.clock.Now()
		h.clock.Advance(time.Minute)
		h.declare(coverage.Source{SourceID: "legacy-erp", Arrives: coverage.ArrivesNone, GapReason: "no_audit_interface"})
		second := h.clock.Now()
		h.clock.Advance(time.Minute)
		m = h.declare(coverage.Source{SourceID: "billing", Arrives: coverage.ArrivesSDK, Systems: []string{"stripe"}, ExpectedPerHour: 60})
		if m.Version != 3 || len(m.Sources) != 2 {
			t.Fatalf("replacing an entry: %+v", m)
		}
		h.clock.Advance(time.Minute)
		h.tx(func(tx *db.Tx) error {
			m, err := coverage.Remove(ctx, tx, h.env.Tenant.ID, "legacy-erp", "tester", "decommissioned", h.clock.Now())
			if err != nil || m.Version != 4 || len(m.Sources) != 1 {
				t.Errorf("remove: %+v %v", m, err)
			}
			if _, err := coverage.Remove(ctx, tx, h.env.Tenant.ID, "nothing", "tester", "", h.clock.Now()); err == nil {
				t.Error("removing a source that is not there was accepted")
			}
			return nil
		})
		// Each moment sees the version that was in force then.
		for asOf, want := range map[time.Time]int{first: 1, second: 2, h.clock.Now(): 4} {
			if got := h.report(asOf).Manifest.Version; got != want {
				t.Errorf("as of %s the manifest is version %d, want %d", asOf.Format(time.RFC3339), got, want)
			}
		}
		// Old versions stay as they were declared.
		h.tx(func(tx *db.Tx) error {
			v1, found, err := coverage.Version(ctx, tx, h.env.Tenant.ID, 1)
			if err != nil || !found || len(v1.Sources) != 1 || v1.Sources[0].CannotSee[0] != "refunds made by hand" || v1.Note != "test" {
				t.Errorf("version 1 changed: %+v %v", v1, err)
			}
			if _, found, _ := coverage.Version(ctx, tx, h.env.Tenant.ID, 9); found {
				t.Error("a version that was never made was found")
			}
			return nil
		})
		// A system is covered, a hole with its reason, or not listed.
		at2 := h.report(second).Manifest
		if c, _, _ := at2.System("billing"); !c {
			t.Error("a declared source does not cover itself")
		}
		if c, reason, declared := at2.System("legacy-erp"); c || reason != "no_audit_interface" || !declared {
			t.Errorf("a declared hole: %v %s %v", c, reason, declared)
		}
		if c, reason, declared := at2.System("stripe"); c || reason != "not_enabled" || declared {
			t.Errorf("a system the manifest does not list: %v %s %v", c, reason, declared)
		}
		if c, _, _ := h.report(h.clock.Now()).Manifest.System("stripe"); !c {
			t.Error("a system a source reports on is not covered")
		}
		// What is not a valid entry.
		for _, bad := range []coverage.Source{
			{SourceID: "", Arrives: coverage.ArrivesSDK},
			{SourceID: "x", Arrives: "pigeon"},
			{SourceID: "x", Arrives: coverage.ArrivesNone},
			{SourceID: "x", Arrives: coverage.ArrivesNone, GapReason: "lost the password"},
			{SourceID: "x", Arrives: coverage.ArrivesSDK, GapReason: "not_enabled"},
			{SourceID: "x", Arrives: coverage.ArrivesNone, GapReason: "not_enabled", ExpectedPerHour: 5},
			{SourceID: "x", Arrives: coverage.ArrivesSDK, HorizonSeconds: -1},
			{SourceID: "x", Arrives: coverage.ArrivesSDK, Systems: []string{"has space"}},
		} {
			if err := bad.Validate(); err == nil {
				t.Errorf("%+v was accepted", bad)
			}
		}
	})
}

// Stopping a connector for the silence window raises a silence finding, and
// a source that is heard from but has nothing to report raises none.
func TestSilentSourceRaisesAFinding(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		h.addConnector()
		h.idp.Add(h.clock.Now().Add(-time.Second), "grant", "subject", "u-1", "grant_id", "g-1", "permission", "p", "standing", true)
		h.settle()
		s := state(h.report(h.clock.Now()), "idp")
		if !s.Declared || s.State != coverage.StateReporting || s.Events != 1 || s.Watermark == "" || !s.Pull() || len(s.CannotSee) == 0 {
			t.Fatalf("a connector that just pulled: %+v", s)
		}
		// Nothing new at the source for five minutes, but it is reachable:
		// each pull records that the end of its log was reached.
		for i := 0; i < 5; i++ {
			h.clock.Advance(time.Minute)
			h.settle()
		}
		if s := state(h.report(h.clock.Now()), "idp"); s.State != coverage.StateIdle {
			t.Fatalf("a reachable source with nothing new is %q, want idle", s.State)
		}
		if n := len(h.silence(false)); n != 0 {
			t.Fatalf("%d silence findings for a source that is being read", n)
		}
		lastHeard := state(h.report(h.clock.Now()), "idp").Watermark

		// The source stops answering. Inside the window nothing is raised.
		h.idp.Fail(true)
		h.clock.Advance(time.Minute)
		h.settle()
		if n := len(h.silence(true)); n != 0 {
			t.Fatal("a finding was raised inside the silence window")
		}
		h.clock.Advance(2 * time.Minute)
		h.settle()
		open := h.silence(true)
		if len(open) != 1 || open[0].Subject != "idp" || open[0].Body["reason"] != "not_heard_from" || open[0].Body["last_heard"] != lastHeard {
			t.Fatalf("silence findings: %+v", open)
		}
		if s := state(h.report(h.clock.Now()), "idp"); s.State != coverage.StateSilent || s.Watermark != lastHeard {
			t.Fatalf("the stopped source: %+v", s)
		}
		// Another pass raises nothing new.
		h.clock.Advance(time.Minute)
		h.settle()
		if n := len(h.silence(false)); n != 1 {
			t.Fatalf("%d findings after another pass, want 1", n)
		}
		// It comes back: the finding is resolved, not deleted.
		h.idp.Fail(false)
		h.clock.Advance(time.Second)
		h.settle()
		all := h.silence(false)
		if len(h.silence(true)) != 0 || len(all) != 1 || all[0].Resolution != "the source is reporting again" {
			t.Fatalf("after the source came back: %+v", all)
		}
	})
}

// A source that is alive but sends far less than it normally does is told
// apart from one that is not heard from at all.
func TestQuietIsNotSilent(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	h.declare(coverage.Source{SourceID: "svc", Arrives: coverage.ArrivesSDK, ExpectedPerHour: 600})
	h.declare(coverage.Source{SourceID: "batch", Arrives: coverage.ArrivesSDK, Intermittent: true})
	seq := 0
	send := func(source string, heartbeat bool) {
		seq++
		var ev map[string]any
		if heartbeat {
			ev = testkit.Heartbeat(t, h.env.Tenant.ID, source+"-1", seq, "running", map[string]any{})
		} else {
			ev = testkit.Views(t, h.env.Tenant.ID, source+"-1", seq)[0]
		}
		ev[contract.FieldSourceID] = source
		h.env.Send(t, h.gw, []map[string]any{ev})
	}
	send("svc", false)
	send("batch", false)
	send("stray", false)
	h.settle()
	res := h.report(h.clock.Now())
	if state(res, "svc").State != coverage.StateReporting || state(res, "stray").Declared || len(res.Map()["undeclared_sources"].([]any)) < 1 {
		t.Fatalf("after one event each: %+v", res.Sources)
	}
	// For three minutes the service sends heartbeats and nothing else.
	for i := 0; i < 3; i++ {
		h.clock.Advance(time.Minute)
		send("svc", true)
		h.settle()
	}
	open := h.silence(true)
	if len(open) != 1 || open[0].Subject != "svc" || open[0].Body["reason"] != "below_expected_volume" {
		t.Fatalf("a service that is alive and stopped acting: %+v", open)
	}
	if s := state(h.report(h.clock.Now()), "svc"); s.State != coverage.StateQuiet {
		t.Fatalf("state %q, want quiet", s.State)
	}
	// Then the heartbeats stop too.
	h.clock.Advance(3 * time.Minute)
	h.settle()
	open = h.silence(true)
	if len(open) != 1 || open[0].Body["reason"] != "not_heard_from" || open[0].Corrects == "" {
		t.Fatalf("a service that stopped reporting: %+v", open)
	}
	// The batch job has not been heard from either. It runs now and then,
	// so it is idle, not silent.
	if s := state(h.report(h.clock.Now()), "batch"); s.State != coverage.StateIdle {
		t.Fatalf("an intermittent source that is not running is %q", s.State)
	}
	// The batch job and the stray source were silent all along: neither is a finding.
	if n := len(h.silence(false)); n != 2 {
		t.Fatalf("%d silence findings in all, want the two for svc", n)
	}
	// Events again: resolved.
	send("svc", false)
	for i := 0; i < 12; i++ {
		send("svc", false)
	}
	h.settle()
	if n := len(h.silence(true)); n != 0 {
		t.Fatalf("%d findings still open after the service resumed", n)
	}
	// Taken out of the manifest, a source is no longer watched.
	h.clock.Advance(10 * time.Minute)
	h.settle()
	if n := len(h.silence(true)); n != 1 {
		t.Fatal("the silent service was not found again")
	}
	h.tx(func(tx *db.Tx) error {
		_, err := coverage.Remove(ctx, tx, h.env.Tenant.ID, "svc", "tester", "retired", h.clock.Now())
		return err
	})
	h.settle()
	if n := len(h.silence(true)); n != 0 {
		t.Fatal("a source no longer in the manifest still has an open finding")
	}
}

// An answer says when it is not yet final. A pack made while a source is
// behind is marked provisional on the pack itself and names the source; the
// same question as of the same time gives the same pack.
func TestProvisionalPack(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		h.addConnector()
		h.declare(coverage.Source{SourceID: "legacy-erp", Arrives: coverage.ArrivesNone, GapReason: "out_of_scope"})
		start := h.clock.Now().Add(-time.Hour)
		// The record arrives a second after it was written, so the source's
		// measured delay stays under its ten-second horizon.
		h.idp.Add(h.clock.Now().Add(-time.Second), "grant", "subject", "u-1", "grant_id", "g-1", "permission", "p", "standing", true)
		h.settle()
		h.clock.Advance(time.Minute)
		h.settle()

		ask := func(to, asOf time.Time) map[string]any {
			t.Helper()
			var out map[string]any
			h.tx(func(tx *db.Tx) (err error) {
				out, err = platform.Attestation{}.Answer(ctx, view.NewGraph(tx, h.env.Tenant.ID),
					map[string]string{"from": contract.FormatTime(start), "to": contract.FormatTime(to)}, asOf)
				return err
			})
			return out
		}
		behind := func(a map[string]any) string {
			var names []string
			for _, b := range a["behind"].([]any) {
				names = append(names, b.(map[string]any)["source_id"].(string))
			}
			return strings.Join(names, ",")
		}

		// The source stops. A pack for a period ending now cannot be final:
		// the source has not been read since before the period ended.
		h.idp.Fail(true)
		h.clock.Advance(time.Minute)
		h.settle()
		periodEnd, asked := h.clock.Now(), h.clock.Now()
		first := ask(periodEnd, asked)
		if first["provisional"] != true || !strings.Contains(behind(first), "idp") {
			t.Fatalf("a pack made while the source is stopped: provisional=%v behind=%q", first["provisional"], behind(first))
		}
		// One grant, and the connector's own records that it read the source.
		counted := fmt.Sprint(first["events"])
		if !strings.Contains(counted, "class:iam.grant count:1 source_class:attested source_id:idp") || first["events"].(map[string]any)["checkpoint"] == nil {
			t.Fatalf("the pack's event count: %v", counted)
		}
		gaps := fmt.Sprint(first["gaps"])
		if !strings.Contains(gaps, "legacy-erp") || !strings.Contains(gaps, "out_of_scope") {
			t.Fatalf("the pack does not state its gaps: %s", gaps)
		}
		if first["coverage"].(map[string]any)["manifest_version"] != 2 {
			t.Fatalf("the pack does not cite the manifest version: %v", first["coverage"])
		}

		// The source comes back and is read past the end of the period plus its horizon.
		h.idp.Fail(false)
		h.clock.Advance(30 * time.Second)
		h.settle()
		later := ask(periodEnd, h.clock.Now())
		if later["provisional"] != false || behind(later) != "" {
			t.Fatalf("after the source caught up: provisional=%v behind=%q", later["provisional"], behind(later))
		}
		// The first answer, asked again as of when it was made, is unchanged.
		again := ask(periodEnd, asked)
		a, _ := contract.Canonicalize(first)
		b, _ := contract.Canonicalize(again)
		if string(a) != string(b) {
			t.Fatalf("the same question as of the same time gave a different answer:\n%s\n%s", a, b)
		}
		// A period that has not ended is never final.
		if future := ask(h.clock.Now().Add(time.Hour), h.clock.Now()); future["provisional"] != true {
			t.Fatal("a pack for a period that has not ended is final")
		}
		// A silence finding open at the time is in the pack.
		h.idp.Fail(true)
		h.clock.Advance(5 * time.Minute)
		h.settle()
		if f := fmt.Sprint(ask(periodEnd, h.clock.Now())["findings"]); !strings.Contains(f, "silent_source") || !strings.Contains(f, "not_heard_from") {
			t.Fatalf("the open silence finding is not in the pack: %s", f)
		}
		if f := fmt.Sprint(ask(periodEnd, asked)["findings"]); strings.Contains(f, "silent_source") {
			t.Fatal("a finding raised later is in a pack as of earlier")
		}

		// Signed, stored, and checked.
		body := map[string]any{"question": "attestation", "as_of": contract.FormatTime(asked), "answer": first}
		doc, raw, err := evidencepack.Seal(ctx, h.env.Signer, h.env.Evidence, h.env.Tenant.ID, body)
		if err != nil {
			t.Fatal(err)
		}
		id := doc["pack_id"].(string)
		if _, again, err := evidencepack.Seal(ctx, h.env.Signer, h.env.Evidence, h.env.Tenant.ID, body); err != nil || string(again) != string(raw) {
			t.Fatalf("making the same pack twice: %v", err)
		}
		stored, err := evidencepack.Load(ctx, h.env.Evidence, h.env.Tenant.ID, id)
		if err != nil || string(stored) != string(raw) {
			t.Fatalf("the stored pack differs: %v", err)
		}
		key := func(string, string) (ed25519.PublicKey, error) { return h.env.Signer.PublicKey(ctx, h.env.Tenant.ID) }
		checked, err := evidencepack.Verify(raw, key)
		if err != nil || checked.ID != id || checked.Tenant != h.env.Tenant.ID || checked.Question != "attestation" {
			t.Fatalf("verify: %+v %v", checked, err)
		}
		tampered := strings.Replace(string(raw), `"provisional":true`, `"provisional":false`, 1)
		if tampered == string(raw) {
			t.Fatal("the pack does not carry its provisional mark")
		}
		if _, err := evidencepack.Verify([]byte(tampered), key); err == nil || !strings.Contains(err.Error(), "changed after it was made") {
			t.Fatalf("a changed pack verified: %v", err)
		}
		other := h.env.AddTenant(t, "other")
		wrong := func(string, string) (ed25519.PublicKey, error) { return h.env.Signer.PublicKey(ctx, other.ID) }
		if _, err := evidencepack.Verify(raw, wrong); err == nil {
			t.Fatal("a pack verified with another tenant's key")
		}
		if _, err := evidencepack.Verify([]byte("{}"), key); err == nil {
			t.Fatal("an empty document verified")
		}
		// The evidence log still verifies with packs stored beside it.
		if r := h.env.Verify(t); !r.OK() {
			t.Fatalf("verification: %v", r.Problems)
		}
		// Bad periods.
		for _, p := range []map[string]string{
			{}, {"from": "x", "to": "y"}, {"from": contract.FormatTime(asked), "to": contract.FormatTime(start)},
			{"from": contract.FormatTime(start), "to": contract.FormatTime(asked), "extra": "1"},
		} {
			h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
				if _, err := (platform.Attestation{}).Answer(ctx, view.NewGraph(tx, h.env.Tenant.ID), p, asked); err == nil {
					t.Errorf("an attestation with %v was answered", p)
				}
				return nil
			})
		}
	})
}

// A chain that reaches into a system the manifest has no source for holds a
// gap node with one of the four reasons, and a late event changes today's
// chain while leaving the earlier as-of answer as it was.
func TestGapNodesAndLateEvents(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-1", 1, false)
		h.env.Send(t, h.gw, run.All())
		h.settle()
		call := testkit.ID(run.Calls[0])
		query := func(asOf time.Time) map[string]any {
			var out map[string]any
			h.tx(func(tx *db.Tx) (err error) {
				out, err = chain.Query(ctx, tx, h.env.Tenant.ID, call, asOf)
				return err
			})
			return out
		}
		gaps := func(c map[string]any) []map[string]any {
			var out []map[string]any
			for _, n := range c["nodes"].([]any) {
				if m := n.(map[string]any); m["gap"] == true {
					out = append(out, m)
				}
			}
			return out
		}
		// With no manifest there is nothing to draw a gap from.
		none := query(h.clock.Now())
		if len(gaps(none)) != 0 || none["manifest_version"] != 0 {
			t.Fatalf("with no manifest: %v", gaps(none))
		}
		beforeManifest := h.clock.Now()
		h.clock.Advance(time.Minute)

		// A manifest that does not list the system the tool call went to.
		h.declare(coverage.Source{SourceID: "agent-runtime", Arrives: coverage.ArrivesSDK})
		c := query(h.clock.Now())
		g := gaps(c)
		if len(g) != 1 || g[0]["system"] != "salesforce" || g[0]["reason"] != "not_enabled" || g[0]["declared"] != false ||
			g[0][contract.FieldSourceClass] != "absent" || g[0]["manifest_version"] != 1 {
			t.Fatalf("gap for a system the manifest does not list: %v", g)
		}
		var gapEdge map[string]any
		for _, e := range c["edges"].([]any) {
			if m := e.(map[string]any); m["to"] == "gap:salesforce" {
				gapEdge = m
			}
		}
		if gapEdge == nil || gapEdge["from"] != call || gapEdge["method"] != "coverage-manifest" {
			t.Fatalf("the gap is not joined to the tool call: %v", gapEdge)
		}
		// The gap does not weaken or strengthen the chain's confidence.
		if c["weakest_link"].(map[string]any)["confidence"] != float64(1) {
			t.Fatalf("weakest link: %v", c["weakest_link"])
		}
		h.clock.Advance(time.Minute)

		// Each of the four reasons, as declared.
		for _, reason := range coverage.GapReasons {
			h.declare(coverage.Source{SourceID: "salesforce", Arrives: coverage.ArrivesNone, GapReason: reason})
			if g := gaps(query(h.clock.Now())); len(g) != 1 || g[0]["reason"] != reason || g[0]["declared"] != true {
				t.Fatalf("declared gap %s: %v", reason, g)
			}
			h.clock.Advance(time.Minute)
		}
		// A source that reports on the system closes the gap.
		h.tx(func(tx *db.Tx) error {
			_, err := coverage.Remove(ctx, tx, h.env.Tenant.ID, "salesforce", "tester", "connector enabled", h.clock.Now())
			return err
		})
		h.declare(coverage.Source{SourceID: "tool-gateway", Arrives: coverage.ArrivesSDK, Systems: []string{"salesforce"}})
		if g := gaps(query(h.clock.Now())); len(g) != 0 {
			t.Fatalf("a covered system still shows a gap: %v", g)
		}
		// An old answer cites the manifest that was in force then.
		if old := query(beforeManifest); len(gaps(old)) != 0 || old["manifest_version"] != 0 {
			t.Fatal("an answer as of before the manifest shows a gap from a later version")
		}

		// The answer is provisional until every source's horizon has passed.
		h.clock.Advance(time.Hour)
		h.settle()
		if final := query(h.clock.Now()); final["provisional"] != false || len(final["behind"].([]any)) != 0 {
			t.Fatalf("an hour on, the chain is still provisional: %v", final["behind"])
		}
		yesterday := h.clock.Now()
		was, _ := contract.Canonicalize(query(yesterday))
		h.clock.Advance(time.Minute)

		// A late event: the tool's result arrives, dated an hour ago.
		late := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-1", 1, false).Results[0]
		late[contract.FieldExtension].(map[string]any)["call_id"] = run.Calls[0][contract.FieldExtension].(map[string]any)["call_id"]
		late[contract.FieldEventTime] = contract.FormatTime(h.clock.Now().Add(-time.Hour))
		h.env.Send(t, h.gw, []map[string]any{late})
		h.settle()
		today := query(h.clock.Now())
		if len(today["nodes"].([]any)) != len(query(yesterday)["nodes"].([]any))+1 {
			t.Fatal("the late event did not join today's chain")
		}
		still, _ := contract.Canonicalize(query(yesterday))
		if string(was) != string(still) {
			t.Fatalf("the late event changed the answer as of before it arrived:\n%s\n%s", was, still)
		}
		// The source has now been seen to deliver an hour late, so its
		// horizon is at least that long.
		s := state(h.report(h.clock.Now()), "tool-gateway")
		if s.DelayP95 < 3000 || s.Horizon < 3000 {
			t.Fatalf("the measured delay did not raise the horizon: %+v", s)
		}
	})
}

// With no volume declared, a source is held to its own baseline: its
// average over the day before.
func TestVolumeIsBaselined(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	coverage.Config.VolumeWindow, coverage.Config.SilentAfter = time.Hour, 6*time.Hour
	h.declare(coverage.Source{SourceID: "svc", Arrives: coverage.ArrivesSDK})
	seq := 0
	send := func(heartbeat bool) {
		seq++
		ev := testkit.Views(t, h.env.Tenant.ID, "svc-1", seq)[0]
		if heartbeat {
			ev = testkit.Heartbeat(t, h.env.Tenant.ID, "svc-1", seq, "running", map[string]any{})
		}
		ev[contract.FieldSourceID] = "svc"
		h.env.Send(t, h.gw, []map[string]any{ev})
	}
	// Forty events an hour for twenty-seven hours.
	for hour := 0; hour < 27; hour++ {
		h.clock.Advance(time.Hour)
		for i := 0; i < 40; i++ {
			send(false)
		}
		h.settle()
		if n := len(h.silence(false)); n != 0 {
			t.Fatalf("hour %d: %d findings while the service is sending as usual", hour, n)
		}
	}
	s := state(h.report(h.clock.Now()), "svc")
	if !s.Baselined || s.ExpectedPerHour < 35 || s.ExpectedPerHour > 45 {
		t.Fatalf("baseline: %+v", s)
	}
	// Then two hours of heartbeats and nothing else.
	for i := 0; i < 2; i++ {
		send(true)
		h.clock.Advance(time.Hour)
		send(true)
		h.settle()
	}
	open := h.silence(true)
	if len(open) != 1 || open[0].Body["reason"] != "below_expected_volume" {
		t.Fatalf("a service far below its own baseline: %+v", open)
	}
}
