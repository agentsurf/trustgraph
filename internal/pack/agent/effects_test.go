package agent_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/agent"
	"github.com/agentsurf/trustgraph/internal/pack/iam"
	"github.com/agentsurf/trustgraph/internal/pack/platform"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/internal/view"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

var ctx = context.Background()

type harness struct {
	t      *testing.T
	env    *testkit.Env
	clock  *testkit.Clock
	gw     *ingest.Server
	sealer *seal.Sealer
	seq    int
}

func newHarness(t *testing.T, d *db.DB) *harness {
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	return &harness{t: t, env: env, clock: clock, gw: env.Ingest(t, clock), sealer: env.Sealer(clock)}
}

func (h *harness) send(events ...map[string]any) {
	h.t.Helper()
	h.env.Send(h.t, h.gw, events)
	h.env.Seal(h.t, h.sealer, h.clock)
	h.env.Index(h.t)
}

// run sends one run by an agent with one tool call and returns the call.
func (h *harness) run(agentID string) map[string]any {
	h.t.Helper()
	h.seq++
	r := testkit.NewAgentRun(h.t, h.env.Tenant.ID, agentID, fmt.Sprintf("run-%d", h.seq), 1, false)
	events := r.All()
	if h.seq > 1 {
		events = events[1:] // the agent is registered once
	}
	h.send(events...)
	return r.Calls[0]
}

func ext(ev map[string]any, name string) string {
	s, _ := ev[contract.FieldExtension].(map[string]any)[name].(string)
	return s
}

// effect builds a change in the system of record, as the vendor's log has it.
func (h *harness) effect(change, actor string, more ...string) map[string]any {
	h.t.Helper()
	p := audit.RecordEffectParams{
		Core:   audit.Core{Principal: []audit.Principal{{Kind: "service", ID: actor}}, Outcome: "succeeded", Resource: "account/42"},
		System: "salesforce", Record: "account/42", Operation: "updated", ChangeID: change, Actor: actor,
	}
	for i := 0; i+1 < len(more); i += 2 {
		v := more[i+1]
		switch more[i] {
		case "request_id":
			p.RequestID = &v
		case "fingerprint":
			p.Fingerprint = &v
		}
	}
	d, err := audit.RecordEffect(p)
	if err != nil {
		h.t.Fatal(err)
	}
	h.seq++
	ev := testkit.Stamp(h.t, d, h.env.Tenant.ID, "vendor-1", h.seq)
	ev[contract.FieldSourceID] = "vendor"
	return ev
}

func (h *harness) chain(id string, asOf time.Time) map[string]any {
	h.t.Helper()
	var out map[string]any
	if err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) (err error) {
		out, err = chain.Query(ctx, tx, h.env.Tenant.ID, id, asOf)
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// parent returns the edge into an event that a chain holds from the effects linker.
func parent(t *testing.T, c map[string]any, id string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, e := range c["edges"].([]any) {
		m := e.(map[string]any)
		if m["to"] == id && strings.HasPrefix(m["asserted_by"].(string), "agent/") && m["type"] == pack.Caused {
			if found != nil {
				t.Fatalf("event %s has two live parents: %v and %v", id, found, m)
			}
			found = m
		}
	}
	if found == nil {
		t.Fatalf("event %s has no parent in the chain", id)
	}
	return found
}

func (h *harness) findings(kind string) []completeness.Finding {
	h.t.Helper()
	var out []completeness.Finding
	h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
		all, err := completeness.Findings(ctx, tx, h.env.Tenant.ID, false)
		for _, f := range all {
			if f.Kind == kind {
				out = append(out, f)
			}
		}
		return err
	})
	return out
}

func (h *harness) edges() string {
	h.t.Helper()
	var b strings.Builder
	h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select id, from_event, to_event, method, confidence, asserted_at, coalesce(supersedes, ''), coalesce(supersede_reason, '') from edges where tenant_id = ? order by id`, h.env.Tenant.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, from, to, method, at, sup, reason string
			var conf float64
			if err := rows.Scan(&id, &from, &to, &method, &conf, &at, &sup, &reason); err != nil {
				return err
			}
			fmt.Fprintf(&b, "%s|%s|%s|%s|%v|%s|%s|%s\n", id, from, to, method, conf, at, sup, reason)
		}
		return rows.Err()
	})
	return b.String()
}

// The join ladder: the request id is exact; a fingerprint and actor-and-time
// are inferred, and each is less sure the more tool calls it could be.
func TestEffectJoinLadder(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		first := h.run("crm-helper")

		// The system kept the request id: exact.
		exact := h.effect("chg-1", "crm-helper", "request_id", ext(first, "call_id"))
		h.send(exact)
		c := h.chain(testkit.ID(exact), h.clock.Now())
		e := parent(t, c, testkit.ID(exact))
		if e["method"] != pack.MethodNativeReference || e["confidence"] != float64(1) || e["from"] != testkit.ID(first) {
			t.Fatalf("exact link: %v", e)
		}
		// The chain reaches the effect and runs back to the approval: all five kinds of node.
		classes := map[string]bool{}
		for _, n := range c["nodes"].([]any) {
			classes[n.(map[string]any)[contract.FieldClass].(string)] = true
		}
		for _, want := range []string{"approval.granted", "agent.identity.registered", "agent.run.start", "agent.tool.call", "record.effect"} {
			if !classes[want] {
				t.Fatalf("the chain from the effect lacks %s: %v", want, classes)
			}
		}
		if c["weakest_link"].(map[string]any)["confidence"] != float64(1) {
			t.Fatalf("weakest link of an exact chain: %v", c["weakest_link"])
		}

		// The system kept nothing but who and when. One tool call it could be... and the first.
		quiet := h.effect("chg-2", "crm-helper")
		h.send(quiet)
		c = h.chain(testkit.ID(quiet), h.clock.Now())
		e = parent(t, c, testkit.ID(quiet))
		if e["method"] != pack.MethodActorTime || e["confidence"] != agent.ActorTimeConfidence || e["evidence"].(map[string]any)["candidates"] != float64(1) {
			t.Fatalf("actor-time link with one candidate: %v", e)
		}
		// The chain is as sure as its least sure link, and no surer.
		w := c["weakest_link"].(map[string]any)
		if w["edge"] != e["id"] || w["confidence"] != agent.ActorTimeConfidence || w["method"] != pack.MethodActorTime {
			t.Fatalf("weakest link %v, want the inferred edge %v", w, e["id"])
		}

		// Five more tool calls by the same agent on the same system: the next
		// silent effect could be any of six.
		for i := 0; i < 5; i++ {
			h.run("crm-helper")
		}
		h.run("another-agent") // not a candidate: a different actor
		crowded := h.effect("chg-3", "crm-helper")
		h.send(crowded)
		e6 := parent(t, h.chain(testkit.ID(crowded), h.clock.Now()), testkit.ID(crowded))
		if e6["method"] != pack.MethodActorTime || e6["confidence"] != agent.ActorTimeConfidence/6 || e6["evidence"].(map[string]any)["candidates"] != float64(6) {
			t.Fatalf("actor-time link with six candidates: %v", e6)
		}
		if e6["confidence"].(float64) >= e["confidence"].(float64) {
			t.Fatal("confidence did not fall as the candidates rose")
		}

		// A fingerprint of what was changed beats who and when.
		call := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-fp", 1, false)
		call.Calls[0][contract.FieldExtension].(map[string]any)["fingerprint"] = "sha256:abc"
		h.send(call.All()[1:]...)
		printed := h.effect("chg-4", "crm-helper", "fingerprint", "sha256:abc")
		h.send(printed)
		e = parent(t, h.chain(testkit.ID(printed), h.clock.Now()), testkit.ID(printed))
		if e["method"] != pack.MethodFingerprint || e["confidence"] != agent.FingerprintConfidence || e["from"] != testkit.ID(call.Calls[0]) {
			t.Fatalf("fingerprint link: %v", e)
		}

		// A tool call long before the effect is not its cause by time alone.
		old := h.effect("chg-5", "night-agent")
		stale := testkit.NewAgentRun(t, h.env.Tenant.ID, "night-agent", "run-old", 1, false)
		for _, ev := range stale.All() {
			ev[contract.FieldEventTime] = contract.FormatTime(time.Now().Add(-agent.Window - time.Minute))
		}
		h.send(stale.All()...)
		h.send(old)
		for _, e := range h.chain(testkit.ID(old), h.clock.Now())["edges"].([]any) {
			if e.(map[string]any)["to"] == testkit.ID(old) {
				t.Fatalf("an effect was linked to a tool call outside the window: %v", e)
			}
		}
	})
}

// A late record that contradicts an inferred edge: a new edge supersedes the
// old one with a reason, a correction is raised, and the answer as of before
// is exactly what it was.
func TestLateContradictionSupersedes(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		real := h.run("crm-helper")
		guess := h.run("crm-helper") // the later call: actor-and-time will pick it
		effect := h.effect("chg-9", "crm-helper")
		h.send(effect)
		id := testkit.ID(effect)
		inferred := parent(t, h.chain(id, h.clock.Now()), id)
		if inferred["from"] != testkit.ID(guess) || inferred["confidence"] != agent.ActorTimeConfidence/2 {
			t.Fatalf("the inferred link: %v", inferred)
		}
		// Somebody reads the chain, and is shown the inferred link.
		query, err := audit.AuditQuery(audit.AuditQueryParams{
			Core:  audit.Core{Principal: []audit.Principal{{Kind: "human", ID: "auditor@example.test"}}, Outcome: "allowed", Resource: "events"},
			Query: "/v1/chains?event=" + id, Scope: map[string]any{},
		})
		if err != nil {
			t.Fatal(err)
		}
		h.seq++
		read := testkit.Stamp(t, query, h.env.Tenant.ID, "api-1", h.seq)
		h.send(read)
		before := h.clock.Now()
		was, _ := contract.Canonicalize(h.chain(id, before))
		h.clock.Advance(time.Hour)

		// The vendor's own trace of the change arrives late, with the request id.
		late := h.effect("chg-9", "crm-helper", "request_id", ext(real, "call_id"))
		h.send(late)
		now := parent(t, h.chain(id, h.clock.Now()), id)
		if now["from"] != testkit.ID(real) || now["method"] != pack.MethodNativeReference || now["confidence"] != float64(1) {
			t.Fatalf("after the vendor's record: %v", now)
		}
		all := h.edges()
		if !strings.Contains(all, inferred["id"].(string)+"|") || !strings.Contains(all, "|"+inferred["id"].(string)+"|the system's own record names request") {
			t.Fatalf("the old edge is gone, or the new one does not supersede it with a reason:\n%s", all)
		}
		// The answer as of before the record arrived is unchanged.
		still, _ := contract.Canonicalize(h.chain(id, before))
		if string(was) != string(still) {
			t.Fatalf("the earlier answer changed:\n%s\n%s", was, still)
		}
		// A correction, citing what it replaces.
		corrections := h.findings(view.KindCorrection)
		if len(corrections) != 1 || corrections[0].Subject != id || corrections[0].Body["superseded_edge"] != inferred["id"] ||
			corrections[0].Body["by_edge"] != now["id"] || corrections[0].Body["was"].(map[string]any)["from"] != testkit.ID(guess) ||
			corrections[0].Body["is"].(map[string]any)["from"] != testkit.ID(real) {
			t.Fatalf("corrections: %+v", corrections)
		}
		// It cites the read that was answered with the old edge.
		if cited := corrections[0].Body["reads_answered_with_the_old_edge"].([]any); len(cited) != 1 || cited[0] != testkit.ID(read) {
			t.Fatalf("the correction cites %v, want the read %s", cited, testkit.ID(read))
		}
		// A link nobody was shown is replaced without a correction: there is nobody to correct.
		h.run("quiet-agent")
		unread := h.effect("chg-11", "quiet-agent")
		h.send(unread)
		later := h.run("quiet-agent")
		h.send(h.effect("chg-11", "quiet-agent", "request_id", ext(later, "call_id")))
		if n := len(h.findings(view.KindCorrection)); n != 1 {
			t.Fatalf("%d corrections; replacing a link nobody read raises none", n)
		}

		// An inference the vendor later confirms is upgraded, and nobody is corrected.
		h.clock.Advance(time.Minute)
		only := h.run("solo-agent")
		confirmed := h.effect("chg-10", "solo-agent")
		h.send(confirmed)
		h.send(h.effect("chg-10", "solo-agent", "request_id", ext(only, "call_id")))
		up := parent(t, h.chain(testkit.ID(confirmed), h.clock.Now()), testkit.ID(confirmed))
		if up["method"] != pack.MethodNativeReference || up["from"] != testkit.ID(only) {
			t.Fatalf("a confirmed inference: %v", up)
		}
		if n := len(h.findings(view.KindCorrection)); n != 1 {
			t.Fatalf("%d corrections; confirming an inference changes no answer", n)
		}

		// Calibration: three cases settled by an exact join, one right and two wrong.
		var report map[string]any
		h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) (err error) {
			report, err = agent.Calibration{}.Answer(ctx, view.NewGraph(tx, h.env.Tenant.ID), nil, h.clock.Now())
			return err
		})
		var actorTime map[string]any
		for _, m := range report["methods"].([]any) {
			if m.(map[string]any)["method"] == pack.MethodActorTime {
				actorTime = m.(map[string]any)
			}
		}
		if actorTime["cases"] != 3 || actorTime["correct"] != 1 || actorTime["accuracy"] != 1.0/3 || len(report["methods"].([]any)) != 2 {
			t.Fatalf("calibration: %v", report)
		}
		if c := (agent.Calibration{}).Consequence(); c.Kind != "report" || c.Description == "" {
			t.Fatal("a question ships with a consequence")
		}

		// Rebuilt from the evidence, the edges are the same, and no second correction is raised.
		edgesWere := h.edges()
		if _, err := h.env.Indexer().Rebuild(ctx, h.env.Tenant.ID); err != nil {
			t.Fatal(err)
		}
		if got := h.edges(); got != edgesWere {
			t.Fatalf("edges changed on rebuild:\n%s\nwere:\n%s", got, edgesWere)
		}
		if n := len(h.findings(view.KindCorrection)); n != 1 {
			t.Fatalf("%d corrections after a rebuild, want 1", n)
		}
	})
}

// Edges and aliases are append-only: the database refuses an update or a
// delete on either. A rebuild is the one thing that may empty them.
func TestClaimsAreAppendOnly(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		h.run("crm-helper")
		count := func(table string) (n int) {
			h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
				return tx.QueryRow(ctx, `select count(*) from `+table+` where tenant_id = ?`, h.env.Tenant.ID).Scan(&n)
			})
			return
		}
		if count("edges") == 0 || count("aliases") == 0 {
			t.Fatal("the test needs edges and aliases to try to change")
		}
		for _, stmt := range []string{
			`update edges set confidence = 1 where tenant_id = ?`,
			`delete from edges where tenant_id = ?`,
			`update aliases set entity_id = 'ent_x' where tenant_id = ?`,
			`delete from aliases where tenant_id = ?`,
		} {
			edges, aliases := count("edges"), count("aliases")
			err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
				_, err := tx.Exec(ctx, stmt, h.env.Tenant.ID)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "append-only") {
				t.Fatalf("%s: %v", stmt, err)
			}
			if count("edges") != edges || count("aliases") != aliases {
				t.Fatalf("%s changed rows", stmt)
			}
		}
		// A rebuild still works, and leaves the guard in place.
		if _, err := h.env.Indexer().Rebuild(ctx, h.env.Tenant.ID); err != nil {
			t.Fatal(err)
		}
		if count("edges") == 0 {
			t.Fatal("the rebuild left no edges")
		}
		err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
			_, err := tx.Exec(ctx, `delete from edges where tenant_id = ?`, h.env.Tenant.ID)
			return err
		})
		if err == nil {
			t.Fatal("after a rebuild, edges could be deleted")
		}
	})
}

// Every question ships with a consequence, and one without is refused.
type noConsequence struct{ agent.Pack }

func (noConsequence) Name() string { return "broken" }
func (noConsequence) Questions() []pack.Question {
	return []pack.Question{bare{}}
}

type bare struct{ agent.Incident }

func (bare) Name() string                  { return "nobody-reads-this" }
func (bare) Consequence() pack.Consequence { return pack.Consequence{} }

func TestQuestionsNeedAConsequence(t *testing.T) {
	if err := pack.Register(noConsequence{}); err == nil || !strings.Contains(err.Error(), "has no consequence") {
		t.Fatalf("a question with no consequence was registered: %v", err)
	}
	if _, found := pack.FindQuestion("nobody-reads-this"); found {
		t.Fatal("the refused question can be asked")
	}
	names := map[string]bool{}
	for _, p := range pack.All() {
		for _, q := range p.Questions() {
			c := q.Consequence()
			if c.Description == "" || names[q.Name()] {
				t.Errorf("question %q: no consequence, or a duplicate name", q.Name())
			}
			names[q.Name()] = true
		}
	}
	for _, want := range []string{"incident", "orphans", "access-review", "attestation", "calibration", "denials", "drift", "standing-access", "attributable-coverage", "volume"} {
		if !names[want] {
			t.Errorf("question %q is not registered", want)
		}
	}
}

// Denials, drift and attributable coverage, each as of a time.
func TestDenialsDriftAndAttribution(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		ask := func(q pack.Question, params map[string]string) map[string]any {
			t.Helper()
			var out map[string]any
			if err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) (err error) {
				out, err = q.Answer(ctx, view.NewGraph(tx, h.env.Tenant.ID), params, time.Now().Add(time.Minute))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return out
		}
		// Twelve denied runs by one agent, one by another.
		for i := 0; i < 12; i++ {
			r := testkit.NewAgentRun(t, h.env.Tenant.ID, "noisy", fmt.Sprintf("d-%d", i), 1, true)
			h.env.Send(t, h.gw, r.All())
		}
		h.env.Send(t, h.gw, testkit.NewAgentRun(t, h.env.Tenant.ID, "calm", "d-calm", 1, true).All())
		h.send()
		den := ask(agent.Denials{}, nil)
		if den["alerts"] != 1 {
			t.Fatalf("denials: %v", den)
		}
		for _, a := range den["agents"].([]any) {
			row := a.(map[string]any)
			if (row["agent_id"] == "noisy") != (row["alert"] == true) || row["sampling_rate"] != 1 {
				t.Fatalf("denials row: %v", row)
			}
		}

		// Drift: an established agent uses a tool it never used; a new agent's first tool is not drift.
		old := testkit.NewAgentRun(t, h.env.Tenant.ID, "steady", "o-1", 1, false)
		for _, ev := range old.All() {
			ev[contract.FieldEventTime] = contract.FormatTime(time.Now().Add(-48 * time.Hour))
		}
		h.send(old.All()...)
		same := testkit.NewAgentRun(t, h.env.Tenant.ID, "steady", "o-2", 1, false)
		odd := testkit.NewAgentRun(t, h.env.Tenant.ID, "steady", "o-3", 1, false)
		odd.Calls[0][contract.FieldExtension].(map[string]any)["tool"] = "crm.export"
		fresh := testkit.NewAgentRun(t, h.env.Tenant.ID, "newcomer", "o-4", 1, false)
		fresh.Calls[0][contract.FieldExtension].(map[string]any)["tool"] = "crm.export"
		h.send(append(append(same.All()[1:], odd.All()[1:]...), fresh.All()...)...)
		drift := ask(agent.Drift{}, nil)
		list := drift["drift"].([]any)
		if len(list) != 1 || list[0].(map[string]any)["agent_id"] != "steady" || list[0].(map[string]any)["tool"] != "crm.export" {
			t.Fatalf("drift: %v", drift)
		}
		if _, err := (agent.Drift{}).Answer(ctx, nil, map[string]string{"window": "soon"}, time.Now()); err == nil {
			t.Fatal("a bad window was accepted")
		}

		// Attributable coverage: one effect traces to a human, one to nobody.
		call := h.run("crm-helper")
		h.send(h.effect("chg-a", "crm-helper", "request_id", ext(call, "call_id")), h.effect("chg-b", "unknown-integration-user"))
		att := ask(agent.Attributable{}, nil)
		if att["effects"] != 2 || att["attributable"] != 1 || att["share"] != 0.5 || len(att["unattributed"].([]any)) != 1 {
			t.Fatalf("attributable coverage: %v", att)
		}
		// A sampled class is counted from what was kept, and says so.
		metric, err := audit.SampleMetric(audit.SampleMetricParams{Core: audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "svc"}}, Outcome: "succeeded"}, Name: "latency_ms", Value: 3})
		if err != nil {
			t.Fatal(err)
		}
		h.seq++
		h.send(testkit.Stamp(t, metric, h.env.Tenant.ID, "metrics-1", h.seq))
		vol := ask(platform.Volume{}, nil)
		seen := map[string]map[string]any{}
		for _, f := range vol["figures"].([]any) {
			seen[f.(map[string]any)["class"].(string)] = f.(map[string]any)
		}
		if m := seen["sample.metric"]; m["sampling_rate"] != 0.1 || m["exact"] != false || m["estimated"] != float64(10) || m["counted"] != int64(1) {
			t.Fatalf("a sampled figure: %v", m)
		}
		if g := seen["record.effect"]; g["sampling_rate"] != float64(1) || g["exact"] != true || g["estimated"] != nil {
			t.Fatalf("an exact figure: %v", g)
		}
		// Every figure, in every answer, shows the rate it was sampled at.
		var check func(where string, v any, covered bool)
		check = func(where string, v any, covered bool) {
			switch x := v.(type) {
			case map[string]any:
				_, has := x["sampling_rate"]
				covered = covered || has
				for _, figure := range []string{"counted", "estimated", "share", "denied", "standing", "attributable", "effects"} {
					if _, is := x[figure]; is && !covered {
						t.Errorf("%s: the figure %q is shown without a sampling rate", where, figure)
					}
				}
				for k, child := range x {
					check(where+"."+k, child, covered)
				}
			case []any:
				for _, child := range x {
					check(where, child, covered)
				}
			}
		}
		for name, answer := range map[string]map[string]any{"volume": vol, "denials": den, "drift": drift, "attributable-coverage": att, "standing-access": ask(iam.Standing{}, nil)} {
			check(name, answer, false)
		}
		// The share never stands alone: the gaps are beside it, and the rate.
		if _, ok := att["declared_gaps"]; !ok || att["sampling_rate"] != 1 {
			t.Fatalf("the share is shown without its gaps or its rate: %v", att)
		}
	})
}
