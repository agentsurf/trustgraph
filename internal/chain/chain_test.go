package chain_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/agent"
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
}

func newHarness(t *testing.T, d *db.DB) *harness {
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	return &harness{t: t, env: env, clock: clock, gw: env.Ingest(t, clock), sealer: env.Sealer(clock)}
}

// send posts events, seals them and brings the index and edges up to date.
func (h *harness) send(events ...map[string]any) {
	h.t.Helper()
	h.env.Send(h.t, h.gw, events)
	h.env.Seal(h.t, h.sealer, h.clock)
	h.env.Index(h.t)
}

func (h *harness) chain(id string, asOf time.Time) map[string]any {
	h.t.Helper()
	var out map[string]any
	err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) (err error) {
		out, err = chain.Query(ctx, tx, h.env.Tenant.ID, id, asOf)
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func classes(c map[string]any) []string {
	var out []string
	for _, n := range c["nodes"].([]any) {
		out = append(out, n.(map[string]any)["class"].(string))
	}
	sort.Strings(out)
	return out
}

// edgeSet renders edges as "fromClass type toClass" for comparison.
func edgeSet(c map[string]any) []string {
	byID := map[string]string{}
	for _, n := range c["nodes"].([]any) {
		m := n.(map[string]any)
		byID[m["id"].(string)] = m["class"].(string)
	}
	var out []string
	for _, e := range c["edges"].([]any) {
		m := e.(map[string]any)
		out = append(out, byID[m["from"].(string)]+" "+m["type"].(string)+" "+byID[m["to"].(string)])
	}
	sort.Strings(out)
	return out
}

var fullChain = []string{
	"agent.run.start acted-as agent.identity.registered",
	"agent.run.start authorised-by approval.granted",
	"agent.run.start caused agent.run.end",
	"agent.run.start caused agent.tool.call",
	"agent.tool.call authorised-by policy.decision",
	"agent.tool.call caused agent.tool.result",
}

func TestFirstChain(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-1", 1, false)
		h.send(run.All()...)
		now := h.clock.Now()

		// From any event in the chain, the same chain.
		var first string
		for _, start := range []map[string]any{run.Calls[0], run.Results[0], run.Approved, run.End} {
			c := h.chain(testkit.ID(start), now)
			if got := edgeSet(c); fmt.Sprint(got) != fmt.Sprint(fullChain) {
				t.Fatalf("from %s:\n got %v\nwant %v", start["class"], got, fullChain)
			}
			if len(c["nodes"].([]any)) != 7 {
				t.Fatalf("%d nodes", len(c["nodes"].([]any)))
			}
			body, _ := contract.Canonicalize(map[string]any{"nodes": c["nodes"], "edges": c["edges"]})
			if first == "" {
				first = string(body)
			} else if string(body) != first {
				t.Fatalf("the chain differs when asked from %s", start["class"])
			}
		}
		c := h.chain(testkit.ID(run.Calls[0]), now)
		// Every edge is a claim that says how it was made and how sure it is.
		for _, e := range c["edges"].([]any) {
			m := e.(map[string]any)
			ev, _ := m["evidence"].(map[string]any)
			if m["method"] != pack.MethodPropagatedID || m["confidence"] != float64(1) || ev["key"] == nil || ev["value"] == nil ||
				m["asserted_by"] != "agent/propagated-id@1" || !contract.IsTimestamp(m["asserted_at"].(string)) || !strings.HasPrefix(m["id"].(string), "edg_") {
				t.Fatalf("edge %v", m)
			}
		}
		// Every node shows its source class.
		for _, n := range c["nodes"].([]any) {
			if n.(map[string]any)[contract.FieldSourceClass] != "observed" {
				t.Fatalf("node %v", n)
			}
		}
		weakest := c["weakest_link"].(map[string]any)
		if weakest["confidence"] != float64(1) || weakest["method"] != pack.MethodPropagatedID {
			t.Fatalf("%v", weakest)
		}
		// A watermark per source in the chain.
		marks := c["watermarks"].([]any)
		if len(marks) != 2 || marks[0].(map[string]any)["source_id"] != "agent-runtime" || marks[1].(map[string]any)["source_id"] != "tool-gateway" {
			t.Fatalf("%v", marks)
		}
		// The request id passed into the integration call is what joins the
		// call to its result: it survived the hop.
		call := run.Calls[0][contract.FieldExtension].(map[string]any)["call_id"]
		result := run.Results[0][contract.FieldExtension].(map[string]any)["call_id"]
		chainOnResult := run.Results[0][contract.FieldCorrelation].(map[string]any)[contract.CorrChainID]
		if call != result || chainOnResult != run.Start[contract.FieldCorrelation].(map[string]any)[contract.CorrChainID] {
			t.Fatal("the ids did not survive the hop to the gateway")
		}

		// An event that is in no chain is a chain of one. An unknown id is empty.
		lone := testkit.Views(t, h.env.Tenant.ID, "pod-1", 1)
		h.send(lone...)
		if c := h.chain(testkit.ID(lone[0]), h.clock.Now()); len(c["nodes"].([]any)) != 1 || len(c["edges"].([]any)) != 0 || c["weakest_link"] != nil {
			t.Fatalf("%v", c)
		}
		if c := h.chain("0199be00-0000-7000-8000-000000000000", h.clock.Now()); len(c["nodes"].([]any)) != 0 {
			t.Fatalf("%v", c)
		}
	})
}

// A run with two tool calls is a graph with two branches, not one line.
func TestTwoBranches(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-2", 2, false)
	h.send(run.All()...)
	c := h.chain(testkit.ID(run.Start), h.clock.Now())
	got := edgeSet(c)
	count := func(s string) (n int) {
		for _, e := range got {
			if e == s {
				n++
			}
		}
		return
	}
	if count("agent.run.start caused agent.tool.call") != 2 || count("agent.tool.call caused agent.tool.result") != 2 ||
		count("agent.tool.call authorised-by policy.decision") != 2 || len(c["nodes"].([]any)) != 10 {
		t.Fatalf("%v", got)
	}
	// Each result hangs off its own call.
	for i := range run.Calls {
		found := false
		for _, e := range c["edges"].([]any) {
			m := e.(map[string]any)
			found = found || (m["from"] == testkit.ID(run.Calls[i]) && m["to"] == testkit.ID(run.Results[i]))
		}
		if !found {
			t.Fatalf("result %d is not linked to its own call", i)
		}
	}
}

// A denied call: the chain ends at the denial.
func TestDeniedCall(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-3", 1, true)
	h.send(run.All()...)
	c := h.chain(testkit.ID(run.Calls[0]), h.clock.Now())
	for _, class := range classes(c) {
		if class == "agent.tool.result" {
			t.Fatal("a denied call has a result")
		}
	}
	if !strings.Contains(fmt.Sprint(edgeSet(c)), "agent.tool.call authorised-by policy.decision") {
		t.Fatalf("%v", edgeSet(c))
	}
	for _, n := range c["nodes"].([]any) {
		m := n.(map[string]any)
		if m["class"] == "policy.decision" && m[contract.FieldOutcome] != "denied" {
			t.Fatalf("%v", m)
		}
	}
}

// The chain is as-of: asked about an earlier time, it is the chain as it
// stood then, and that answer does not change when more arrives.
func TestAsOf(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		before := h.clock.Now()
		run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-4", 1, false)

		// The approval, the run and the call arrive first.
		h.send(run.Identity, run.Approved, run.Start, run.Decisions[0], run.Calls[0])
		mid := h.clock.Now()
		early := h.chain(testkit.ID(run.Calls[0]), mid)
		if len(early["nodes"].([]any)) != 5 {
			t.Fatalf("%v", classes(early))
		}
		earlyBody, _ := contract.Canonicalize(early)

		// The result and the end arrive an hour later.
		h.clock.Advance(time.Hour)
		h.send(run.Results[0], run.End)
		late := h.chain(testkit.ID(run.Calls[0]), h.clock.Now())
		if fmt.Sprint(edgeSet(late)) != fmt.Sprint(fullChain) {
			t.Fatalf("%v", edgeSet(late))
		}
		// Today's chain changed; the chain as of then did not.
		again, _ := contract.Canonicalize(h.chain(testkit.ID(run.Calls[0]), mid))
		if string(again) != string(earlyBody) {
			t.Fatalf("the as-of answer changed when later events arrived\n was %s\n now %s", earlyBody, again)
		}
		// An edge is asserted when its later end arrived, not before.
		for _, e := range late["edges"].([]any) {
			m := e.(map[string]any)
			if m["to"] == testkit.ID(run.Results[0]) && m["asserted_at"].(string) <= contract.FormatSortable(mid) {
				t.Fatalf("the edge to a late event is dated before it arrived: %v", m)
			}
		}
		// Asked from an event that had not arrived yet, or about a time
		// before the run existed: empty, not an error.
		for name, c := range map[string]map[string]any{
			"result as of before it arrived": h.chain(testkit.ID(run.Results[0]), mid),
			"call as of before the run":      h.chain(testkit.ID(run.Calls[0]), before),
		} {
			if len(c["nodes"].([]any)) != 0 || len(c["edges"].([]any)) != 0 {
				t.Fatalf("%s: %v", name, c)
			}
		}
	})
}

// Whichever end of a link arrives last, the link is made.
func TestArrivalOrderDoesNotMatter(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-5", 1, false)
	all := run.All()
	// Effects first, causes last, one checkpoint each.
	for i := len(all) - 1; i >= 0; i-- {
		h.send(all[i])
	}
	c := h.chain(testkit.ID(run.Calls[0]), h.clock.Now())
	if fmt.Sprint(edgeSet(c)) != fmt.Sprint(fullChain) {
		t.Fatalf("%v", edgeSet(c))
	}
}

// Rebuilding the index and the edges from the evidence log returns a
// byte-identical chain. This is a permanent test.
func TestRebuildGivesAnIdenticalChain(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		one := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-6", 2, false)
		two := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper-2", "run-7", 1, true)
		h.send(one.All()...)
		h.clock.Advance(time.Minute)
		mid := h.clock.Now()
		h.send(two.All()...)
		now := h.clock.Now()

		ask := func() []string {
			var out []string
			for _, q := range []struct {
				id string
				at time.Time
			}{{testkit.ID(one.Calls[1]), now}, {testkit.ID(two.Calls[0]), now}, {testkit.ID(one.Start), mid}, {testkit.ID(two.Start), mid}} {
				body, err := contract.Canonicalize(h.chain(q.id, q.at))
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, string(body))
			}
			return out
		}
		before := ask()
		var edges int
		d.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
			return tx.QueryRow(ctx, `select count(*) from edges where tenant_id = ?`, h.env.Tenant.ID).Scan(&edges)
		})
		if edges != 14 {
			t.Fatalf("%d edges", edges)
		}
		// Linking again adds nothing: an edge has one identity.
		if n, err := (&view.Linker{DB: d, Log: testkit.Log()}).LinkTenant(ctx, h.env.Tenant.ID); err != nil || n != 0 {
			t.Fatalf("relinking added %d edges: %v", n, err)
		}
		if _, err := h.env.Indexer().Rebuild(ctx, h.env.Tenant.ID); err != nil {
			t.Fatal(err)
		}
		after := ask()
		for i := range before {
			if before[i] != after[i] {
				t.Fatalf("chain %d differs after a rebuild\n was %s\n now %s", i, before[i], after[i])
			}
		}
		if !strings.Contains(before[0], "edg_") || strings.Contains(before[3], "edg_") {
			t.Fatal("the comparison is not over what it should be")
		}
	})
}

// A superseded edge leaves the chain from the moment it is superseded, and
// stays in the chain as it stood before.
func TestSupersededEdge(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-8", 1, false)
	h.send(run.All()...)
	before := h.clock.Now()
	c := h.chain(testkit.ID(run.Calls[0]), before)
	var target map[string]any
	for _, e := range c["edges"].([]any) {
		if m := e.(map[string]any); m["to"] == testkit.ID(run.Results[0]) {
			target = m
		}
	}
	h.clock.Advance(time.Minute)
	at := contract.FormatSortable(h.clock.Now())
	err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
		// A correction: the result belongs to another call. The new edge
		// points away from this chain and supersedes the old one.
		_, err := tx.Exec(ctx, `insert into edges (id, tenant_id, from_event, to_event, type, method, confidence, evidence, asserted_at, asserted_by, supersedes, supersede_reason)
			values (?, ?, ?, ?, 'caused', 'native-reference', 1, '{}', ?, 'test', ?, 'a later record proved a different parent')`,
			"edg_correction", h.env.Tenant.ID, "some-other-call", testkit.ID(run.Results[0]), at, target["id"])
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(time.Minute)
	now := h.chain(testkit.ID(run.Calls[0]), h.clock.Now())
	for _, e := range now["edges"].([]any) {
		if e.(map[string]any)["id"] == target["id"] {
			t.Fatal("a superseded edge is still in today's chain")
		}
	}
	for _, class := range classes(now) {
		if class == "agent.tool.result" {
			t.Fatal("the result is still in the chain it was moved out of")
		}
	}
	then := h.chain(testkit.ID(run.Calls[0]), before)
	if fmt.Sprint(edgeSet(then)) != fmt.Sprint(fullChain) {
		t.Fatalf("the chain as it stood before the correction changed: %v", edgeSet(then))
	}
}

// The incident question: from an effect back to the human who authorised
// it, and every other chain with the same signature.
func TestIncidentQuestion(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	first := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-a", 1, false)
	h.send(first.All()...)
	mid := h.clock.Now()
	h.clock.Advance(time.Minute)
	second := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-b", 1, false)
	other := testkit.NewAgentRun(t, h.env.Tenant.ID, "another-agent", "run-c", 1, false)
	// The same agent is registered once; the second run reuses the identity.
	h.send(second.All()[1:]...)
	h.send(other.All()...)

	q := agent.Incident{}
	if q.Name() != "incident" || q.Consequence().Kind != "investigation" || q.Consequence().Description == "" {
		t.Fatal("a question ships with a consequence")
	}
	ask := func(event string, asOf time.Time) map[string]any {
		t.Helper()
		var out map[string]any
		err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) (err error) {
			out, err = q.Answer(ctx, graph{Reader: view.NewReader(tx, h.env.Tenant.ID), tx: tx, tenant: h.env.Tenant.ID}, map[string]string{"event": event}, asOf)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a := ask(testkit.ID(first.Results[0]), h.clock.Now())
	humans := a["authorising_humans"].([]any)
	if len(humans) != 1 || humans[0].(map[string]any)["principal"].(map[string]any)["id"] != "alice@example.test" || humans[0].(map[string]any)["class"] != "approval.granted" {
		t.Fatalf("%v", humans)
	}
	var path []string
	for _, p := range a["path_to_authority"].([]any) {
		path = append(path, p.(map[string]any)["class"].(string))
	}
	if fmt.Sprint(path) != "[agent.tool.result agent.tool.call agent.run.start approval.granted]" {
		t.Fatalf("path %v", path)
	}
	if a["signature"] != "crm-helper|crm.update|salesforce" {
		t.Fatalf("%v", a["signature"])
	}
	same := a["same_signature"].([]any)
	if len(same) != 1 || same[0].(map[string]any)["run_id"] != "run-b" || same[0].(map[string]any)["event"] != testkit.ID(second.Calls[0]) {
		t.Fatalf("same signature: %v", same)
	}
	// As of before the second run, there was no other.
	if early := ask(testkit.ID(first.Results[0]), mid); len(early["same_signature"].([]any)) != 0 {
		t.Fatalf("%v", early["same_signature"])
	}
	// From an unknown event: an empty answer, not an error.
	if none := ask("0199be00-0000-7000-8000-000000000000", h.clock.Now()); len(none["authorising_humans"].([]any)) != 0 || len(none["path_to_authority"].([]any)) != 0 {
		t.Fatalf("%v", none)
	}
	err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
		_, err := q.Answer(ctx, graph{Reader: view.NewReader(tx, h.env.Tenant.ID), tx: tx, tenant: h.env.Tenant.ID}, map[string]string{}, h.clock.Now())
		return err
	})
	if err == nil {
		t.Fatal("the incident question answered with no event to start from")
	}
}

type graph struct {
	pack.Reader
	tx     *db.Tx
	tenant string
}

func (g graph) Chain(ctx context.Context, id string, asOf time.Time) (map[string]any, error) {
	return chain.Query(ctx, g.tx, g.tenant, id, asOf)
}

func (g graph) Owned(ctx context.Context, system string, asOf time.Time) ([]pack.Owned, error) {
	at := contract.FormatSortable(asOf)
	return identity.Owned(ctx, g.tx, g.tenant, system, at, at)
}

// One tenant's chain never reaches another tenant's events.
func TestChainsStayInsideATenant(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-9", 1, false)
	h.send(run.All()...)
	other := h.env.AddTenant(t, "beta")
	var c map[string]any
	h.env.DB.TenantTx(ctx, other.ID, func(tx *db.Tx) (err error) {
		c, err = chain.Query(ctx, tx, other.ID, testkit.ID(run.Calls[0]), h.clock.Now())
		return err
	})
	if len(c["nodes"].([]any)) != 0 {
		t.Fatalf("another tenant sees %v", classes(c))
	}
}
