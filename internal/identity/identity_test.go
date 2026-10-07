package identity_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/chain"
	"github.com/agentsurf/trustgraph/internal/completeness"
	"github.com/agentsurf/trustgraph/internal/connect"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/pack"
	"github.com/agentsurf/trustgraph/internal/pack/agent"
	"github.com/agentsurf/trustgraph/internal/pack/iam"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/internal/view"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

var ctx = context.Background()

type harness struct {
	t        *testing.T
	env      *testkit.Env
	clock    *testkit.Clock
	gw       *ingest.Server
	sealer   *seal.Sealer
	runner   *connect.Runner
	idp      *testkit.Feed
	registry *testkit.Feed
	seq      int
}

func newHarness(t *testing.T, d *db.DB) *harness {
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	h := &harness{t: t, env: env, clock: clock, gw: env.Ingest(t, clock), sealer: env.Sealer(clock), idp: testkit.NewFeed(t), registry: testkit.NewFeed(t)}
	h.runner = &connect.Runner{DB: d, Log: testkit.Log(), Recorder: &ingest.Local{Registry: testkit.Registry(t), Store: env.Evidence, Now: clock.Now}}
	for name, c := range map[string]connect.Config{
		"idp":      {Kind: "idp-audit", Settings: map[string]string{"url": h.idp.URL}},
		"registry": {Kind: "agent-registry", Settings: map[string]string{"url": h.registry.URL}},
	} {
		c.Tenant, c.Name = env.Tenant.ID, name
		if err := connect.Add(ctx, d, c); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// settle pulls both feeds, seals, indexes, resolves and links.
func (h *harness) settle() {
	h.t.Helper()
	h.runner.Pass(ctx)
	h.env.Seal(h.t, h.sealer, h.clock)
	h.env.Index(h.t)
	l := &view.Linker{DB: h.env.DB, Log: testkit.Log(), Now: h.clock.Now}
	if err := l.Watch(ctx, h.env.Tenant.ID); err != nil {
		h.t.Fatal(err)
	}
}

// run sends the start of a run by an agent, on a human's behalf, at a time.
func (h *harness) run(at time.Time, human, agentID, runID, credential string) string {
	h.t.Helper()
	p := audit.AgentRunStartParams{
		Core:  audit.Core{Principal: []audit.Principal{{Kind: "human", ID: human}, {Kind: "agent", ID: agentID}}, Outcome: "succeeded"},
		RunID: runID, AgentID: agentID,
	}
	if credential != "" {
		p.CredentialID = &credential
	}
	d, err := audit.AgentRunStart(p)
	if err != nil {
		h.t.Fatal(err)
	}
	h.seq++
	ev := testkit.Stamp(h.t, d, h.env.Tenant.ID, "agent-runtime-1", h.seq)
	ev[contract.FieldSourceID] = "agent-runtime"
	ev[contract.FieldEventTime] = contract.FormatTime(at)
	h.env.Send(h.t, h.gw, []map[string]any{ev})
	return testkit.ID(ev)
}

func (h *harness) tx(fn func(tx *db.Tx) error) {
	h.t.Helper()
	if err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, fn); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) chain(id string, asOf time.Time) map[string]any {
	h.t.Helper()
	var out map[string]any
	h.tx(func(tx *db.Tx) (err error) {
		out, err = chain.Query(ctx, tx, h.env.Tenant.ID, id, asOf)
		return err
	})
	return out
}

func (h *harness) entity(system, id string) string {
	return identity.EntityID(h.env.Tenant.ID, system, id)
}

func (h *harness) resolve(system, id string, at, asOf time.Time) string {
	h.t.Helper()
	var ent *pack.Entity
	h.tx(func(tx *db.Tx) (err error) {
		ent, err = identity.Resolve(ctx, tx, h.env.Tenant.ID, system, id, contract.FormatSortable(at), contract.FormatSortable(asOf))
		return err
	})
	if ent == nil {
		return ""
	}
	return ent.ID
}

func (h *harness) aliases() string {
	h.t.Helper()
	var b strings.Builder
	h.tx(func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select id, entity_id, system, external_id, relation, source, valid_from, coalesce(valid_to, ''), asserted_at, coalesce(supersedes, '')
			from aliases where tenant_id = ? order by id`, h.env.Tenant.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v := make([]string, 10)
			if err := rows.Scan(&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]); err != nil {
				return err
			}
			b.WriteString(strings.Join(v, "|") + "\n")
		}
		return rows.Err()
	})
	return b.String()
}

func (h *harness) findings(openOnly bool) []completeness.Finding {
	h.t.Helper()
	var out []completeness.Finding
	h.tx(func(tx *db.Tx) (err error) {
		all, err := completeness.Findings(ctx, tx, h.env.Tenant.ID, openOnly)
		for _, f := range all {
			if f.Kind == identity.KindOrphan {
				out = append(out, f)
			}
		}
		return err
	})
	return out
}

// who returns, for a node of a chain, the entity each principal resolved to
// and the entity of the agent's owner.
func who(t *testing.T, c map[string]any, id string) (principals []string, owner string) {
	t.Helper()
	for _, n := range c["nodes"].([]any) {
		node := n.(map[string]any)
		if node[contract.FieldID] != id {
			continue
		}
		resolved, _ := node["resolved_principal"].([]any)
		for _, r := range resolved {
			m := r.(map[string]any)
			principals = append(principals, m["entity"].(string))
			if o, ok := m["owner"].(map[string]any); ok {
				owner, _ = o["entity"].(string)
			}
		}
		return
	}
	t.Fatalf("event %s is not in the chain", id)
	return
}

// The milestone: reassigning an email address to a new person leaves last
// year's chain naming the original owner.
func TestReassignedEmailKeepsLastYearsOwner(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		now := h.clock.Now()
		lastYear := now.AddDate(-1, 0, 0)
		h.idp.Add(lastYear.AddDate(0, -1, 0), "identifier.assigned", "subject", "u-alice", "system", "email", "identifier", "a.shah@corp.test")
		h.registry.Add(lastYear.AddDate(0, 0, -7), "registered", "agent_id", "crm-helper", "owner", "a.shah@corp.test", "credential_id", "cred-1")
		runID := h.run(lastYear, "a.shah@corp.test", "crm-helper", "run-2025", "cred-1")
		h.settle()

		alice, bob, helper := h.entity("idp", "u-alice"), h.entity("idp", "u-bob"), h.entity("agent", "crm-helper")
		principals, owner := who(t, h.chain(runID, h.clock.Now()), runID)
		if fmt.Sprint(principals) != fmt.Sprint([]string{alice, helper}) || owner != alice {
			t.Fatalf("last year's run resolves to %v owned by %s; want alice %s and the agent %s", principals, owner, alice, helper)
		}
		before := h.clock.Now()
		h.clock.Advance(time.Hour)

		// Alice's address is given to a new joiner this month.
		reassigned := h.clock.Now().AddDate(0, 0, -10)
		h.idp.Add(reassigned, "identifier.assigned", "subject", "u-bob", "system", "email", "identifier", "a.shah@corp.test")
		h.settle()

		for _, asOf := range []time.Time{before, h.clock.Now()} {
			principals, owner = who(t, h.chain(runID, asOf), runID)
			if fmt.Sprint(principals) != fmt.Sprint([]string{alice, helper}) || owner != alice {
				t.Fatalf("after the address changed hands, last year's run names %v owned by %s", principals, owner)
			}
		}
		// The address changing hands does not hand Bob the agent: the
		// registry named its owner when the address was Alice's.
		h.tx(func(tx *db.Tx) error {
			now := contract.FormatSortable(h.clock.Now())
			agents, err := identity.Owned(ctx, tx, h.env.Tenant.ID, pack.AgentSystem, now, now)
			if err == nil && (len(agents) != 1 || agents[0].Owner == nil || agents[0].Owner.ID != alice || agents[0].Orphan() != "") {
				t.Errorf("the agent's owner today: %+v", agents)
			}
			return err
		})
		// The address itself now names Bob, and named Alice before.
		if got := h.resolve("email", "a.shah@corp.test", h.clock.Now(), h.clock.Now()); got != bob {
			t.Fatalf("the address resolves to %s today, want bob %s", got, bob)
		}
		if got := h.resolve("", "a.shah@corp.test", lastYear, h.clock.Now()); got != alice {
			t.Fatalf("the address resolved to %s last year, want alice", got)
		}
		// As it was known before the reassignment was received, the address
		// still named Alice today.
		if got := h.resolve("email", "a.shah@corp.test", h.clock.Now(), before); got != alice {
			t.Fatalf("as of before the change, the address named %s", got)
		}

		// Nothing was edited: the first binding is still there, superseded.
		var rows []identity.Row
		h.tx(func(tx *db.Tx) (err error) {
			rows, err = identity.History(ctx, tx, h.env.Tenant.ID, "email", "a.shah@corp.test")
			return err
		})
		if len(rows) != 3 || rows[0].Entity != alice || rows[0].ValidTo != "" || rows[1].Supersedes != rows[0].ID ||
			rows[1].ValidTo != contract.FormatSortable(reassigned) || rows[2].Entity != bob {
			t.Fatalf("history: %+v", rows)
		}

		// The identifier in the evidence is what the source wrote.
		node := h.chain(runID, h.clock.Now())["nodes"].([]any)
		for _, n := range node {
			ev := n.(map[string]any)
			if ev[contract.FieldID] == runID {
				p := ev[contract.FieldPrincipal].([]any)[0].(map[string]any)
				if p["id"] != "a.shah@corp.test" {
					t.Fatalf("the raw identifier changed: %v", p)
				}
			}
		}
		if r := h.env.Verify(t); !r.OK() {
			t.Fatalf("verification: %v", r.Problems)
		}

		// Aliases are a view: dropped and rebuilt from evidence they are the same.
		was := h.aliases()
		if _, err := h.env.Indexer().Rebuild(ctx, h.env.Tenant.ID); err != nil {
			t.Fatal(err)
		}
		if got := h.aliases(); got != was || was == "" {
			t.Fatalf("aliases changed on rebuild:\n%s\nwas:\n%s", got, was)
		}
	})
}

// What a connector writes is stamped attested, and a connector that stops
// between storing and saving its position resumes with no gap and no
// duplicate.
func TestConnectorIsAttestedAndResumes(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		at := h.clock.Now().Add(-time.Hour)
		h.idp.Add(at, "grant", "subject", "u-1", "grant_id", "g-1", "permission", "crm:write", "standing", true, "actor", "admin@corp.test")
		h.idp.Add(at.Add(time.Second), "grant", "subject", "u-2", "grant_id", "g-2", "permission", "crm:read", "standing", false)
		h.runner.Pass(ctx)

		cursor := func() (pos, seq string) {
			h.env.DB.ControlTx(ctx, func(tx *db.Tx) error {
				return tx.QueryRow(ctx, `select position, next_seq from connector_cursors where tenant_id = ? and name = 'idp'`, h.env.Tenant.ID).Scan(&pos, &seq)
			})
			return
		}
		pos, seq := cursor()
		if pos != "2" {
			t.Fatalf("position after two records is %q", pos)
		}
		h.idp.Add(at.Add(2*time.Second), "revoke", "subject", "u-1", "grant_id", "g-1", "reason", "left the team")
		h.idp.Add(at.Add(3*time.Second), "grant", "subject", "u-3", "grant_id", "g-3", "permission", "crm:read", "standing", true)
		h.runner.Pass(ctx)
		// The process dies after the events are stored and before the
		// position is saved: on restart it reads the same two records again.
		h.env.DB.ControlTx(ctx, func(tx *db.Tx) error {
			_, err := tx.Exec(ctx, `update connector_cursors set position = ?, next_seq = ? where tenant_id = ? and name = 'idp'`, pos, seq, h.env.Tenant.ID)
			return err
		})
		h.clock.Advance(time.Second)
		h.runner.Pass(ctx)
		// A source that is down is retried, and nothing is lost meanwhile.
		h.idp.Add(at.Add(4*time.Second), "subject.deactivated", "subject", "u-2")
		h.idp.Fail(true)
		h.runner.Pass(ctx)
		h.idp.Fail(false)
		h.settle()

		type row struct{ class, sourceClass, source, instance string }
		var rows []row
		h.tx(func(tx *db.Tx) error {
			r, err := tx.Query(ctx, `select class, source_class, source_id, emitter_instance from events_idx where tenant_id = ? and source_id = 'idp' order by event_time`, h.env.Tenant.ID)
			if err != nil {
				return err
			}
			defer r.Close()
			for r.Next() {
				var x row
				if err := r.Scan(&x.class, &x.sourceClass, &x.source, &x.instance); err != nil {
					return err
				}
				rows = append(rows, x)
			}
			return r.Err()
		})
		var classes []string
		for _, r := range rows {
			classes = append(classes, r.class)
			if r.sourceClass != "attested" || r.instance != "connector/idp" {
				t.Fatalf("connector event stamped %+v", r)
			}
		}
		if want := "[iam.grant iam.grant iam.revoke iam.grant iam.subject.deactivated]"; fmt.Sprint(classes) != want {
			t.Fatalf("indexed %v, want %s: a gap or a duplicate", classes, want)
		}
		// The second copies were written, and sealing set them aside.
		var dups int
		h.tx(func(tx *db.Tx) error {
			return tx.QueryRow(ctx, `select count(*) from duplicates where tenant_id = ?`, h.env.Tenant.ID).Scan(&dups)
		})
		if dups != 2 {
			t.Fatalf("%d duplicates were set aside, want the 2 re-read records", dups)
		}
		// No sequence number is missing.
		h.tx(func(tx *db.Tx) error {
			res, err := completeness.Evaluate(ctx, tx, h.env.Tenant.ID, completeness.Options{Now: h.clock.Now(), ReadOnly: true})
			if err != nil {
				return err
			}
			for _, e := range res.Emitters {
				for _, c := range e.Classes {
					if c.Missing() != 0 {
						t.Errorf("%s %s is missing %d", e.Instance, c.Class, c.Missing())
					}
				}
			}
			return nil
		})
		if r := h.env.Verify(t); !r.OK() {
			t.Fatalf("verification: %v", r.Problems)
		}
		// The actor the provider named is the principal; with none, the provider itself.
		var body string
		h.tx(func(tx *db.Tx) error {
			return tx.QueryRow(ctx, `select body from events_idx where tenant_id = ? and class = 'iam.grant' order by event_time limit 1`, h.env.Tenant.ID).Scan(&body)
		})
		testkit.Contains(t, body, `"id":"admin@corp.test"`, `"kind":"human"`, `"source_class":"attested"`, `"grant_id":"g-1"`)
	})
}

// An agent nobody answers for raises a finding without anyone asking.
func TestOrphanAgentsRaiseFindings(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		at := h.clock.Now().Add(-48 * time.Hour)
		h.idp.Add(at, "identifier.assigned", "subject", "u-carol", "system", "email", "identifier", "carol@corp.test")
		h.registry.Add(at.Add(time.Hour), "registered", "agent_id", "owned", "owner", "carol@corp.test", "credential_id", "c-1")
		h.registry.Add(at.Add(time.Hour), "registered", "agent_id", "nobody", "credential_id", "c-2")
		h.registry.Add(at.Add(time.Hour), "registered", "agent_id", "stranger", "owner", "ghost@corp.test", "credential_id", "c-3")
		h.settle()

		reasons := func(list []completeness.Finding) string {
			m := map[string]any{}
			for _, f := range list {
				m[f.Subject] = f.Body["reason"]
			}
			return fmt.Sprint(m)
		}
		if got := reasons(h.findings(true)); got != "map[nobody:no_owner stranger:owner_unknown]" {
			t.Fatalf("open orphan findings: %s", got)
		}
		// A second pass raises nothing new.
		h.settle()
		if n := len(h.findings(false)); n != 2 {
			t.Fatalf("%d findings after a second pass, want 2", n)
		}
		beforeLeaving := h.clock.Now()
		h.clock.Advance(time.Hour)

		// Carol leaves; the stranger turns out to be a real person.
		h.idp.Add(h.clock.Now().Add(-time.Minute), "subject.deactivated", "subject", "u-carol", "reason", "left")
		h.idp.Add(h.clock.Now().Add(-time.Minute), "identifier.assigned", "subject", "u-dan", "system", "email", "identifier", "ghost@corp.test")
		h.settle()
		if got := reasons(h.findings(true)); got != "map[nobody:no_owner owned:owner_departed]" {
			t.Fatalf("open orphan findings after Carol left: %s", got)
		}
		var resolved int
		for _, f := range h.findings(false) {
			if f.Subject == "stranger" && f.ResolvedAt != "" {
				resolved++
			}
		}
		if resolved != 1 {
			t.Fatal("the stranger's finding was not resolved when its owner became known")
		}

		// The question gives the same answer, and the answer as of before
		// Carol left is the one that was true then.
		ask := func(asOf time.Time) string {
			var out map[string]any
			h.tx(func(tx *db.Tx) (err error) {
				out, err = agent.Orphans{}.Answer(ctx, graph{Reader: view.NewReader(tx, h.env.Tenant.ID), tx: tx, tenant: h.env.Tenant.ID}, nil, asOf)
				return err
			})
			m := map[string]any{}
			for _, o := range out["orphans"].([]any) {
				m[o.(map[string]any)["agent_id"].(string)] = o.(map[string]any)["reason"]
			}
			return fmt.Sprint(m)
		}
		if got := ask(h.clock.Now()); got != "map[nobody:no_owner owned:owner_departed]" {
			t.Fatalf("orphans now: %s", got)
		}
		if got := ask(beforeLeaving); got != "map[nobody:no_owner stranger:owner_unknown]" {
			t.Fatalf("orphans as of before Carol left: %s", got)
		}
		if c := (agent.Orphans{}).Consequence(); c.Kind != "alert" || c.Description == "" {
			t.Fatal("a question ships with a consequence")
		}

		// Retiring an agent closes its finding.
		h.registry.Add(h.clock.Now(), "retired", "agent_id", "nobody", "reason", "unused")
		h.clock.Advance(time.Minute)
		h.settle()
		if got := reasons(h.findings(true)); got != "map[owned:owner_departed]" {
			t.Fatalf("open orphan findings after the retirement: %s", got)
		}
	})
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

// A chain begins at the grant: the run is joined to it by the credential,
// and that join is less sure than a propagated id.
func TestChainBeginsAtTheGrant(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		at := h.clock.Now().Add(-24 * time.Hour)
		h.idp.Add(at, "grant", "subject", "crm-helper", "subject_kind", "agent", "grant_id", "g-used", "permission", "crm:write", "standing", true, "credential_id", "cred-1")
		h.idp.Add(at, "grant", "subject", "crm-helper", "subject_kind", "agent", "grant_id", "g-idle", "permission", "crm:delete", "standing", true, "credential_id", "cred-9")
		h.idp.Add(at, "grant", "subject", "other-agent", "subject_kind", "agent", "grant_id", "g-gone", "permission", "crm:read", "standing", false)
		h.registry.Add(at, "registered", "agent_id", "crm-helper", "owner", "x@corp.test", "credential_id", "cred-1")
		runID := h.run(at.Add(time.Hour), "x@corp.test", "crm-helper", "run-1", "cred-1")
		h.settle()
		mid := h.clock.Now()
		h.clock.Advance(time.Hour)
		h.idp.Add(h.clock.Now().Add(-time.Minute), "revoke", "subject", "other-agent", "grant_id", "g-gone")
		h.run(h.clock.Now().Add(-time.Minute), "x@corp.test", "crm-helper", "run-2", "cred-1")
		h.settle()

		c := h.chain(runID, h.clock.Now())
		var grant map[string]any
		for _, n := range c["nodes"].([]any) {
			if ev := n.(map[string]any); ev[contract.FieldClass] == "iam.grant" {
				if grant != nil {
					t.Fatal("the chain holds more than one grant")
				}
				grant = ev
			}
		}
		if grant == nil || grant[contract.FieldSourceClass] != "attested" || grant[contract.FieldExtension].(map[string]any)["grant_id"] != "g-used" {
			t.Fatalf("the chain does not begin at the grant: %v", grant)
		}
		var found bool
		for _, e := range c["edges"].([]any) {
			m := e.(map[string]any)
			if m["method"] == pack.MethodCredential {
				found = true
				if m["from"] != runID || m["to"] != grant[contract.FieldID] || m["type"] != pack.AuthorisedBy || m["confidence"] != agent.CredentialConfidence {
					t.Fatalf("credential edge: %v", m)
				}
			}
		}
		weakest := c["weakest_link"].(map[string]any)
		if !found || weakest["method"] != pack.MethodCredential || weakest["confidence"] != agent.CredentialConfidence {
			t.Fatalf("the credential join should be the weakest link: %v", weakest)
		}
		// The other run under the same grant is not pulled into this chain.
		for _, n := range c["nodes"].([]any) {
			if ext := n.(map[string]any)[contract.FieldExtension].(map[string]any); ext["run_id"] == "run-2" {
				t.Fatal("a second run that used the same grant was merged into the chain")
			}
		}

		review := func(subject string, asOf time.Time) map[string]any {
			var out map[string]any
			params := map[string]string{}
			if subject != "" {
				params["subject"] = subject
			}
			h.tx(func(tx *db.Tx) (err error) {
				out, err = iam.AccessReview{}.Answer(ctx, graph{Reader: view.NewReader(tx, h.env.Tenant.ID), tx: tx, tenant: h.env.Tenant.ID}, params, asOf)
				return err
			})
			return out
		}
		all := review("", h.clock.Now())
		if all["held_count"] != 2 || all["never_used_count"] != 1 || all["revoked_count"] != 1 {
			t.Fatalf("access review: %v", all)
		}
		for _, r := range all["held"].([]any) {
			row := r.(map[string]any)
			switch row["grant_id"] {
			case "g-used":
				if row["uses"] != 2 || row["never_used"] != false || row["last_used"] == nil {
					t.Fatalf("the used grant: %v", row)
				}
			case "g-idle":
				if row["uses"] != 0 || row["never_used"] != true || row["last_used"] != nil {
					t.Fatalf("the idle grant: %v", row)
				}
			default:
				t.Fatalf("unexpected grant held: %v", row)
			}
		}
		// Before the revocation and the second run were received.
		then := review("", mid)
		if then["held_count"] != 3 || then["revoked_count"] != 0 {
			t.Fatalf("access review as of earlier: %v", then)
		}
		if one := review("other-agent", mid); one["held_count"] != 1 {
			t.Fatalf("access review for one subject: %v", one)
		}
		if c := (iam.AccessReview{}).Consequence(); c.Kind != "report" || c.Description == "" {
			t.Fatal("a question ships with a consequence")
		}
	})
}

// A record the connector cannot map stops the pull where it is; it is not
// skipped in silence.
func TestConnectorStopsAtARecordItCannotMap(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	h.idp.Add(h.clock.Now(), "grant", "subject", "u-1", "grant_id", "g-1", "permission", "p", "standing", true)
	h.runner.Pass(ctx)
	h.idp.Add(h.clock.Now(), "policy.changed", "subject", "u-1")
	h.idp.Add(h.clock.Now(), "grant", "subject", "u-2", "grant_id", "g-2", "permission", "p", "standing", true)
	conf, _ := connect.List(ctx, h.env.DB, h.env.Tenant.ID)
	for _, c := range conf {
		if c.Name != "idp" {
			continue
		}
		if _, err := h.runner.Pull(ctx, c); err == nil || !strings.Contains(err.Error(), "policy.changed") {
			t.Fatalf("pull error: %v", err)
		}
		st, _ := connect.StatusOf(ctx, h.env.DB, c)
		if st.Position != "1" || st.Events != 1 {
			t.Fatalf("the position moved past a record that was not stored: %+v", st)
		}
	}
	// Configuration is checked when a connector is added.
	for _, bad := range []connect.Config{
		{Tenant: h.env.Tenant.ID, Name: "idp", Kind: "idp-audit", Settings: map[string]string{"url": "http://x"}},
		{Tenant: h.env.Tenant.ID, Name: "new", Kind: "nothing", Settings: map[string]string{"url": "http://x"}},
		{Tenant: h.env.Tenant.ID, Name: "new", Kind: "idp-audit", Settings: map[string]string{}},
		{Tenant: h.env.Tenant.ID, Name: "Bad Name", Kind: "idp-audit", Settings: map[string]string{"url": "http://x"}},
		{Tenant: "no-such-tenant", Name: "new", Kind: "idp-audit", Settings: map[string]string{"url": "http://x"}},
	} {
		if err := connect.Add(ctx, h.env.DB, bad); err == nil {
			t.Fatalf("connector %+v was accepted", bad)
		}
	}
}

// With no identity provider's directory there is nothing to check an owner
// against. That is said, and it is not called an orphan.
func TestOwnerIsUnverifiedWithoutADirectory(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	h.registry.Add(h.clock.Now().Add(-time.Hour), "registered", "agent_id", "a-1", "owner", "someone@corp.test", "credential_id", "c-1")
	h.registry.Add(h.clock.Now().Add(-time.Hour), "registered", "agent_id", "a-2", "credential_id", "c-2")
	h.settle()
	list := h.findings(true)
	if len(list) != 1 || list[0].Subject != "a-2" || list[0].Body["reason"] != "no_owner" {
		t.Fatalf("findings: %+v", list)
	}
	var out map[string]any
	h.tx(func(tx *db.Tx) (err error) {
		out, err = agent.Orphans{}.Answer(ctx, graph{Reader: view.NewReader(tx, h.env.Tenant.ID), tx: tx, tenant: h.env.Tenant.ID}, nil, h.clock.Now())
		return err
	})
	if out["owner_unverified"] != 1 || len(out["orphans"].([]any)) != 1 || out["note"] == nil {
		t.Fatalf("orphans without a directory: %v", out)
	}
}
