package api_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/api"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/seal"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/internal/verify"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

var ctx = context.Background()

type harness struct {
	t      *testing.T
	env    *testkit.Env
	clock  *testkit.Clock
	gw     *ingest.Server
	sealer *seal.Sealer
	store  *testkit.FailingStore
	srv    *api.Server
}

func newHarness(t *testing.T, d *db.DB) *harness {
	env := testkit.NewEnv(t, d)
	clock := testkit.NewClock()
	h := &harness{t: t, env: env, clock: clock, gw: env.Ingest(t, clock), sealer: env.Sealer(clock)}
	h.store = &testkit.FailingStore{Store: env.Evidence}
	h.srv = &api.Server{
		DB: d, Evidence: env.Evidence, Log: testkit.Log(), Now: clock.Now,
		Recorder: &ingest.Local{Registry: testkit.Registry(t), Store: h.store, SourceID: "audit-api", Instance: "api-test", Now: clock.Now},
	}
	return h
}

// event builds one sample.action from a source, by an actor, on a resource.
func (h *harness) event(tenant, source, actor, resource string, seq int) map[string]any {
	d, err := audit.SampleAction(audit.SampleActionParams{
		Core: audit.Core{
			Principal: []audit.Principal{{Kind: "human", ID: actor, System: "okta"}, {Kind: "service", ID: source}},
			Outcome:   "succeeded", Resource: resource,
		},
		Operation: "transfer",
	})
	if err != nil {
		h.t.Fatal(err)
	}
	ev := testkit.Stamp(h.t, d, tenant, source+"-1", seq)
	ev[contract.FieldSourceID] = source
	return ev
}

// settle seals and indexes everything sent so far.
func (h *harness) settle() {
	h.t.Helper()
	h.env.Seal(h.t, h.sealer, h.clock)
	h.env.Index(h.t)
}

func (h *harness) grant(n access.New) string {
	h.t.Helper()
	if n.Tenant == "" {
		n.Tenant = h.env.Tenant.ID
	}
	if n.Kind == "" {
		n.Kind = access.KindRead
	}
	if n.TTL == 0 {
		n.TTL = time.Hour
	}
	if n.Grantee == "" {
		n.Grantee = "auditor@example.com"
	}
	n.GrantedBy = "admin"
	_, token, err := access.Create(ctx, h.env.DB, n, h.clock.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

func (h *harness) get(token, target string) (int, map[string]any, string) {
	h.t.Helper()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, r)
	body := rec.Body.String()
	var m map[string]any
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		v, err := contract.ParseJSON(bytes.TrimSpace(rec.Body.Bytes()))
		if err != nil {
			h.t.Fatalf("answer is not JSON: %v\n%s", err, body)
		}
		m = v.(map[string]any)
	}
	return rec.Code, m, body
}

// ids returns the resources of the events in an answer, in order.
func resources(m map[string]any) []string {
	var out []string
	events, _ := m["events"].([]any)
	for _, e := range events {
		r, _ := e.(map[string]any)[contract.FieldResource].(string)
		out = append(out, r)
	}
	return out
}

// queries returns the audit.query events recorded so far, oldest first. It
// seals and indexes first, then reads through the API with a grant of its own.
func (h *harness) recorded(class string) []map[string]any {
	h.t.Helper()
	h.settle()
	var out []map[string]any
	err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
		rows, err := tx.Query(ctx, `select body from events_idx where tenant_id = ? and class = ? order by ingest_seq`, h.env.Tenant.ID, class)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var body string
			if err := rows.Scan(&body); err != nil {
				return err
			}
			v, _ := contract.ParseJSON([]byte(body))
			out = append(out, v.(map[string]any))
		}
		return rows.Err()
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func seed(h *harness) {
	tenant := h.env.Tenant.ID
	h.env.Send(h.t, h.gw, []map[string]any{
		h.event(tenant, "crm", "alice", "account-1", 1),
		h.event(tenant, "crm", "bob", "account-2", 2),
		h.event(tenant, "billing", "alice", "invoice-9", 1),
	})
	h.clock.Advance(time.Minute)
	h.env.Send(h.t, h.gw, []map[string]any{
		h.event(tenant, "crm", "alice", "account-3", 3),
		h.event(tenant, "billing", "carol", "invoice-10", 2),
	})
	h.settle()
}

func TestLookups(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		seed(h)
		auditor := h.grant(access.New{})

		check := func(target string, want ...string) map[string]any {
			t.Helper()
			code, m, body := h.get(auditor, target)
			if code != 200 {
				t.Fatalf("%s: %d %s", target, code, body)
			}
			got := resources(m)
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("%s: got %v, want %v", target, got, want)
			}
			if m["count"] != float64(len(want)) {
				t.Fatalf("%s: count %v", target, m["count"])
			}
			return m
		}
		// By class, in receipt order.
		m := check("/v1/events?class=sample.action", "account-1", "account-2", "invoice-9", "account-3", "invoice-10")
		if m["watermark"].(map[string]any)["checkpoint_seq"] != float64(1) {
			t.Fatalf("watermark %v", m["watermark"])
		}
		check("/v1/events?class=sample.action&principal=alice", "account-1", "invoice-9", "account-3")
		// A service in the actor chain is a principal too.
		check("/v1/events?class=sample.action&principal=billing", "invoice-9", "invoice-10")
		check("/v1/events?resource=account-2", "account-2")
		check("/v1/events?class=sample.action&source=billing", "invoice-9", "invoice-10")
		check("/v1/events?principal=alice&source=crm&resource=account-3", "account-3")
		check("/v1/events?principal=nobody")
		check("/v1/events?class=sample.view")

		// Each event carries its position in the evidence log.
		first := m["events"].([]any)[0].(map[string]any)
		if first[contract.FieldIngestSeq] != float64(1) || !strings.Contains(first[contract.FieldSegment].(string), "/seg/control/") ||
			len(first[contract.FieldLeafHash].(string)) != 64 || first[contract.FieldSourceClass] != "observed" {
			t.Fatalf("%v", first)
		}
		// By time: the second batch arrived a minute after the first.
		split := contract.FormatTime(h.clock.Now().Add(-30*time.Second - 2*time.Second))
		check("/v1/events?class=sample.action&to="+split, "account-1", "account-2", "invoice-9")
		check("/v1/events?class=sample.action&from="+split, "account-3", "invoice-10")

		// Paging: every event once, in order, with nothing after the last page.
		var paged []string
		target := "/v1/events?class=sample.action&limit=2"
		for page := 0; page < 5; page++ {
			code, m, body := h.get(auditor, target)
			if code != 200 {
				t.Fatalf("%d %s", code, body)
			}
			paged = append(paged, resources(m)...)
			next, _ := m["next"].(string)
			if next == "" {
				break
			}
			target = "/v1/events?class=sample.action&limit=2&cursor=" + next
		}
		if fmt.Sprint(paged) != "[account-1 account-2 invoice-9 account-3 invoice-10]" {
			t.Fatalf("paged: %v", paged)
		}

		// One event by id.
		id := first[contract.FieldID].(string)
		code, m, _ := h.get(auditor, "/v1/events/"+id)
		if code != 200 || m["event"].(map[string]any)[contract.FieldResource] != "account-1" || m["proof"] != nil {
			t.Fatalf("%d %v", code, m)
		}
		if code, m, _ := h.get(auditor, "/v1/events/0199be00-0000-7000-8000-000000000000"); code != 404 || m["reason"] != "not_found" {
			t.Fatalf("%d %v", code, m)
		}

		for _, bad := range []string{
			"/v1/events?colour=blue", "/v1/events?limit=0", "/v1/events?limit=5000", "/v1/events?limit=x",
			"/v1/events?cursor=!!!", "/v1/events?cursor=bm9waXBl", "/v1/events?from=yesterday", "/v1/export?limit=5",
		} {
			if code, m, _ := h.get(auditor, bad); code != 400 || m["reason"] != "bad_request" {
				t.Errorf("%s: %d %v", bad, code, m)
			}
		}
		if code, _, body := h.get("", "/healthz"); code != 200 || body != "ok\n" {
			t.Fatalf("healthz: %d %q", code, body)
		}
	})
}

// Every served read appears in the tenant's own log: who asked what, over
// which scope, under which grant. A refused read is recorded too.
func TestEveryReadIsRecorded(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		seed(h)
		scope := access.Scope{Sources: []string{"crm"}}
		g, token, _ := access.Create(ctx, d, access.New{Tenant: h.env.Tenant.ID, Grantee: "service:crm-team", Kind: access.KindRead, TTL: time.Hour, GrantedBy: "admin", Scope: scope}, h.clock.Now())

		h.get(token, "/v1/events?principal=alice")
		h.get(token, "/v1/events?source=billing") // outside the grant
		h.get(token, "/v1/events/some-id")

		q := h.recorded("audit.query")
		if len(q) != 3 {
			t.Fatalf("%d audit.query events for 3 requests", len(q))
		}
		wantOutcome := []string{"allowed", "denied", "allowed"}
		wantQuery := []string{"/v1/events?principal=alice", "/v1/events?source=billing", "/v1/events/some-id"}
		for i, ev := range q {
			ext := ev[contract.FieldExtension].(map[string]any)
			who := ev[contract.FieldPrincipal].([]any)[0].(map[string]any)
			if ev[contract.FieldOutcome] != wantOutcome[i] || ext["query"] != wantQuery[i] || ev[contract.FieldAuthority] != g.ID ||
				who["id"] != "crm-team" || who["kind"] != "service" || ev[contract.FieldSourceID] != "audit-api" ||
				ev[contract.FieldTenant] != h.env.Tenant.ID || ev[contract.FieldFailClosed] != true {
				t.Errorf("query %d: %v", i, ev)
			}
			if fmt.Sprint(ext["scope"]) != "map[sources:[crm]]" {
				t.Errorf("query %d scope: %v", i, ext["scope"])
			}
			// The record has its own unbroken sequence.
			if ev[contract.FieldEmitterSeq] != float64(i+1) {
				t.Errorf("query %d has sequence %v", i, ev[contract.FieldEmitterSeq])
			}
		}
		// The reader can see that it was watched: its own reads are in scope
		// of an open grant.
		auditor := h.grant(access.New{})
		code, m, _ := h.get(auditor, "/v1/events?class=audit.query")
		if code != 200 || m["count"] != float64(3) {
			t.Fatalf("%d %v", code, m["count"])
		}
		if r := h.env.Verify(t); !r.OK() {
			t.Fatalf("%+v", r)
		}
	})
}

func TestRefusals(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		seed(h)
		tenant := h.env.Tenant.ID

		// No grant, or one nobody issued: refused, and there is no tenant to record it for.
		for _, token := range []string{"", "tgr_made_up"} {
			code, m, _ := h.get(token, "/v1/events")
			if code != 401 || m["reason"] != "no_grant" {
				t.Fatalf("token %q: %d %v", token, code, m)
			}
		}

		shortLived := h.grant(access.New{TTL: time.Minute, Grantee: "temp@example.com"})
		if code, _, _ := h.get(shortLived, "/v1/events"); code != 200 {
			t.Fatalf("a fresh grant was refused: %d", code)
		}
		h.clock.Advance(2 * time.Minute)
		code, m, _ := h.get(shortLived, "/v1/events")
		if code != 403 || m["reason"] != "expired" || !strings.Contains(m["error"].(string), "expired") || m["events"] != nil {
			t.Fatalf("expired grant: %d %v", code, m)
		}

		notYet := h.grant(access.New{NotBefore: h.clock.Now().Add(time.Hour)})
		if code, m, _ := h.get(notYet, "/v1/events"); code != 403 || m["reason"] != "not_yet_valid" {
			t.Fatalf("%d %v", code, m)
		}
		g, revoked, _ := access.Create(ctx, d, access.New{Tenant: tenant, Grantee: "ex@example.com", Kind: access.KindRead, TTL: time.Hour, GrantedBy: "admin"}, h.clock.Now())
		access.Revoke(ctx, d, g.ID, h.clock.Now())
		if code, m, _ := h.get(revoked, "/v1/events"); code != 403 || m["reason"] != "revoked" {
			t.Fatalf("%d %v", code, m)
		}

		// Out of scope: asking for something the grant excludes is refused.
		team := h.grant(access.New{Grantee: "service:crm-team", Scope: access.Scope{
			Sources: []string{"crm"}, Classes: []string{"sample.action"},
			From: contract.FormatTime(h.clock.Now().Add(-time.Hour)), To: contract.FormatTime(h.clock.Now().Add(time.Hour)),
		}})
		for _, target := range []string{
			"/v1/events?source=billing", "/v1/events?class=audit.query",
			"/v1/events?from=2020-01-01T00:00:00Z", "/v1/events?to=2099-01-01T00:00:00Z", "/v1/export?source=billing",
		} {
			code, m, _ := h.get(team, target)
			if code != 403 || m["reason"] != "out_of_scope" {
				t.Errorf("%s: %d %v", target, code, m)
			}
		}
		// An open question is answered within the scope: its own service only.
		code, m, body := h.get(team, "/v1/events")
		if code != 200 || fmt.Sprint(resources(m)) != "[account-1 account-2 account-3]" {
			t.Fatalf("%d %s", code, body)
		}
		// By id, an event outside the scope looks exactly like one that does not exist.
		code, all, _ := h.get(h.grant(access.New{}), "/v1/events?source=billing")
		billingID := all["events"].([]any)[0].(map[string]any)[contract.FieldID].(string)
		_, outside, _ := h.get(team, "/v1/events/"+billingID)
		_, missing, _ := h.get(team, "/v1/events/0199be00-0000-7000-8000-000000000000")
		if code != 200 || fmt.Sprint(outside) != fmt.Sprint(missing) {
			t.Fatalf("an event outside the grant is told apart from a missing one: %v vs %v", outside, missing)
		}

		// Every refusal above that named a tenant was recorded.
		denied := 0
		for _, ev := range h.recorded("audit.query") {
			if ev[contract.FieldOutcome] == "denied" {
				denied++
			}
		}
		if denied != 8 {
			t.Fatalf("%d refusals recorded, want 8", denied)
		}
	})
}

// If the read cannot be recorded, it is not served.
func TestUnrecordedReadIsNotServed(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	seed(h)
	token := h.grant(access.New{})
	for _, target := range []string{"/v1/events", "/v1/events/x", "/v1/export"} {
		h.store.FailNext(1)
		code, m, body := h.get(token, target)
		if code != 503 || m["reason"] != "not_recorded" || strings.Contains(body, "account-1") {
			t.Fatalf("%s: %d %s", target, code, body)
		}
	}
	// Once the log can be written again, reads are served again.
	if code, m, _ := h.get(token, "/v1/events?class=sample.action"); code != 200 || m["count"] != float64(5) {
		t.Fatalf("%d %v", code, m)
	}
	// A refusal that cannot be recorded is still a refusal.
	h.clock.Advance(2 * time.Hour)
	h.store.FailNext(1)
	if code, m, _ := h.get(token, "/v1/events"); code != 403 || m["reason"] != "expired" {
		t.Fatalf("%d %v", code, m)
	}
}

// One tenant's grant never returns another tenant's events, and gives no
// hint that they exist.
func TestTenantIsolation(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		seed(h)
		other := h.env.AddTenant(t, "beta")
		otherToken := h.grant(access.New{Tenant: other.ID, Grantee: "auditor@beta.example"})
		mine := h.grant(access.New{})

		code, m, _ := h.get(otherToken, "/v1/events")
		if code != 200 || m["count"] != float64(0) {
			t.Fatalf("the other tenant sees %v events (%d)", m["count"], code)
		}
		for _, target := range []string{"/v1/events?principal=alice", "/v1/events?resource=account-1", "/v1/events?source=crm"} {
			if _, m, _ := h.get(otherToken, target); m["count"] != float64(0) {
				t.Errorf("%s: the other tenant sees %v", target, m["count"])
			}
		}
		_, all, _ := h.get(mine, "/v1/events?class=sample.action")
		id := all["events"].([]any)[0].(map[string]any)[contract.FieldID].(string)
		_, theirs, _ := h.get(otherToken, "/v1/events/"+id)
		_, nothing, _ := h.get(otherToken, "/v1/events/0199be00-0000-7000-8000-000000000000")
		if fmt.Sprint(theirs) != fmt.Sprint(nothing) || theirs["reason"] != "not_found" {
			t.Fatalf("another tenant's event id is told apart from a missing one: %v", theirs)
		}
		_, _, export := h.get(otherToken, "/v1/export")
		if strings.Contains(export, "account-1") || !strings.Contains(export, `"end":{"events":0}`) {
			t.Fatalf("export for the other tenant: %s", export)
		}
		// Their reads were recorded in their own log, not in this tenant's.
		for _, ev := range h.recorded("audit.query") {
			who := ev[contract.FieldPrincipal].([]any)[0].(map[string]any)
			if who["id"] == "auditor@beta.example" {
				t.Fatal("another tenant's read is in this tenant's log")
			}
		}
	})
}

// The service's own staff use the same path, and the tenant sees each use.
func TestStaffAccessIsVisibleToTheTenant(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	seed(h)
	staff := h.grant(access.New{Kind: access.KindStaff, Grantee: "sre@vendor.example", Reason: "incident 42", TTL: 15 * time.Minute})
	if code, m, _ := h.get(staff, "/v1/events?class=sample.action"); code != 200 || m["count"] != float64(5) {
		t.Fatalf("%d %v", code, m)
	}
	seen := h.recorded("audit.staff_access")
	if len(seen) != 1 {
		t.Fatalf("%d staff access events", len(seen))
	}
	ev := seen[0]
	if ev[contract.FieldPrincipal].([]any)[0].(map[string]any)["id"] != "sre@vendor.example" || ev[contract.FieldExtension].(map[string]any)["reason"] != "incident 42" ||
		ev[contract.FieldTenant] != h.env.Tenant.ID {
		t.Fatalf("%v", ev)
	}
	// The tenant finds it with an ordinary grant, without asking anyone.
	code, m, _ := h.get(h.grant(access.New{}), "/v1/events?class=audit.staff_access")
	if code != 200 || m["count"] != float64(1) {
		t.Fatalf("%d %v", code, m)
	}
	// An ordinary read does not produce one.
	h.get(h.grant(access.New{}), "/v1/events")
	if n := len(h.recorded("audit.staff_access")); n != 1 {
		t.Fatalf("%d staff access events after an ordinary read", n)
	}
}

// The index is a view: dropped and rebuilt, every answer is byte-identical.
func TestRebuildGivesIdenticalAnswers(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		seed(h)
		// Fixed bounds, so the reads these queries themselves cause do not
		// change the answers.
		to := contract.FormatTime(h.clock.Now())
		token := h.grant(access.New{})
		queries := []string{
			"/v1/events?to=" + to, "/v1/events?principal=alice&to=" + to, "/v1/events?resource=account-2&to=" + to,
			"/v1/events?source=billing&limit=1&to=" + to, "/v1/export?proofs=0&to=" + to,
		}
		answers := func() []string {
			var out []string
			for _, q := range queries {
				code, _, body := h.get(token, q)
				if code != 200 {
					t.Fatalf("%s: %d", q, code)
				}
				// The export header carries the time it was made.
				if i := strings.Index(body, "\n"); strings.HasPrefix(q, "/v1/export") && i > 0 {
					body = body[i:]
				}
				out = append(out, body)
			}
			return out
		}
		before := answers()
		if _, err := h.env.Indexer().Rebuild(ctx, h.env.Tenant.ID); err != nil {
			t.Fatal(err)
		}
		after := answers()
		for i := range queries {
			if before[i] != after[i] {
				t.Fatalf("%s differs after a rebuild\n was %s\n now %s", queries[i], before[i], after[i])
			}
			if !strings.Contains(before[i], "account") && !strings.Contains(before[i], "invoice") {
				t.Fatalf("%s returned nothing to compare", queries[i])
			}
		}
	})
}

// An export with proofs can be checked with nothing but the tenant's public
// key: each event is shown to be in a checkpoint the tenant's key signed.
func TestExportAndProofs(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		seed(h)
		// A second checkpoint, so the export spans two.
		h.env.Send(t, h.gw, []map[string]any{h.event(h.env.Tenant.ID, "crm", "dave", "account-4", 4)})
		h.settle()
		token := h.grant(access.New{})
		pub, _ := h.env.Signer.PublicKey(ctx, h.env.Tenant.ID)

		code, _, export := h.get(token, "/v1/export?class=sample.action")
		if code != 200 {
			t.Fatalf("%d %s", code, export)
		}
		check := func(file string, o verify.ExportOptions) *verify.ExportReport {
			t.Helper()
			r, err := verify.Export(ctx, strings.NewReader(file), o)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		r := check(export, verify.ExportOptions{PublicKey: pub})
		if !r.OK() || r.Events != 6 || r.Checkpoints != 2 || r.Tenant != h.env.Tenant.ID {
			t.Fatalf("%+v", r)
		}
		// With the anchor in place of the key: the key is read from it, and
		// each checkpoint must be the anchor's own copy.
		if r := check(export, verify.ExportOptions{Anchor: h.env.Anchor}); !r.OK() || r.Events != 6 {
			t.Fatalf("%+v", r)
		}

		fails := func(name, file, want string, o verify.ExportOptions) {
			t.Helper()
			r := check(file, o)
			if r.OK() || !strings.Contains(strings.Join(r.Problems, "\n"), want) {
				t.Errorf("%s: want %q, got %v", name, want, r.Problems)
			}
		}
		key := verify.ExportOptions{PublicKey: pub}
		fails("altered event", strings.Replace(export, "account-2", "account-X", 1), "the event was altered", key)
		lines := strings.Split(strings.TrimSpace(export), "\n")
		fails("cut short", strings.Join(lines[:len(lines)-1], "\n"), "cut short", key)
		fails("an event removed", strings.Join(append(append([]string{}, lines[:2]...), lines[3:]...), "\n"), "says it holds 6 events and holds 5", key)
		var noCheckpoint []string
		for _, l := range lines {
			if !strings.HasPrefix(l, `{"checkpoint"`) {
				noCheckpoint = append(noCheckpoint, l)
			}
		}
		fails("checkpoints removed", strings.Join(noCheckpoint, "\n"), "is not in the export", key)
		otherSigner, _ := seal.NewFileSigner(t.TempDir())
		otherPub, _ := otherSigner.Create("x")
		fails("wrong key", export, "signed by key", verify.ExportOptions{PublicKey: otherPub})
		// An event moved to another position in its segment does not prove.
		fails("wrong position", strings.Replace(export, `"line":1,`, `"line":2,`, 1), "does not match checkpoint", key)
		fails("junk line", export+"\n{\"surprise\":1}\n", "comes after the end", key)

		for name, file := range map[string]string{
			"not an export":  `{"hello":"world"}` + "\n",
			"no proofs":      "",
			"future version": strings.Replace(export, `"version":1`, `"version":2`, 1),
		} {
			if name == "no proofs" {
				_, _, file = h.get(token, "/v1/export?proofs=0")
			}
			if _, err := verify.Export(ctx, strings.NewReader(file), key); err == nil {
				t.Errorf("%s: checked without error", name)
			}
		}
		if _, err := verify.Export(ctx, strings.NewReader(export), verify.ExportOptions{}); err == nil {
			t.Error("an export was checked with no key and no anchor")
		}

		// One event with its proof, in the same form.
		_, all, _ := h.get(token, "/v1/events?resource=account-4")
		id := all["events"].([]any)[0].(map[string]any)[contract.FieldID].(string)
		code, m, _ := h.get(token, "/v1/events/"+id+"?proof=1")
		if code != 200 || m["proof"] == nil || m["checkpoint"] == nil || !strings.Contains(m["line"].(string), "account-4") {
			t.Fatalf("%d %v", code, m)
		}
		head, _ := contract.Canonicalize(map[string]any{"export": map[string]any{"version": 1, "tenant": h.env.Tenant.ID, "proofs": true}})
		cp, _ := contract.Canonicalize(map[string]any{"checkpoint": m["checkpoint"]})
		entry, _ := contract.Canonicalize(map[string]any{"line": m["line"], "proof": m["proof"]})
		single := string(head) + "\n" + string(cp) + "\n" + string(entry) + "\n" + `{"end":{"events":1}}` + "\n"
		if r := check(single, key); !r.OK() || r.Events != 1 {
			t.Fatalf("a single event's proof does not check: %+v", r)
		}

		// The export is itself recorded, as an export.
		exports := h.recorded("audit.export")
		if len(exports) != 2 || exports[0][contract.FieldExtension].(map[string]any)["with_proofs"] != true ||
			exports[1][contract.FieldExtension].(map[string]any)["with_proofs"] != false {
			t.Fatalf("%v", exports)
		}
	})
}

// A chain and a question are reads like any other: under a grant, recorded
// with their as-of time, and refused to a grant that covers only part of
// the tenant.
func TestChainsAndQuestions(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-api", 1, false)
		before := contract.FormatTime(h.clock.Now())
		h.env.Send(t, h.gw, run.All())
		h.settle()
		auditor := h.grant(access.New{})
		call := testkit.ID(run.Calls[0])

		code, m, body := h.get(auditor, "/v1/chains?event="+call)
		if code != 200 || len(m["nodes"].([]any)) != 7 || len(m["edges"].([]any)) != 6 || m["start"] != call {
			t.Fatalf("%d %s", code, body)
		}
		if m["weakest_link"].(map[string]any)["confidence"] != float64(1) || !contract.IsTimestamp(m["as_of"].(string)) {
			t.Fatalf("%v", m["weakest_link"])
		}
		// As of before the run existed: empty, not an error.
		code, m, _ = h.get(auditor, "/v1/chains?event="+call+"&as_of="+before)
		if code != 200 || len(m["nodes"].([]any)) != 0 || m["as_of"] != before {
			t.Fatalf("%d %v", code, m)
		}

		code, m, body = h.get(auditor, "/v1/questions/incident?event="+testkit.ID(run.Results[0]))
		if code != 200 || m["question"] != "incident" || m["consequence"].(map[string]any)["kind"] != "investigation" {
			t.Fatalf("%d %s", code, body)
		}
		answer := m["answer"].(map[string]any)
		if len(answer["authorising_humans"].([]any)) != 1 || len(answer["path_to_authority"].([]any)) != 4 {
			t.Fatalf("%v", answer)
		}

		for target, want := range map[string]int{
			"/v1/chains": 400, "/v1/chains?event=" + call + "&as_of=yesterday": 400, "/v1/chains?event=" + call + "&depth=3": 400,
			"/v1/questions/nonsense?event=" + call: 404, "/v1/questions/incident": 400,
		} {
			if code, _, body := h.get(auditor, target); code != want {
				t.Errorf("%s: %d, want %d: %s", target, code, want, body)
			}
		}
		// A grant for one service cannot follow a chain across services.
		team := h.grant(access.New{Grantee: "service:crm-team", Scope: access.Scope{Sources: []string{"agent-runtime"}}})
		for _, target := range []string{"/v1/chains?event=" + call, "/v1/questions/incident?event=" + call} {
			if code, m, _ := h.get(team, target); code != 403 || m["reason"] != "out_of_scope" {
				t.Errorf("%s: %d %v", target, code, m)
			}
		}
		if code, _, _ := h.get("", "/v1/chains?event="+call); code != 401 {
			t.Fatalf("no grant: %d", code)
		}

		// Each was recorded, with the question and the as-of time.
		var sawChain, sawQuestion bool
		for _, ev := range h.recorded("audit.query") {
			ext := ev[contract.FieldExtension].(map[string]any)
			if ext["query"] == "/v1/chains?event="+call+"&as_of="+before && ext["as_of"] == before {
				sawChain = true
			}
			if ext["question"] == "incident" && ext["as_of"] != nil && ev[contract.FieldOutcome] == "allowed" {
				sawQuestion = true
			}
		}
		if !sawChain || !sawQuestion {
			t.Fatalf("chain recorded %v, question recorded %v", sawChain, sawQuestion)
		}
	})
}
