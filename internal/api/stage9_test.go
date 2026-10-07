package api_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/coverage"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/ocsf"
	"github.com/agentsurf/trustgraph/internal/redact"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// An OCSF export holds one valid object for each event of a mapped class.
func TestOCSFExport(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	h.srv.Registry = testkit.Registry(t)
	h.assign(1, "u-1", "email", "one@corp.test", h.clock.Now())
	grant, err := audit.IamGrant(audit.IamGrantParams{
		Core:    audit.Core{Principal: []audit.Principal{{Kind: "human", ID: "admin@corp.test"}}, Outcome: "succeeded"},
		GrantID: "g-1", Subject: "u-1", SubjectKind: "human", Permission: "crm:read", Standing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.env.Send(t, h.gw, []map[string]any{testkit.Stamp(t, grant, h.env.Tenant.ID, "idp-1", 2), h.event(h.env.Tenant.ID, "ledger", "alice", "account-1", 1)})
	h.settle()
	token := h.grant(access.New{})
	h.get(token, "/v1/events?limit=1") // a read, which is itself API activity
	h.settle()
	code, _, body := h.get(token, "/v1/export?format=ocsf")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	classes := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		var o map[string]any
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			t.Fatalf("not an object: %s", line)
		}
		if problems := ocsf.Validate(o); len(problems) > 0 {
			t.Fatalf("invalid OCSF: %v\n%s", problems, line)
		}
		classes[o["class_name"].(string)]++
		// The event as recorded travels with it.
		if o["unmapped"].(map[string]any)[contract.FieldID] == nil {
			t.Fatal("the original event is not carried")
		}
	}
	if classes["User Access Management"] != 1 || classes["Account Change"] != 1 || classes["API Activity"] < 1 {
		t.Fatalf("mapped classes: %v", classes)
	}
	// sample.action has no OCSF class and is left out.
	if strings.Contains(body, `"event_code":"sample.action"`) {
		t.Fatal("an unmapped class was exported")
	}
	// Each mapped class in the registry has a mapping that validates.
	for _, c := range testkit.Registry(t).All() {
		if c.OCSF != "" && !ocsf.Mapped(c.OCSF) {
			t.Errorf("class %s names OCSF class %q, which has no mapping", c.Name, c.OCSF)
		}
	}
	// A broken object is caught.
	if problems := ocsf.Validate(map[string]any{"class_uid": 6003, "category_uid": 3, "activity_id": 2, "type_uid": 1}); len(problems) < 4 {
		t.Fatalf("a broken object passed: %v", problems)
	}
	// The export is recorded as an export, with its format.
	found := false
	for _, ev := range h.recorded("audit.export") {
		found = found || ev[contract.FieldExtension].(map[string]any)["format"] == "ocsf"
	}
	if !found {
		t.Fatal("the OCSF export was not recorded")
	}
	if code, _, _ := h.get(token, "/v1/export?format=csv"); code != 400 {
		t.Fatal(code)
	}
}

// Decrypting a sensitive field needs its own grant, writes audit.reidentify,
// and for a marked field needs a second person.
func TestReidentification(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		pub, priv, err := redact.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		h.srv.ReidentifyKey = func(string) (*[redact.KeySize]byte, *[redact.KeySize]byte, error) { return pub, priv, nil }
		note := "wire to account 99-1234"
		draft, err := audit.SampleAction(audit.SampleActionParams{
			Core:      audit.Core{Principal: []audit.Principal{{Kind: "human", ID: "alice"}}, Outcome: "succeeded"},
			Operation: "transfer", Note: &note,
		})
		if err != nil {
			t.Fatal(err)
		}
		ev := testkit.Stamp(t, draft, h.env.Tenant.ID, "svc-1", 1)
		if _, err := redact.Event(ev, []string{"note"}, pub); err != nil {
			t.Fatal(err)
		}
		h.env.Send(t, h.gw, []map[string]any{ev})
		h.settle()
		id := testkit.ID(ev)
		reader := h.grant(access.New{})
		first := h.grant(access.New{Kind: access.KindReidentify, Grantee: "investigator@corp.test", Reason: "case 7"})
		second := h.grant(access.New{Kind: access.KindReidentify, Grantee: "supervisor@corp.test", Reason: "case 7"})
		body := `{"event":"` + id + `","field":"note","reason":"fraud case 7"}`

		// Reading the event never shows the value.
		if _, _, raw := h.get(reader, "/v1/events/"+id); strings.Contains(raw, "99-1234") {
			t.Fatal("a read showed the sensitive value")
		}
		// An ordinary read grant cannot decrypt.
		if code, m := h.post(reader, "/v1/reidentify", body); code != 403 || m["reason"] != "not_reidentify_grant" {
			t.Fatalf("%d %v", code, m)
		}
		for _, bad := range []string{`{}`, `{"event":"` + id + `","field":"note"}`, `nope`} {
			if code, _ := h.post(first, "/v1/reidentify", bad); code != 400 {
				t.Fatalf("%s: %d", bad, code)
			}
		}
		if code, _ := h.post(first, "/v1/reidentify", `{"event":"nothing","field":"note","reason":"x"}`); code != 404 {
			t.Fatal(code)
		}
		if code, m := h.post(first, "/v1/reidentify", `{"event":"`+id+`","field":"operation","reason":"x"}`); code != 400 || m["reason"] != "not_encrypted" {
			t.Fatalf("%d %v", code, m)
		}
		// If the record cannot be written, nothing is decrypted.
		h.store.FailNext(1)
		if code, m := h.post(first, "/v1/reidentify", body); code != 503 || m["value"] != nil {
			t.Fatalf("%d %v", code, m)
		}
		// With its own grant: served, and recorded.
		code, m := h.post(first, "/v1/reidentify", body)
		if code != 200 || m["value"] != note || m["decrypted_by"] != "investigator@corp.test" {
			t.Fatalf("%d %v", code, m)
		}
		events := h.recorded("audit.reidentify")
		if len(events) != 1 {
			t.Fatalf("%d audit.reidentify events, want 1", len(events))
		}
		ext := events[0][contract.FieldExtension].(map[string]any)
		if ext["event_id"] != id || ext["field"] != "note" || ext["reason"] != "fraud case 7" || ext["approver"] != nil {
			t.Fatalf("audit.reidentify: %v", ext)
		}

		// The tenant marks the field as needing two people.
		err = d.ControlTx(ctx, func(tx *db.Tx) error {
			_, err := tx.Exec(ctx, `insert into two_person_fields (tenant_id, class, field, set_by, set_at) values (?, 'sample.action', 'note', 'ops', ?)`,
				h.env.Tenant.ID, contract.FormatSortable(time.Now()))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		code, m = h.post(first, "/v1/reidentify", body)
		if code != 202 || m["status"] != "pending" || m["value"] != nil {
			t.Fatalf("a two-person field was served to one person: %d %v", code, m)
		}
		request := m["request"].(string)
		// Asking again changes nothing, and the one who asked cannot approve.
		if code, m := h.post(first, "/v1/reidentify", body); code != 202 || m["request"] != request {
			t.Fatalf("%d %v", code, m)
		}
		if code, m := h.post(first, "/v1/reidentify/"+request+"/approve", ""); code != 403 || m["reason"] != "same_person" {
			t.Fatalf("%d %v", code, m)
		}
		if code, m := h.post(reader, "/v1/reidentify/"+request+"/approve", ""); code != 403 || m["reason"] != "not_reidentify_grant" {
			t.Fatalf("%d %v", code, m)
		}
		if code, _ := h.post(second, "/v1/reidentify/rid_nothing/approve", ""); code != 404 {
			t.Fatal(code)
		}
		if code, m := h.post(second, "/v1/reidentify/"+request+"/approve", ""); code != 200 || m["approved_by"] != "supervisor@corp.test" {
			t.Fatalf("%d %v", code, m)
		}
		if code, _ := h.post(second, "/v1/reidentify/"+request+"/approve", ""); code != 409 {
			t.Fatal(code)
		}
		// Now it is served, with both names in the record.
		code, m = h.post(first, "/v1/reidentify", body)
		if code != 200 || m["value"] != note || m["approved_by"] != "supervisor@corp.test" {
			t.Fatalf("%d %v", code, m)
		}
		events = h.recorded("audit.reidentify")
		last := events[len(events)-1]
		if len(events) != 2 || last[contract.FieldExtension].(map[string]any)["approver"] != "supervisor@corp.test" ||
			last[contract.FieldPrincipal].([]any)[0].(map[string]any)["id"] != "investigator@corp.test" {
			t.Fatalf("the two-person record: %v", last)
		}
		// The approval is for the one who asked: the second person asking starts their own request.
		if code, m := h.post(second, "/v1/reidentify", body); code != 202 || m["request"] == request {
			t.Fatalf("%d %v", code, m)
		}
	})
}

// On the chain page and the coverage page, the four source classes look
// different from one another, and the grant in the address is not recorded.
func TestPagesTellTheSourceClassesApart(t *testing.T) {
	h := newHarness(t, testkit.SQLite(t))
	run := testkit.NewAgentRun(t, h.env.Tenant.ID, "crm-helper", "run-1", 1, false)
	h.env.Send(t, h.gw, run.All())
	h.settle()
	err := h.env.DB.TenantTx(ctx, h.env.Tenant.ID, func(tx *db.Tx) error {
		for _, src := range []coverage.Source{
			{SourceID: "agent-runtime", Arrives: coverage.ArrivesSDK},
			{SourceID: "idp", Arrives: coverage.ArrivesConnector, CannotSee: []string{"whether a granted permission was used"}},
			{SourceID: "salesforce", Arrives: coverage.ArrivesNone, GapReason: "no_audit_interface"},
		} {
			if _, err := coverage.Declare(ctx, tx, h.env.Tenant.ID, src, "tester", "test", h.clock.Now()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	token := h.grant(access.New{})
	h.clock.Advance(time.Minute)
	code, _, page := h.get("", "/ui/chain?event="+testkit.ID(run.Calls[0])+"&token="+token)
	if code != 200 {
		t.Fatalf("%d %s", code, page)
	}
	testkit.Contains(t, page, "<!doctype html>", `<tr class="observed">`, `<tr class="derived">`, `<tr class="absent">`, "no data from salesforce", "reason: no_audit_interface",
		"propagated-id", `<span class="tag observed">observed</span>`, "agent.tool.call")
	code, _, cov := h.get("", "/ui/coverage?token="+token)
	if code != 200 {
		t.Fatalf("%d %s", code, cov)
	}
	testkit.Contains(t, cov, `<tr class="observed">`, `<tr class="attested">`, `<tr class="derived">`, `<tr class="absent">`, "no data: no_audit_interface", "whether a granted permission was used")
	// Each of the four has its own border and its own label; no two share a style.
	styles := map[string]bool{}
	for _, kind := range []string{"observed", "attested", "derived", "absent"} {
		i := strings.Index(page, "tr."+kind+" td{")
		if i < 0 {
			t.Fatalf("no style for %s", kind)
		}
		rule := page[i : i+strings.Index(page[i:], "}")]
		rule = strings.TrimPrefix(rule, "tr."+kind+" td{")
		if styles[rule] {
			t.Fatalf("%s is styled like another source class", kind)
		}
		styles[rule] = true
	}
	// The pages are reads like any other: refused without a grant, and
	// recorded without the token.
	if code, _, _ := h.get("", "/ui/coverage"); code != 401 {
		t.Fatal(code)
	}
	if code, _, _ := h.get(token, "/ui/chain"); code != 400 {
		t.Fatal(code)
	}
	for _, ev := range h.recorded("audit.query") {
		if q, _ := ev[contract.FieldExtension].(map[string]any)["query"].(string); strings.Contains(q, token) || strings.Contains(q, "token=") {
			t.Fatalf("the grant was written to the log: %s", q)
		}
	}
}
