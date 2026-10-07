package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/access"
	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/db"
	"github.com/agentsurf/trustgraph/internal/identity"
	"github.com/agentsurf/trustgraph/internal/testkit"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

func (h *harness) post(token, target, body string) (int, map[string]any) {
	h.t.Helper()
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, r)
	v, err := contract.ParseJSON([]byte(strings.TrimSpace(rec.Body.String())))
	if err != nil {
		h.t.Fatalf("answer is not JSON: %v\n%s", err, rec.Body.String())
	}
	return rec.Code, v.(map[string]any)
}

// assign sends an identity provider's record that an identifier was given
// to a subject.
func (h *harness) assign(seq int, subject, system, identifier string, at time.Time) {
	h.t.Helper()
	d, err := audit.IamIdentifierAssigned(audit.IamIdentifierAssignedParams{
		Core:    audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "idp"}}, Outcome: "succeeded"},
		Subject: subject, SubjectKind: "human", System: system, Identifier: identifier,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	ev := testkit.Stamp(h.t, d, h.env.Tenant.ID, "idp-1", seq)
	ev[contract.FieldSourceID] = "idp"
	ev[contract.FieldEventTime] = contract.FormatTime(at)
	h.env.Send(h.t, h.gw, []map[string]any{ev})
}

// An operator's override is an event; it supersedes the alias and the old
// row stays. A read grant cannot make one, and one that cannot be recorded
// changes nothing.
func TestResolutionOverride(t *testing.T) {
	testkit.EachDB(t, func(t *testing.T, d *db.DB) {
		h := newHarness(t, d)
		start := h.clock.Now().Add(-30 * 24 * time.Hour)
		h.assign(1, "u-alice", "slack", "U123", start)
		h.assign(2, "u-bob", "email", "bob@corp.test", start)
		h.settle()
		alice := identity.EntityID(h.env.Tenant.ID, "idp", "u-alice")
		bob := identity.EntityID(h.env.Tenant.ID, "idp", "u-bob")
		reader := h.grant(access.New{})
		operator := h.grant(access.New{Kind: access.KindOperator, Grantee: "ops@corp.test", Reason: "fix a wrong mapping"})

		code, m, _ := h.get(reader, "/v1/resolution?system=slack&identifier=U123")
		resolved, _ := m["resolved"].(map[string]any)
		if code != 200 || resolved["entity"] != alice || resolved["active"] != true || len(m["history"].([]any)) != 1 {
			t.Fatalf("%d %v", code, m)
		}
		old := m["history"].([]any)[0].(map[string]any)["id"].(string)
		// The lookup is itself a recorded read.
		if n := len(h.recorded("audit.query")); n != 1 {
			t.Fatalf("%d reads recorded, want 1", n)
		}

		body := `{"entity":"` + bob + `","system":"slack","identifier":"U123","reason":"the directory had the wrong person","supersedes":"` + old + `","valid_from":"` + contract.FormatTime(start) + `"}`
		// Who may not, and what is not an override.
		if code, m := h.post(reader, "/v1/resolution/overrides", body); code != 403 || m["reason"] != "not_operator" {
			t.Fatalf("a read grant made an override: %d %v", code, m)
		}
		if code, m := h.post("", "/v1/resolution/overrides", body); code != 401 || m["reason"] != "no_grant" {
			t.Fatalf("%d %v", code, m)
		}
		for _, bad := range []string{
			`not json`,
			`{"entity":"` + bob + `","system":"slack","identifier":"U123"}`,
			`{"entity":"` + bob + `","system":"slack","identifier":"U123","reason":"x","relation":"friend-of"}`,
			`{"entity":"` + bob + `","system":"slack","identifier":"U123","reason":"x","surprise":1}`,
			`{"entity":"` + bob + `","system":"slack","identifier":"U123","reason":"x","valid_from":"yesterday"}`,
			`{"entity":"` + bob + `","system":"slack","identifier":"U123","reason":"x","valid_from":"2026-01-02T00:00:00Z","valid_to":"2026-01-01T00:00:00Z"}`,
		} {
			if code, m := h.post(operator, "/v1/resolution/overrides", bad); code != 400 || m["reason"] != "bad_request" {
				t.Fatalf("%s: %d %v", bad, code, m)
			}
		}
		if code, m := h.post(operator, "/v1/resolution/overrides", strings.Replace(body, bob, "ent_nobody", 1)); code != 404 {
			t.Fatalf("an override for an unknown entity: %d %v", code, m)
		}
		if code, m := h.post(operator, "/v1/resolution/overrides", strings.Replace(body, old, "als_nothing", 1)); code != 404 {
			t.Fatalf("an override of an unknown alias: %d %v", code, m)
		}
		// An override supersedes a binding of the same identifier, not some other alias.
		_, other, _ := h.get(reader, "/v1/resolution?system=email&identifier=bob@corp.test")
		otherAlias := other["history"].([]any)[0].(map[string]any)["id"].(string)
		if code, m := h.post(operator, "/v1/resolution/overrides", strings.Replace(body, old, otherAlias, 1)); code != 409 || m["reason"] != "different_binding" {
			t.Fatalf("an override that supersedes another identifier's alias: %d %v", code, m)
		}
		// Fail-closed: if the decision cannot be recorded, it is not made.
		h.store.FailNext(1)
		if code, m := h.post(operator, "/v1/resolution/overrides", body); code != 503 || m["reason"] != "not_recorded" {
			t.Fatalf("%d %v", code, m)
		}
		h.settle()
		if n := len(h.recorded("resolution.override")); n != 0 {
			t.Fatalf("%d overrides recorded before one was accepted", n)
		}
		if _, m, _ := h.get(reader, "/v1/resolution?system=slack&identifier=U123"); m["resolved"].(map[string]any)["entity"] != alice {
			t.Fatalf("a refused override changed the resolution: %v", m)
		}
		before := h.clock.Now()
		h.clock.Advance(time.Minute)

		code, m = h.post(operator, "/v1/resolution/overrides", body)
		if code != 202 || m["recorded"] != true {
			t.Fatalf("%d %v", code, m)
		}
		h.settle()
		events := h.recorded("resolution.override")
		if len(events) != 1 {
			t.Fatalf("%d override events, want 1", len(events))
		}
		ev := events[0]
		p := ev[contract.FieldPrincipal].([]any)[0].(map[string]any)
		ext := ev[contract.FieldExtension].(map[string]any)
		if p["id"] != "ops@corp.test" || ext["entity_id"] != bob || ext["supersedes"] != old || ext["reason"] != "the directory had the wrong person" || ev[contract.FieldAuthority] == nil {
			t.Fatalf("override event: %v", ev)
		}

		_, m, _ = h.get(reader, "/v1/resolution?system=slack&identifier=U123")
		history := m["history"].([]any)
		if m["resolved"].(map[string]any)["entity"] != bob || len(history) != 2 {
			t.Fatalf("after the override: %v", m)
		}
		first, second := history[0].(map[string]any), history[1].(map[string]any)
		if first["id"] != old || first["entity"] != alice || second["supersedes"] != old || second["entity"] != bob ||
			second["supersede_reason"] != "the directory had the wrong person" || !strings.HasPrefix(second["source"].(string), "platform/override@1 ") {
			t.Fatalf("history after the override: %v", history)
		}
		// As it was known before the override, the answer is the old one.
		_, m, _ = h.get(reader, "/v1/resolution?system=slack&identifier=U123&as_of="+contract.FormatTime(before))
		if m["resolved"].(map[string]any)["entity"] != alice {
			t.Fatalf("the answer as of before the override changed: %v", m)
		}
		// An override without a named alias ends whoever holds the identifier.
		code, _ = h.post(operator, "/v1/resolution/overrides", `{"entity":"`+alice+`","system":"email","identifier":"bob@corp.test","reason":"shared mailbox handed over"}`)
		if code != 202 {
			t.Fatal(code)
		}
		h.settle()
		_, m, _ = h.get(reader, "/v1/resolution?identifier=bob@corp.test")
		if m["resolved"].(map[string]any)["entity"] != alice || len(m["history"].([]any)) != 3 {
			t.Fatalf("after the second override: %v", m)
		}
		// Who answers for an agent can be decided by hand too: the new
		// owner's name is bound to the agent's entity.
		draft, err := audit.AgentIdentityRegistered(audit.AgentIdentityRegisteredParams{
			Core:    audit.Core{Principal: []audit.Principal{{Kind: "service", ID: "agent-registry"}}, Outcome: "succeeded"},
			AgentID: "helper", Owner: "nobody@corp.test", CredentialID: "c-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		reg := testkit.Stamp(t, draft, h.env.Tenant.ID, "registry-1", 1)
		h.env.Send(t, h.gw, []map[string]any{reg})
		h.settle()
		_, m, _ = h.get(reader, "/v1/resolution?system=agent&identifier=helper")
		helper := m["resolved"].(map[string]any)
		if owner := helper["owner"].(map[string]any); owner["named"] != "nobody@corp.test" || owner["entity"] != nil {
			t.Fatalf("the agent's owner before the override: %v", helper)
		}
		code, _ = h.post(operator, "/v1/resolution/overrides", `{"entity":"`+helper["entity"].(string)+`","system":"owner-ref","identifier":"bob@corp.test","relation":"owned-by","reason":"Bob took the agent over"}`)
		if code != 202 {
			t.Fatal(code)
		}
		h.settle()
		_, m, _ = h.get(reader, "/v1/resolution?system=agent&identifier=helper")
		if owner := m["resolved"].(map[string]any)["owner"].(map[string]any); owner["named"] != "bob@corp.test" || owner["entity"] != alice || owner["active"] != true {
			// bob@corp.test was handed to Alice by the override above.
			t.Fatalf("the agent's owner after the override: %v", m["resolved"])
		}
		// Ownership is not a binding of the identifier, and is not in its history.
		_, m, _ = h.get(reader, "/v1/resolution?identifier=nobody@corp.test")
		if len(m["history"].([]any)) != 0 {
			t.Fatalf("an owner reference is listed as a binding: %v", m["history"])
		}
		// Bad lookups.
		for _, target := range []string{"/v1/resolution", "/v1/resolution?identifier=x&at=noon", "/v1/resolution?identifier=x&extra=1"} {
			if code, _, _ := h.get(reader, target); code != 400 {
				t.Fatalf("%s: %d", target, code)
			}
		}
		if code, m, _ := h.get(reader, "/v1/resolution?identifier=nobody"); code != 200 || m["resolved"] != nil {
			t.Fatalf("%d %v", code, m)
		}
		if r := h.env.Verify(t); !r.OK() {
			t.Fatalf("verification: %v", r.Problems)
		}
	})
}
