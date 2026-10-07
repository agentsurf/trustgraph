package e2e

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

func keyValues(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[k] = v
		}
	}
	return m
}

// The stage 8 human test, automated: the outbox, the join ladder from exact
// to inferred, a late contradiction and its correction, and calibration.
func TestEffectsAndInferredEdges(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.env = append(c.env, "TRUSTGRAPH_PULL_INTERVAL=200ms", "TRUSTGRAPH_CHECK_EVERY=5s")
	mock := c.newMock()
	c.ok("auditd", "connector", "add", "--tenant", "acme", "--name", "crm-vendor", "--kind", "vendor-audit", "--url", "http://"+mock.addr+"/vendor/audit")
	c.start("all")
	auditor := c.grantToken("--tenant", "acme", "--grantee", "auditor@acme.example", "--ttl", "1h")
	demoDB := filepath.Join(c.dir, "demo.db")
	outbox := func(how string) map[string]string {
		return keyValues(c.ok("audit-sample", "outbox", "--db", demoDB, how))
	}

	// The service commits a change while the collector is not even running.
	// The record is in its database, and is relayed when the collector starts.
	first := outbox("--commit")
	if first["transaction"] != "committed" || first["account_rows"] != "1" || first["outbox_rows"] != "1" {
		t.Fatalf("commit: %v", first)
	}
	c.startCollector()
	effects := c.waitIndexed(auditor, "/v1/events?class=record.effect&source=demo-ledger", 1)
	contains(t, effects, `"change_id":"`+first["change_id"]+`"`, `"id":"`+first["event_id"]+`"`, `"emitter_instance":"outbox/demo-ledger"`, `"emitter_seq":1`,
		`"source_class":"observed"`, `"fail_closed":true`, `"emitter_signature":`)

	// Step 2: a rollback leaves neither the change nor the event, and no hole in the sequence.
	rolled := outbox("--rollback")
	if rolled["transaction"] != "rolled-back" || rolled["account_rows"] != "0" || rolled["outbox_rows"] != "0" {
		t.Fatalf("rollback: %v", rolled)
	}
	second := outbox("--commit")
	effects = c.waitIndexed(auditor, "/v1/events?class=record.effect&source=demo-ledger", 2)
	contains(t, effects, `"change_id":"`+second["change_id"]+`"`, `"emitter_seq":2`)
	if strings.Contains(effects, rolled["change_id"]) || strings.Contains(effects, rolled["event_id"]) {
		t.Fatal("a rolled-back change produced an event")
	}
	// The collector dies; changes go on being committed; nothing is lost or doubled.
	c.killCollector()
	third := outbox("--commit")
	c.startCollector()
	effects = c.waitIndexed(auditor, "/v1/events?class=record.effect&source=demo-ledger", 3)
	contains(t, effects, `"change_id":"`+third["change_id"]+`"`, `"emitter_seq":3`)
	contains(t, c.ok("auditd", "completeness", "--tenant", "acme"), "outbox/demo-ledger", "every sequence is complete")

	agent := func(args ...string) map[string]string {
		return keyValues(c.ok("audit-sample", append([]string{"agent", "--mock-dir", mock.dir}, args...)...))
	}
	// The edge into the effect of a run's chain, once the effect has joined it.
	// The vendor's record and the runs' tool calls arrive by different
	// roads, so the link is re-made as each candidate arrives. want is what
	// the settled edge holds.
	effectEdge := func(run map[string]string, want string) (edge, chain string) {
		t.Helper()
		target := "/v1/chains?event=" + run["tool_call_event"]
		c.waitFor("the effect to join the chain with "+want, func() bool {
			_, chain = c.get(auditor, target)
			return strings.Contains(chain, `"change_id":"`+run["change_id"]+`"`) && strings.Contains(chain, want)
		})
		for _, e := range regexp.MustCompile(`\{"asserted_at":[^{}]*(\{[^{}]*\})?[^{}]*\}`).FindAllString(chain, -1) {
			if regexp.MustCompile(`"asserted_by":"agent/(native-reference|actor-time|fingerprint)@1"`).MatchString(e) {
				if edge != "" {
					t.Fatalf("the effect has two live parents:\n%s\n%s", edge, e)
				}
				edge = e
			}
		}
		return edge, chain
	}

	// Step 3: the vendor kept the request id. The last edge is exact.
	echo := agent("--vendor", "echo")
	edge, chain := effectEdge(echo, `"method":"native-reference"`)
	contains(t, edge, `"method":"native-reference"`, `"confidence":1,`, `"request_id":"`+echo["call_id"]+`"`)
	contains(t, chain, `"class":"record.effect"`, `"source_class":"attested"`, `"source_id":"crm-vendor"`, `"class":"approval.granted"`, `"weakest_link":{"confidence":1,`)

	// Step 4: the vendor kept only who and when; one tool call it could be.
	silent := agent("--vendor", "silent")
	edge, chain = effectEdge(silent, `"method":"actor-time"`)
	contains(t, edge, `"method":"actor-time"`, `"confidence":0.8,`, `"candidates":1`)
	id := regexp.MustCompile(`"id":"(edg_[0-9a-f]+)"`).FindStringSubmatch(edge)[1]
	contains(t, chain, `"weakest_link":{"confidence":0.8,"edge":"`+id+`","method":"actor-time"}`)

	// Step 5: five other runs by the same agent first: a visibly lower confidence.
	crowded := agent("--vendor", "silent", "--competing", "5")
	edge, _ = effectEdge(crowded, `"candidates":6`)
	contains(t, edge, `"method":"actor-time"`, `"confidence":0.1333`, `"candidates":6`)

	// Step 6: one other run; the inferred edge picks the later call. Then the
	// vendor's own trace arrives and names the earlier one.
	pair := agent("--vendor", "silent", "--competing", "1")
	inferred, _ := effectEdge(pair, `"candidates":2`)
	contains(t, inferred, `"method":"actor-time"`, `"confidence":0.4,`)
	// Everything received so far must be sealed and indexed before the
	// as-of answer is saved: the run's last events are still on their way.
	time.Sleep(3 * time.Second)
	noted := url.QueryEscape(contract.FormatTime(time.Now()))
	_, was := c.get(auditor, "/v1/chains?event="+pair["tool_call_event"]+"&as_of="+noted)
	time.Sleep(1200 * time.Millisecond)
	mock.record("vendor", "change", "system=salesforce", "record=account/42", "operation=updated", "change_id="+pair["change_id"],
		"actor="+pair["agent_id"], "actor_kind=agent", "request_id="+pair["other_call_id"])
	var findings string
	c.waitFor("the correction", func() bool {
		findings = c.ok("auditd", "findings", "--tenant", "acme")
		return strings.Contains(findings, "correction  event")
	})
	contains(t, findings, "by actor-time (confidence 0.40) and is now linked to", "by native-reference: the system's own record names request "+pair["other_call_id"], "earlier reads were answered with the old link")
	if strings.Contains(findings, " 0 earlier reads") {
		t.Fatalf("the correction does not cite the reads made on the old edge:\n%s", findings)
	}
	// Today the effect hangs off the other run's tool call, by an exact edge
	// that supersedes the inferred one.
	_, now := c.get(auditor, "/v1/chains?event="+pair["tool_call_event"])
	if strings.Contains(now, pair["change_id"]) {
		t.Fatal("the effect is still in the chain of the call that did not cause it")
	}
	_, coverage := c.get(auditor, "/v1/coverage")
	contains(t, coverage, `"kind":"correction"`)

	// Step 7: as of the time noted, the old inferred edge, exactly as before.
	_, then := c.get(auditor, "/v1/chains?event="+pair["tool_call_event"]+"&as_of="+noted)
	if then != was || !strings.Contains(then, `"method":"actor-time"`) {
		t.Fatal("the answer as of before the contradiction changed")
	}

	// Step 8: calibration. One inferred link was settled by an exact join, and it was wrong.
	report := c.ok("auditd", "calibration", "--tenant", "acme")
	if !regexp.MustCompile(`actor-time\s+3\s+1\s+0\s+0\.00\s+0\.40`).MatchString(report) || !regexp.MustCompile(`fingerprint\s+0\s+0\s+0\s+-`).MatchString(report) {
		t.Fatalf("calibration report:\n%s", report)
	}
	code, asked := c.get(auditor, "/v1/questions/calibration")
	if code != 200 {
		t.Fatalf("%d %s", code, asked)
	}
	contains(t, asked, `"kind":"report"`, `"accuracy":0,"cases":1,"correct":0,"links":3,"mean_stated_confidence":0.4,"method":"actor-time"`)

	// Rebuilt from the evidence log the answers are the same, and no second correction appears.
	asOf := url.QueryEscape(contract.FormatTime(time.Now()))
	answers := func() string {
		var all strings.Builder
		for _, target := range []string{
			"/v1/chains?event=" + pair["tool_call_event"] + "&as_of=" + asOf,
			"/v1/chains?event=" + crowded["tool_call_event"] + "&as_of=" + asOf,
			"/v1/chains?event=" + pair["tool_call_event"] + "&as_of=" + noted,
			"/v1/questions/calibration?as_of=" + asOf,
		} {
			_, body := c.get(auditor, target)
			all.WriteString(body)
		}
		return all.String()
	}
	var saved string
	c.waitFor("the views to catch up", func() bool {
		a := answers()
		time.Sleep(400 * time.Millisecond)
		saved = answers()
		return a == saved
	})
	contains(t, c.ok("auditd", "rebuild", "--tenant", "acme"), "index rebuilt")
	c.waitFor("the rebuilt views to give the same answers", func() bool { return answers() == saved })
	if all := c.ok("auditd", "findings", "--tenant", "acme", "--all"); strings.Count(all, "correction  event") != 1 {
		t.Fatalf("corrections after a rebuild, want 1:\n%s", all)
	}

	// What the commands refuse.
	for _, bad := range [][]string{
		{"outbox", "--db", demoDB}, {"outbox", "--db", demoDB, "--commit", "--rollback"},
		{"agent", "--vendor", "loud", "--mock-dir", mock.dir}, {"agent", "--competing", "2"}, {"agent", "--vendor", "echo", "--mock-dir", ""},
	} {
		if code, _, _ := c.run("audit-sample", bad...); code != 2 {
			t.Fatalf("audit-sample %v: exit %d, want 2", bad, code)
		}
	}
	code, out, errOut := c.run("audit-verify")
	if code != 0 || !strings.Contains(out, "verification passed") {
		t.Fatalf("exit %d %s%s", code, out, errOut)
	}
}
