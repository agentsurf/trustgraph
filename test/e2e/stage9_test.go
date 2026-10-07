package e2e

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The stage 9 human test, automated: retention with a hold and tombstones,
// sampling by the class's rule, the new questions, the OCSF export,
// re-identification with two people, the pages and the columnar projection.
func TestRetentionAnalyticsAndExport(t *testing.T) {
	c := newCollectorLab(t, "5000")
	c.env = append(c.env, "TRUSTGRAPH_GRACE=1s")
	c.start("all")
	c.startCollector()
	auditor := c.grantToken("--tenant", "acme", "--grantee", "auditor@acme.example", "--ttl", "1h")
	count := func(target string) int {
		_, body := c.get(auditor, target)
		m := regexp.MustCompile(`"count":(\d+)`).FindStringSubmatch(body)
		if m == nil {
			return -1
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}

	// Sampling: a control class is kept whole at any volume; a sampled class is thinned by its rule.
	contains(t, c.ok("audit-sample", "emit", "--class", "sample.action", "--count", "60", "--note", "wire to 99-1234"), "recorded 60 of 60")
	c.ok("audit-sample", "emit", "--class", "sample.metric", "--count", "1000")
	c.waitFor("the control-class events", func() bool { return count("/v1/events?class=sample.action&limit=1000") == 60 })
	var kept int
	c.waitFor("the sampled events", func() bool {
		kept = count("/v1/events?class=sample.metric&limit=1000")
		time.Sleep(300 * time.Millisecond)
		return kept > 0 && kept == count("/v1/events?class=sample.metric&limit=1000")
	})
	if kept < 60 || kept > 150 {
		t.Fatalf("%d of 1000 sample.metric events were kept; its rule keeps one in ten", kept)
	}
	// The figure shows its rate; an exact count shows that it is exact.
	_, volume := c.get(auditor, "/v1/questions/volume")
	contains(t, volume, `"class":"sample.metric","counted":`+strconv.Itoa(kept)+`,"estimated":`+strconv.Itoa(kept*10)+`,"exact":false,"sampling_rate":0.1`,
		`"class":"sample.action","counted":60,"exact":true,"sampling_rate":1`)
	// The thinning is by rule, so it is not reported as loss.
	time.Sleep(3 * time.Second)
	if f := c.ok("auditd", "findings", "--tenant", "acme"); strings.Contains(f, "sample.metric") {
		t.Fatalf("sampled-out events were reported as lost:\n%s", f)
	}

	// Denials: a spike for one agent.
	denied := keyValues(c.ok("audit-sample", "agent", "--deny", "--repeat", "12"))
	calm := keyValues(c.ok("audit-sample", "agent"))
	var denials string
	c.waitFor("the denials", func() bool {
		_, denials = c.get(auditor, "/v1/questions/denials")
		return strings.Contains(denials, `"denied":12`)
	})
	contains(t, denials, `"kind":"alert"`, `"agent_id":"`+denied["agent_id"]+`","alert":true,"denied":12`, `"alerts":1`)
	// Drift: the calm agent, later, uses a tool it never used.
	time.Sleep(4 * time.Second)
	c.ok("audit-sample", "agent", "--agent-id", calm["agent_id"], "--tool", "crm.export")
	var drift string
	c.waitFor("the drift alert", func() bool {
		_, drift = c.get(auditor, "/v1/questions/drift?window=3s")
		return strings.Contains(drift, `"tool":"crm.export"`)
	})
	contains(t, drift, `"agent_id":"`+calm["agent_id"]+`"`, `"alerts":1`)
	if strings.Contains(drift, denied["agent_id"]) {
		t.Fatal("drift was reported for an agent that did nothing new")
	}
	// Attributable coverage: a share, and beside it the declared gaps.
	c.ok("auditd", "coverage", "declare", "--tenant", "acme", "--source", "legacy-erp", "--arrives", "none", "--gap-reason", "no_audit_interface")
	c.ok("audit-sample", "outbox", "--db", filepath.Join(c.dir, "demo.db"), "--commit")
	var share string
	c.waitFor("the effect", func() bool {
		_, share = c.get(auditor, "/v1/questions/attributable-coverage")
		return strings.Contains(share, `"effects":1`)
	})
	contains(t, share, `"kind":"report"`, `"attributable":0`, `"share":0`, `"declared_gaps":1`, `"system":"legacy-erp"`, `"sampling_rate":1`)
	_, standing := c.get(auditor, "/v1/questions/standing-access")
	contains(t, standing, `"standing":0`, `"sampling_rate":1`)

	// OCSF export, checked by the bundled validator.
	code, ocsf := c.get(auditor, "/v1/export?format=ocsf")
	if code != 200 || !strings.Contains(ocsf, `"class_name":"API Activity"`) {
		t.Fatalf("%d %s", code, ocsf[:min(len(ocsf), 300)])
	}
	ocsfFile := filepath.Join(c.dir, "day.ocsf.jsonl")
	os.WriteFile(ocsfFile, []byte(ocsf), 0o600)
	contains(t, c.ok("audit-verify", "--ocsf", ocsfFile), "API Activity", "OCSF validation passed")
	os.WriteFile(ocsfFile, []byte(strings.Replace(ocsf, `"class_uid":6003`, `"class_uid":1`, 1)), 0o600)
	if code, _, errOut := c.run("audit-verify", "--ocsf", ocsfFile); code != 1 || !strings.Contains(errOut, "OCSF validation FAILED") {
		t.Fatalf("a broken OCSF file: exit %d %s", code, errOut)
	}

	// Re-identification: its own grant, and a second person for a marked field.
	first := c.grantToken("--tenant", "acme", "--grantee", "investigator@acme.example", "--ttl", "1h", "--reidentify", "--reason", "case 7")
	second := c.grantToken("--tenant", "acme", "--grantee", "supervisor@acme.example", "--ttl", "1h", "--reidentify", "--reason", "case 7")
	_, actions := c.get(auditor, "/v1/events?class=sample.action&limit=1")
	if strings.Contains(actions, "99-1234") {
		t.Fatal("a read showed the sensitive value")
	}
	event := regexp.MustCompile(`"id":"([0-9a-f-]{36})"`).FindStringSubmatch(actions)[1]
	ask := `{"event":"` + event + `","field":"note","reason":"fraud case 7"}`
	if code, out := c.post(auditor, "/v1/reidentify", ask); code != 403 || !strings.Contains(out, "not_reidentify_grant") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := c.post(first, "/v1/reidentify", ask); code != 200 || !strings.Contains(out, `"value":"wire to 99-1234"`) {
		t.Fatalf("%d %s", code, out)
	}
	contains(t, c.ok("auditd", "two-person", "--tenant", "acme", "--class", "sample.action", "--field", "note"), "two_person=true")
	code, pending := c.post(first, "/v1/reidentify", ask)
	if code != 202 || !strings.Contains(pending, `"status":"pending"`) || strings.Contains(pending, "99-1234") {
		t.Fatalf("%d %s", code, pending)
	}
	request := regexp.MustCompile(`"request":"(rid_[0-9a-f-]+)"`).FindStringSubmatch(pending)[1]
	if code, out := c.post(second, "/v1/reidentify/"+request+"/approve", ""); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := c.post(first, "/v1/reidentify", ask); code != 200 || !strings.Contains(out, `"approved_by":"supervisor@acme.example"`) {
		t.Fatalf("%d %s", code, out)
	}
	var records string
	c.waitFor("both re-identifications to be recorded", func() bool {
		_, records = c.get(auditor, "/v1/events?class=audit.reidentify")
		return strings.Contains(records, `"count":2,`)
	})
	contains(t, records, `"approver":"supervisor@acme.example"`, `"id":"investigator@acme.example"`, `"reason":"fraud case 7"`)
	if code, _, errOut := c.run("auditd", "two-person", "--tenant", "acme", "--class", "sample.action", "--field", "operation"); code != 1 || !strings.Contains(errOut, "no sensitive field") {
		t.Fatalf("two-person on a field that is not sensitive: exit %d %s", code, errOut)
	}

	// The pages.
	code, page := c.get("", "/ui/chain?event="+calm["tool_call_event"]+"&token="+auditor)
	if code != 200 {
		t.Fatalf("%d %s", code, page)
	}
	contains(t, page, `<tr class="observed">`, `<tr class="derived">`, `<tr class="absent">`, `<span class="tag absent">absent</span>`, "agent.tool.call")
	code, page = c.get("", "/ui/coverage?token="+auditor)
	if code != 200 {
		t.Fatalf("%d", code)
	}
	contains(t, page, `<tr class="absent">`, "no data: no_audit_interface", `<tr class="derived">`)

	// Retention: a hold first, then the rule.
	contains(t, c.ok("auditd", "retention", "set", "--tenant", "acme", "--class", "execution", "--keep", "1s", "--by", "ops"), "rule_version=1")
	contains(t, c.ok("auditd", "retention", "show", "--tenant", "acme"), "control    kept whole", "execution  kept for 1s")
	hold := keyValues(c.ok("auditd", "hold", "place", "--tenant", "acme", "--from", "2020-01-01T00:00:00Z", "--to", "2099-01-01T00:00:00Z", "--reason", "litigation 42", "--by", "counsel"))
	time.Sleep(2 * time.Second)
	run := c.ok("auditd", "retention", "run", "--tenant", "acme", "--by", "ops")
	contains(t, run, "a legal hold covers it; the refusal is recorded", "removed 0 segments")
	if strings.Contains(run, "removed   ") {
		t.Fatalf("a segment under hold was removed:\n%s", run)
	}
	contains(t, c.ok("auditd", "hold", "release", "--tenant", "acme", "--id", hold["hold_id"], "--by", "counsel"), "released="+hold["hold_id"])
	run = c.ok("auditd", "retention", "run", "--tenant", "acme", "--by", "ops")
	contains(t, run, "a signed tombstone stands in its place", "kept under hold")
	if !regexp.MustCompile(`removed [1-9]\d* segments`).MatchString(run) || strings.Contains(run, "/seg/control/") {
		t.Fatalf("the retention run:\n%s", run)
	}
	// Step 3: the verifier accounts for the tombstones; they are not holes.
	var verified string
	c.waitFor("verification to pass", func() bool {
		code, out, _ := c.run("audit-verify")
		verified = out
		return code == 0
	})
	contains(t, verified, "tombstones   ", "each with a signed tombstone in its place", "verification passed")
	// The record of the refusal and of the deletion are in the log, and the control class is whole.
	var tombs string
	c.waitFor("the tombstone events", func() bool {
		_, tombs = c.get(auditor, "/v1/events?class=audit.tombstone&limit=1000")
		return strings.Contains(tombs, `"outcome":"denied"`) && strings.Contains(tombs, `"outcome":"succeeded"`)
	})
	contains(t, tombs, `"authority":"`+hold["hold_id"]+`"`, `"rule":"keep execution for 1s"`, `"id":"ops"`)
	if n := count("/v1/events?class=sample.action&limit=1000"); n != 60 {
		t.Fatalf("%d control-class events after retention, want all 60", n)
	}
	if n := count("/v1/events?class=sample.metric&limit=1000"); n != 0 {
		t.Fatalf("%d execution-class events are still indexed after their segments were removed", n)
	}
	for _, bad := range [][]string{
		{"retention", "set", "--tenant", "acme", "--class", "control", "--keep", "1h"},
		{"hold", "release", "--tenant", "acme", "--id", "hold_nothing"},
	} {
		if code, _, _ := c.run("auditd", bad...); code != 1 {
			t.Fatalf("auditd %v: exit %d, want 1", bad, code)
		}
	}
	// The columnar projection agrees with the index, and a rebuild copes with the removed segments.
	contains(t, c.ok("auditd", "rebuild", "--tenant", "acme"), "index rebuilt")
	c.waitFor("the columnar store to agree with the index", func() bool {
		code, out, _ := c.run("auditd", "project", "--tenant", "acme")
		return code == 0 && strings.Contains(out, "agree on all 6 fixed queries")
	})
}
