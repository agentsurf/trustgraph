package e2e

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// mockSources is the lab's mock identity provider and agent registry.
type mockSources struct {
	l    *lab
	addr string
	dir  string
	cmd  *exec.Cmd
}

func (l *lab) newMock() *mockSources {
	l.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		l.t.Fatal(err)
	}
	m := &mockSources{l: l, addr: ln.Addr().String(), dir: filepath.Join(l.dir, "mock")}
	ln.Close()
	m.start()
	return m
}

func (m *mockSources) start() {
	m.l.t.Helper()
	m.cmd = exec.Command(filepath.Join(bin, "audit-sample"), "mock", "--listen", m.addr, "--dir", m.dir)
	m.cmd.Stdout, m.cmd.Stderr = io.Discard, io.Discard
	if err := m.cmd.Start(); err != nil {
		m.l.t.Fatal(err)
	}
	m.l.procs = append(m.l.procs, m.cmd)
	m.l.waitFor("the mock sources to answer", func() bool {
		resp, err := http.Get("http://" + m.addr + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})
}

// record appends a record to one of the mock audit logs.
func (m *mockSources) record(feed, kind string, fields ...string) {
	m.l.t.Helper()
	m.l.ok("audit-sample", append([]string{"record", "--dir", m.dir, "--feed", feed, "--type", kind}, fields...)...)
}

func (l *lab) post(token, target, body string) (int, string) {
	l.t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+l.api+target, strings.NewReader(body))
	if err != nil {
		l.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		l.t.Fatalf("the read API is not reachable: %v", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func entityOf(body string) string {
	m := regexp.MustCompile(`"resolved":\{[^}]*"entity":"(ent_[0-9a-f]+)"`).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// The stage 6 human test, automated: two third parties' audit logs pulled by
// connectors, a chain that begins at the grant, an address that changes
// hands, orphans found unprompted, and an operator's override.
func TestIdentityAndConnectors(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.env = append(c.env, "TRUSTGRAPH_PULL_INTERVAL=200ms")
	mock := c.newMock()
	contains(t, c.ok("auditd", "connector", "add", "--tenant", "acme", "--name", "idp", "--kind", "idp-audit", "--url", "http://"+mock.addr+"/idp/audit"), "connector=idp", "source_id=idp")
	c.ok("auditd", "connector", "add", "--tenant", "acme", "--name", "agent-registry", "--kind", "agent-registry", "--url", "http://"+mock.addr+"/registry/audit", "--token", "s3cret-token")
	all := c.start("all")
	c.startCollector()
	auditor := c.grantToken("--tenant", "acme", "--grantee", "auditor@acme.example", "--ttl", "1h")
	operator := c.grantToken("--tenant", "acme", "--grantee", "ops@acme.example", "--ttl", "1h", "--operator", "--reason", "identity corrections")

	// Step 1: the provider's grants arrive, attested, with the provider as the source.
	mock.record("idp", "identifier.assigned", "--ago", "9600h", "subject=u-pat", "system=email", "identifier=pat@lab.example")
	mock.record("registry", "registered", "--ago", "7200h", "agent_id=crm-helper", "owner=pat@lab.example", "credential_id=cred-crm-helper")
	mock.record("idp", "grant", "--ago", "4800h", "grant_id=g-crm-write", "subject=crm-helper", "subject_kind=agent", "permission=crm:write", "standing=true", "credential_id=cred-crm-helper", "actor=it-admin@lab.example")
	mock.record("idp", "grant", "--ago", "4800h", "grant_id=g-crm-delete", "subject=crm-helper", "subject_kind=agent", "permission=crm:delete", "standing=true", "credential_id=cred-crm-admin")
	grants := c.waitIndexed(auditor, "/v1/events?class=iam.grant", 2)
	if strings.Count(grants, `"source_class":"attested"`) != 2 || strings.Count(grants, `"source_id":"idp"`) != 2 || strings.Contains(grants, `"source_class":"observed"`) {
		t.Fatalf("grants: %s", grants)
	}
	contains(t, grants, `"emitter_instance":"connector/idp"`, `"id":"it-admin@lab.example"`, `"id":"identity-provider","kind":"service"`)

	// Step 2: a run with a credential from that grant. The chain begins at the grant.
	out := c.ok("audit-sample", "agent", "--agent-id", "crm-helper", "--owner", "pat@lab.example", "--credential", "cred-crm-helper")
	run := regexp.MustCompile(`run_event=(\S+)`).FindStringSubmatch(out)[1]
	var chain string
	c.waitFor("the chain to reach the grant", func() bool {
		_, chain = c.get(auditor, "/v1/chains?event="+run)
		return strings.Contains(chain, `"class":"iam.grant"`) && strings.Contains(chain, `"class":"agent.identity.registered"`) && strings.Contains(chain, `"class":"agent.run.end"`)
	})
	contains(t, chain, `"method":"credential"`, `"asserted_by":"agent/credential@1"`, `"weakest_link":{"confidence":0.9,`, `"grant_id":"g-crm-write"`)
	if strings.Contains(chain, "g-crm-delete") {
		t.Fatal("a grant the run did not use is in its chain")
	}
	_, who := c.get(auditor, "/v1/resolution?system=idp&identifier=u-pat")
	pat := entityOf(who)
	if pat == "" {
		t.Fatalf("the provider's subject does not resolve: %s", who)
	}
	// The run's human and the agent's owner both resolve to Pat.
	contains(t, chain, `"resolved_principal":[{`, `"owner":{"active":true,"alias":"als_`, `"entity":"`+pat+`","named":"pat@lab.example"}`)
	// The runtime names the agent's system in its own words; the agent resolves all the same.
	contains(t, chain, `"id":"crm-helper","kind":"agent","system":"agent-registry"`, `"position":1,"source":"self:agent/registry@1 `)
	before := url.QueryEscape(contract.FormatTime(time.Now()))

	// Steps 3 and 4: the address goes to a new joiner. The earlier run still names Pat.
	mock.record("idp", "identifier.assigned", "subject=u-sam", "system=email", "identifier=pat@lab.example")
	var today string
	c.waitFor("the address to change hands", func() bool {
		_, today = c.get(auditor, "/v1/resolution?system=email&identifier=pat@lab.example")
		return entityOf(today) != "" && entityOf(today) != pat
	})
	if strings.Count(today, `"valid_from":`) != 3 || strings.Count(today, `"supersedes":`) != 1 || strings.Count(today, `"valid_to":`) != 1 {
		t.Fatalf("both bindings should be listed with their periods, and the first kept: %s", today)
	}
	_, then := c.get(auditor, "/v1/resolution?system=email&identifier=pat@lab.example&as_of="+before)
	if entityOf(then) != pat {
		t.Fatalf("as of before the change the address named %s", entityOf(then))
	}
	_, after := c.get(auditor, "/v1/chains?event="+run)
	contains(t, after, `"entity":"`+pat+`","named":"pat@lab.example"}`)
	if strings.Contains(after, entityOf(today)) {
		t.Fatal("the earlier run was re-attributed to the new holder of the address")
	}
	// The raw identifier in the evidence is what the source wrote.
	contains(t, after, `"id":"pat@lab.example","kind":"human"`)

	// Step 5: an agent with no owner is found without anyone asking.
	mock.record("registry", "registered", "agent_id=batch-bot", "credential_id=cred-batch-bot")
	var findings string
	c.waitFor("the orphan finding", func() bool {
		findings = c.ok("auditd", "findings", "--tenant", "acme")
		return strings.Contains(findings, "batch-bot")
	})
	contains(t, findings, "orphan_agent  nobody answers for agent batch-bot: the registry names no owner (no_owner)")
	if strings.Contains(findings, "crm-helper") {
		t.Fatalf("an agent with an active owner was called an orphan:\n%s", findings)
	}

	// Step 6: the owner leaves.
	mock.record("idp", "subject.deactivated", "subject=u-pat", "reason=left the company")
	c.waitFor("the second orphan finding", func() bool {
		findings = c.ok("auditd", "findings", "--tenant", "acme")
		return strings.Contains(findings, "crm-helper")
	})
	contains(t, findings, "nobody answers for agent crm-helper: its owner pat@lab.example has left (owner_departed)", "2 open findings")
	code, orphans := c.get(auditor, "/v1/questions/orphans")
	if code != 200 {
		t.Fatalf("%d %s", code, orphans)
	}
	contains(t, orphans, `"kind":"alert"`, `"agent_id":"batch-bot"`, `"reason":"no_owner"`, `"agent_id":"crm-helper"`, `"reason":"owner_departed"`)
	_, orphansThen := c.get(auditor, "/v1/questions/orphans?as_of="+before)
	if strings.Contains(orphansThen, "crm-helper") {
		t.Fatalf("as of before Pat left, the agent had an owner: %s", orphansThen)
	}

	// Step 7: the access review.
	code, review := c.get(auditor, "/v1/questions/access-review?subject=crm-helper")
	if code != 200 {
		t.Fatalf("%d %s", code, review)
	}
	contains(t, review, `"kind":"report"`, `"held_count":2`, `"never_used_count":1`, `"last_used":"`, `"never_used":true`, `"uses":1`)

	// Step 8: an operator's override. A read grant cannot make one.
	body := `{"entity":"` + pat + `","system":"email","identifier":"p.shah@old.example","reason":"Pat's address before the merger"}`
	if code, out := c.post(auditor, "/v1/resolution/overrides", body); code != 403 || !strings.Contains(out, `"reason":"not_operator"`) {
		t.Fatalf("%d %s", code, out)
	}
	if code, out := c.post(operator, "/v1/resolution/overrides", body); code != 202 {
		t.Fatalf("%d %s", code, out)
	}
	var bound string
	c.waitFor("the override to take effect", func() bool {
		_, bound = c.get(auditor, "/v1/resolution?identifier=p.shah@old.example")
		return entityOf(bound) == pat
	})
	alias := regexp.MustCompile(`"id":"(als_[0-9a-f]+)"`).FindStringSubmatch(bound)[1]
	contains(t, bound, `"source":"platform/override@1 `)
	// A second override names the alias it replaces; the first stays, superseded.
	sam := entityOf(today)
	body = `{"entity":"` + sam + `","system":"email","identifier":"p.shah@old.example","reason":"wrong person","supersedes":"` + alias + `"}`
	if code, out := c.post(operator, "/v1/resolution/overrides", body); code != 202 {
		t.Fatalf("%d %s", code, out)
	}
	c.waitFor("the second override to take effect", func() bool {
		_, bound = c.get(auditor, "/v1/resolution?identifier=p.shah@old.example")
		return entityOf(bound) == sam
	})
	contains(t, bound, `"id":"`+alias+`"`, `"supersedes":"`+alias+`"`, `"supersede_reason":"wrong person"`)
	overrides := c.waitIndexed(auditor, "/v1/events?class=resolution.override", 2)
	contains(t, overrides, `"id":"ops@acme.example"`, `"reason":"wrong person"`, `"source_id":"audit-api"`)

	// The service dies without warning while records keep arriving at the
	// sources. On restart the connectors resume: no gap, no duplicate.
	c.stop(all, syscall.SIGKILL)
	mock.record("idp", "grant", "grant_id=g-late-1", "subject=u-sam", "permission=crm:read", "standing=false")
	mock.record("idp", "revoke", "grant_id=g-crm-delete", "subject=crm-helper", "reason=never used")
	mock.record("idp", "grant", "grant_id=g-late-2", "subject=u-sam", "permission=crm:read", "standing=false")
	c.start("all")
	grants = c.waitIndexed(auditor, "/v1/events?class=iam.grant", 4)
	c.waitIndexed(auditor, "/v1/events?class=iam.revoke", 1)
	contains(t, c.waitSealed(), "verification passed")
	report := c.ok("auditd", "completeness", "--tenant", "acme")
	contains(t, report, "connector/idp", "connector/agent-registry", "every sequence is complete")
	_, review = c.get(auditor, "/v1/questions/access-review?subject=crm-helper")
	contains(t, review, `"held_count":1`, `"never_used_count":0`, `"revoked_count":1`)

	// A source that is down is retried, and the failure is said once.
	c.stop(mock.cmd, syscall.SIGKILL)
	c.waitFor("the connector failure to be logged", func() bool {
		return strings.Contains(c.logs["all"].String(), "connector failed; it will be retried")
	})
	time.Sleep(time.Second)
	if n := strings.Count(c.logs["all"].String(), `msg="connector failed; it will be retried" tenant=`+c.vars["tenant_id"]+` connector=idp`); n != 1 {
		t.Fatalf("the idp connector's failure was logged %d times since the restart, want once", n)
	}
	mock.record("idp", "grant", "grant_id=g-after-outage", "subject=u-sam", "permission=crm:read", "standing=false")
	mock.start()
	c.waitIndexed(auditor, "/v1/events?class=iam.grant", 5)
	contains(t, c.logs["all"].String(), "connector recovered")

	// The control commands.
	list := c.ok("auditd", "connector", "list", "--tenant", "acme")
	contains(t, list, "idp  idp-audit", "agent-registry  agent-registry", `position="9"`, "events=9")
	if strings.Contains(list, "s3cret-token") {
		t.Fatal("connector list printed the source's token")
	}
	contains(t, c.ok("auditd", "connector", "kinds"), "idp-audit", "agent-registry", "cannot see: whether a granted permission was used")
	for _, bad := range []struct {
		code int
		want string
		args []string
	}{
		{1, "already exists", []string{"connector", "add", "--tenant", "acme", "--name", "idp", "--kind", "idp-audit", "--url", "http://x"}},
		{1, "no connector of kind", []string{"connector", "add", "--tenant", "acme", "--name", "two", "--kind", "ldap", "--url", "http://x"}},
		{1, "not found", []string{"connector", "add", "--tenant", "nobody", "--name", "two", "--kind", "idp-audit", "--url", "http://x"}},
		{2, "needs --tenant, --name, --kind and --url", []string{"connector", "add", "--tenant", "acme"}},
		{1, "an operator grant needs a reason", []string{"grant", "create", "--tenant", "acme", "--grantee", "x", "--ttl", "1h", "--operator"}},
		{2, "not both", []string{"grant", "create", "--tenant", "acme", "--grantee", "x", "--ttl", "1h", "--operator", "--staff", "--reason", "r"}},
	} {
		code, _, errOut := c.run("auditd", bad.args...)
		if code != bad.code || !strings.Contains(errOut, bad.want) {
			t.Fatalf("auditd %v: exit %d %q, want %d with %q", bad.args, code, errOut, bad.code, bad.want)
		}
	}
	for _, bad := range [][]string{
		{"record", "--dir", mock.dir, "--feed", "ldap", "--type", "grant"},
		{"record", "--dir", mock.dir, "--feed", "idp", "--type", "grant", "no-equals-sign"},
		{"record", "--dir", mock.dir, "--feed", "idp", "--type", "grant", "--ago", "-1h"},
		{"mock"},
	} {
		if code, _, _ := c.run("audit-sample", bad...); code != 2 {
			t.Fatalf("audit-sample %v: exit %d, want 2", bad, code)
		}
	}

	// Aliases, like edges, are rebuilt from the evidence log: the answers are identical.
	asOf := url.QueryEscape(contract.FormatTime(time.Now()))
	c.waitSealed()
	answers := func() string {
		var all strings.Builder
		for _, target := range []string{
			"/v1/chains?event=" + run + "&as_of=" + asOf,
			"/v1/resolution?identifier=pat@lab.example&as_of=" + asOf,
			"/v1/resolution?identifier=p.shah@old.example&as_of=" + asOf,
			"/v1/questions/orphans?as_of=" + asOf,
			"/v1/questions/access-review?as_of=" + asOf,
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
	contains(t, c.waitSealed(), "verification passed")
}
