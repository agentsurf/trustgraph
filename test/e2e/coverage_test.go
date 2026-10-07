package e2e

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// The stage 7 human test, automated: the coverage manifest, a gap in a
// chain, a source that goes silent, a provisional pack that later becomes
// final, a late event, and a pack checked by the verifier.
func TestCoverageAndTime(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.env = append(c.env, "TRUSTGRAPH_PULL_INTERVAL=200ms", "TRUSTGRAPH_CHECK_EVERY=1s",
		"TRUSTGRAPH_SOURCE_SILENT_AFTER=4s", "TRUSTGRAPH_VOLUME_WINDOW=4s", "TRUSTGRAPH_DEFAULT_HORIZON=1s")
	mock := c.newMock()
	c.ok("auditd", "connector", "add", "--tenant", "acme", "--name", "idp", "--kind", "idp-audit", "--url", "http://"+mock.addr+"/idp/audit")
	declare := func(args ...string) string {
		return c.ok("auditd", append([]string{"coverage", "declare", "--tenant", "acme", "--by", "e2e"}, args...)...)
	}
	declare("--source", "agent-runtime", "--arrives", "sdk", "--intermittent", "--cannot-see", "what a tool did inside the system it called; anything not instrumented")
	declare("--source", "tool-gateway", "--arrives", "sdk", "--intermittent", "--systems", "salesforce")
	contains(t, declare("--source", "legacy-erp", "--arrives", "none", "--gap-reason", "no_audit_interface"), "manifest_version=4")
	c.start("all")
	c.startCollector()
	auditor := c.grantToken("--tenant", "acme", "--grantee", "auditor@acme.example", "--ttl", "1h")

	// Step 1: one entry per source: what it emits, how it arrives, what it cannot see, its delay.
	mock.record("idp", "grant", "grant_id=g-1", "subject=crm-helper", "subject_kind=agent", "permission=crm:write", "standing=true", "credential_id=cred-1")
	var cov string
	c.waitFor("the provider to be heard from", func() bool {
		_, cov = c.get(auditor, "/v1/coverage")
		return strings.Contains(cov, `"measured_delay"`) && strings.Contains(cov, `"heard_through"`)
	})
	contains(t, cov, `"manifest_version":4`, `"source_id":"idp"`, `"arrives":"connector"`, `"emits":["iam.grant"`, `"cannot_see":["permissions granted outside the identity provider"`,
		`"source_id":"legacy-erp"`, `"gap_reason":"no_audit_interface"`, `"state":"gap"`, `"source_id":"agent-runtime"`, `"state":"never_seen"`, `"own":true`)
	shown := c.ok("auditd", "coverage", "show", "--tenant", "acme")
	contains(t, shown, "coverage manifest version 4", "legacy-erp", "no data: no_audit_interface", "idp cannot see: whether a granted permission was used", "audit-connectors (the service's own)")

	// Step 2: a run whose tool call goes to the system with no audit interface.
	run := func(args ...string) map[string]string {
		out := map[string]string{}
		for _, line := range strings.Split(c.ok("audit-sample", append([]string{"agent"}, args...)...), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				out[k] = v
			}
		}
		return out
	}
	erp := run("--integration", "legacy-erp", "--credential", "cred-1")
	var chain string
	c.waitFor("the chain with its gap", func() bool {
		_, chain = c.get(auditor, "/v1/chains?event="+erp["tool_call_event"])
		return strings.Contains(chain, `"gap":true`) && strings.Contains(chain, `"class":"agent.run.end"`)
	})
	contains(t, chain, `"declared":true,"gap":true,"id":"gap:legacy-erp","manifest_version":4,"reason":"no_audit_interface","source_class":"absent","system":"legacy-erp"`,
		`"from":"`+erp["tool_call_event"]+`","id":"gap:`+erp["tool_call_event"]+`:legacy-erp","method":"coverage-manifest","to":"gap:legacy-erp"`)
	// A covered system shows no gap; one the manifest does not list shows one too.
	covered := run()
	unknown := run("--integration", "warehouse")
	c.waitFor("the other chains", func() bool {
		_, a := c.get(auditor, "/v1/chains?event="+covered["tool_call_event"])
		_, chain = c.get(auditor, "/v1/chains?event="+unknown["tool_call_event"])
		return strings.Contains(a, `"class":"agent.tool.result"`) && !strings.Contains(a, `"gap":true`) && strings.Contains(chain, `"gap":true`)
	})
	contains(t, chain, `"declared":false,"gap":true,"id":"gap:warehouse"`, `"reason":"not_enabled"`)
	// Fresh answers are provisional; once every horizon has passed they are final.
	c.waitFor("the chain to become final", func() bool {
		_, chain = c.get(auditor, "/v1/chains?event="+erp["tool_call_event"])
		return strings.Contains(chain, `"provisional":false`) && strings.Contains(chain, `"behind":[]`)
	})

	// Step 3: the provider stops answering. A silence finding names the source.
	c.stop(mock.cmd, syscall.SIGKILL)
	var findings string
	c.waitFor("the silence finding", func() bool {
		findings = c.ok("auditd", "findings", "--tenant", "acme")
		return strings.Contains(findings, "silent_source")
	})
	contains(t, findings, "source idp has gone quiet: it has not been heard from since", "(not_heard_from)")
	if strings.Contains(findings, "agent-runtime") || strings.Contains(findings, "tool-gateway") {
		t.Fatalf("an intermittent source raised a silence finding:\n%s", findings)
	}

	// Step 4: a pack requested meanwhile is provisional and names the source.
	period := "from=" + url.QueryEscape("2020-01-01T00:00:00Z") + "&to=" + url.QueryEscape(contract.FormatTime(time.Now()))
	// Past the pushed sources' one-second horizon, only the provider is behind.
	time.Sleep(1500 * time.Millisecond)
	code, first := c.get(auditor, "/v1/questions/attestation?"+period)
	if code != 200 {
		t.Fatalf("%d %s", code, first)
	}
	contains(t, first, `"provisional":true`, `"source_id":"idp","why":"it was last read too long ago`, `"kind":"silent_source"`, `"system":"legacy-erp"`, `"manifest_version":4`)
	packID := regexp.MustCompile(`"pack_id":"(pack_[0-9a-f]{32})"`).FindStringSubmatch(first)[1]
	packFile := filepath.Join(c.dir, "pack.json")
	os.WriteFile(packFile, []byte(first), 0o600)
	verified := c.ok("audit-verify", "--pack", packFile)
	contains(t, verified, "pack         "+packID, "question     attestation", "as of        20", "manifest     version 4", "legacy-erp", "no data: no_audit_interface",
		"PROVISIONAL  not yet final: still waiting on idp", "as anchored", "signature    valid, key ed25519:", "pack verification passed")

	// Step 5: the provider is back. Past the horizon the same period is final; the first pack is unchanged.
	mock.start()
	var second string
	c.waitFor("the pack to become final", func() bool {
		_, second = c.get(auditor, "/v1/questions/attestation?"+period)
		return strings.Contains(second, `"provisional":false`)
	})
	if strings.Contains(second, packID) {
		t.Fatal("the final pack has the provisional pack's id")
	}
	code, kept := c.get(auditor, "/v1/packs/"+packID)
	if code != 200 || kept != first {
		t.Fatalf("the first pack changed or is gone: %d", code)
	}
	finalFile := filepath.Join(c.dir, "final.json")
	os.WriteFile(finalFile, []byte(second), 0o600)
	contains(t, c.ok("audit-verify", "--pack", finalFile), "final        every source was complete through the end of the period", "pack verification passed")
	c.waitFor("the silence finding to be resolved", func() bool {
		return strings.Contains(c.ok("auditd", "findings", "--tenant", "acme", "--all"), "the source is reporting again")
	})

	// Step 6: a record an hour old arrives now. Today's chain has it; the earlier answer does not, and both are stable.
	earlier := url.QueryEscape(contract.FormatTime(time.Now()))
	mock.record("idp", "revoke", "--ago", "1h", "grant_id=g-1", "subject=crm-helper", "reason=access review")
	var now string
	c.waitFor("the late revocation to join the chain", func() bool {
		_, now = c.get(auditor, "/v1/chains?event="+erp["run_event"])
		return strings.Contains(now, `"class":"iam.revoke"`)
	})
	_, before := c.get(auditor, "/v1/chains?event="+erp["run_event"]+"&as_of="+earlier)
	_, beforeAgain := c.get(auditor, "/v1/chains?event="+erp["run_event"]+"&as_of="+earlier)
	if strings.Contains(before, "iam.revoke") || before != beforeAgain || !strings.Contains(before, `"class":"iam.grant"`) {
		t.Fatal("the answer as of before the late record arrived changed, or is not stable")
	}
	// The provider has now been seen to deliver an hour late: its horizon says so.
	c.waitFor("the measured delay", func() bool {
		_, cov = c.get(auditor, "/v1/coverage")
		return regexp.MustCompile(`"horizon_seconds":3[56]\d\d`).MatchString(cov)
	})

	// Step 7 and its failures: a changed pack, and a pack checked with only a public key.
	tampered := filepath.Join(c.dir, "tampered.json")
	os.WriteFile(tampered, []byte(strings.Replace(first, `"provisional":true`, `"provisional":false`, 1)), 0o600)
	if code, _, errOut := c.run("audit-verify", "--pack", tampered); code != 1 || !strings.Contains(errOut, "changed after it was made") || !strings.Contains(errOut, "pack verification FAILED") {
		t.Fatalf("a changed pack: exit %d %s", code, errOut)
	}
	// The tenant's public key, as published in the anchor.
	keyFile := c.files(filepath.Join("anchor", "t", c.vars["tenant_id"], "keys"))[0]
	if code, out, errOut := c.run("audit-verify", "--pack", packFile, "--public-key", keyFile, "--data-dir", filepath.Join(c.dir, "nowhere")); code != 0 || !strings.Contains(out, "pack verification passed") {
		t.Fatalf("a pack checked with only the public key: exit %d %s%s", code, out, errOut)
	}
	if code, _, _ := c.run("audit-verify", "--pack", filepath.Join(c.dir, "missing.json")); code != 2 {
		t.Fatalf("a missing pack file: exit %d", code)
	}

	// The manifest is versioned: a change is a new version, and the old pack still cites the old one.
	contains(t, declare("--source", "warehouse", "--arrives", "none", "--gap-reason", "out_of_scope", "--note", "not in this contract"), "manifest_version=5")
	_, cov = c.get(auditor, "/v1/coverage")
	contains(t, cov, `"manifest_version":5`, `"gap_reason":"out_of_scope"`)
	_, kept = c.get(auditor, "/v1/packs/"+packID)
	contains(t, kept, `"manifest_version":4`)
	contains(t, c.ok("auditd", "coverage", "versions", "--tenant", "acme"), "1  ", "connector add", "5  ", "e2e", "not in this contract")
	contains(t, c.ok("auditd", "coverage", "show", "--tenant", "acme", "--version", "4"), `"version": 4`, `"legacy-erp"`)
	contains(t, c.ok("auditd", "coverage", "remove", "--tenant", "acme", "--source", "warehouse", "--by", "e2e"), "manifest_version=6")
	for _, bad := range []struct {
		code int
		want string
		args []string
	}{
		{2, "needs --tenant, --source and --arrives", []string{"coverage", "declare", "--tenant", "acme"}},
		{1, "needs a reason, one of", []string{"coverage", "declare", "--tenant", "acme", "--source", "x", "--arrives", "none"}},
		{1, "must be one of sdk", []string{"coverage", "declare", "--tenant", "acme", "--source", "x", "--arrives", "post"}},
		{1, "has no source", []string{"coverage", "remove", "--tenant", "acme", "--source", "nothing"}},
		{1, "no version 99", []string{"coverage", "show", "--tenant", "acme", "--version", "99"}},
		{1, "not found", []string{"coverage", "show", "--tenant", "nobody"}},
	} {
		code, _, errOut := c.run("auditd", bad.args...)
		if code != bad.code || !strings.Contains(errOut, bad.want) {
			t.Fatalf("auditd %v: exit %d %q, want %d with %q", bad.args, code, errOut, bad.code, bad.want)
		}
	}
	// The evidence log, with packs stored beside it, still verifies.
	code, out, errOut := c.run("audit-verify")
	if code != 0 || !strings.Contains(out, "verification passed") {
		t.Fatalf("exit %d %s%s", code, out, errOut)
	}
}
