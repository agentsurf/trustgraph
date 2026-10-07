package e2e

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// The stage 5 human test, automated: an instrumented agent runtime and tool
// gateway, through the collector, into one chain.
func TestFirstAgentChain(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.start("all")
	c.startCollector()
	auditor := c.grantToken("--tenant", "acme", "--grantee", "auditor@acme.example", "--ttl", "1h")
	before := contract.FormatTime(time.Now())

	// Step 1: the demo prints the run id and the id of its tool call.
	run := map[string]string{}
	for _, line := range strings.Split(c.ok("audit-sample", "agent", "--task", "update-crm"), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			run[k] = v
		}
	}
	for _, k := range []string{"agent_id", "run_id", "chain_id", "approval_event", "run_event", "decision_event", "tool_call_event", "tool_result_event"} {
		if run[k] == "" {
			t.Fatalf("the demo did not print %s: %v", k, run)
		}
	}
	// The chain id survived the hop into the integration call.
	if run["gateway_saw_chain_id"] != run["chain_id"] {
		t.Fatalf("the gateway saw chain id %q, the runtime started %q", run["gateway_saw_chain_id"], run["chain_id"])
	}

	// Step 2: the chain from the tool call, as of now.
	var body string
	c.waitFor("the whole chain", func() bool {
		_, body = c.get(auditor, "/v1/chains?event="+run["tool_call_event"])
		return strings.Count(body, `"asserted_by":`) == 6
	})
	for _, class := range []string{"agent.identity.registered", "approval.granted", "agent.run.start", "policy.decision", "agent.tool.call", "agent.tool.result", "agent.run.end"} {
		contains(t, body, `"class":"`+class+`"`)
	}
	contains(t, body, `"confidence":1`, `"asserted_by":"agent/propagated-id@1"`, `"source_class":"observed"`)
	// Step 3: the weakest link, and a watermark per source.
	contains(t, body, `"weakest_link":{"confidence":1,`, `"source_id":"agent-runtime"`, `"source_id":"tool-gateway"`, `"received_through":"`)
	// The request id the runtime passed is the call id the gateway recorded.
	callID := regexp.MustCompile(`"call_id":"([^"]+)"`).FindAllStringSubmatch(body, -1)
	seen := map[string]int{}
	for _, m := range callID {
		seen[m[1]]++
	}
	if len(seen) != 1 || !strings.HasPrefix(callID[0][1], run["chain_id"]+".") {
		t.Fatalf("call ids in the chain: %v", seen)
	}
	// The arguments were referenced and hashed, not copied, and the
	// reference was encrypted at the collector.
	if strings.Contains(body, `"account":"42"`) || strings.Contains(body, "mem://") {
		t.Fatal("the tool arguments are readable in the chain")
	}

	// Step 4: as of before the run, the chain is empty and not an error.
	code, early := c.get(auditor, "/v1/chains?event="+run["tool_call_event"]+"&as_of="+url.QueryEscape(before))
	if code != 200 || !strings.Contains(early, `"nodes":[]`) || !strings.Contains(early, `"edges":[]`) {
		t.Fatalf("%d %s", code, early)
	}

	// Step 5: the incident question from the tool result.
	code, incident := c.get(auditor, "/v1/questions/incident?event="+run["tool_result_event"])
	if code != 200 {
		t.Fatalf("%d %s", code, incident)
	}
	contains(t, incident, `"question":"incident"`, `"consequence":{"description":`, `"kind":"investigation"`,
		`"authorising_humans":[{"class":"approval.granted","event":"`+run["approval_event"]+`"`, `"id":"alice@example.test"`,
		`"signature":"`+run["agent_id"]+`|crm.update|salesforce"`, `"same_signature":[]`)

	// The same agent runs again: the first chain is unchanged, and the
	// incident question now lists the other run.
	second := c.ok("audit-sample", "agent", "--agent-id", run["agent_id"])
	c.waitFor("the second run", func() bool {
		_, incident = c.get(auditor, "/v1/questions/incident?event="+run["tool_result_event"])
		return strings.Contains(incident, `"same_signature":[{`)
	})
	secondRun := regexp.MustCompile(`run_id=(\S+)`).FindStringSubmatch(second)[1]
	contains(t, incident, `"run_id":"`+secondRun+`"`)
	_, again := c.get(auditor, "/v1/chains?event="+run["tool_call_event"])
	if strings.Count(again, `"class":"agent.run.start"`) != 1 || strings.Contains(again, secondRun) {
		t.Fatal("another run of the same agent leaked into this run's chain")
	}

	// Step 6: a denied call. The chain ends at the denial.
	denied := map[string]string{}
	for _, line := range strings.Split(c.ok("audit-sample", "agent", "--deny"), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			denied[k] = v
		}
	}
	if denied["tool_result_event"] != "" {
		t.Fatal("a denied call produced a tool result")
	}
	c.waitFor("the denied chain", func() bool {
		_, body = c.get(auditor, "/v1/chains?event="+denied["tool_call_event"])
		return strings.Count(body, `"asserted_by":`) == 5
	})
	if strings.Contains(body, `"class":"agent.tool.result"`) || !strings.Contains(body, `"decision":"denied"`) {
		t.Fatalf("denied chain: %s", body)
	}

	// Two tool calls: two branches.
	two := c.ok("audit-sample", "agent", "--tools", "2")
	twoCall := regexp.MustCompile(`tool_call_event=(\S+)`).FindStringSubmatch(two)[1]
	c.waitFor("both branches", func() bool {
		_, body = c.get(auditor, "/v1/chains?event="+twoCall)
		return strings.Count(body, `"class":"agent.tool.result"`) == 2
	})
	if strings.Count(body, `"class":"agent.tool.call"`) != 2 {
		t.Fatalf("two tool calls should be two branches: %s", body)
	}

	// Step 7: rebuild the index and the edges; the chain is byte-identical.
	// Everything received up to the as-of time must be sealed and indexed
	// first: until then an as-of answer can still gain what is on its way.
	asOf := url.QueryEscape(contract.FormatTime(time.Now()))
	c.waitSealed()
	var saved string
	c.waitFor("the index to catch up", func() bool {
		_, a := c.get(auditor, "/v1/chains?event="+run["tool_call_event"]+"&as_of="+asOf)
		time.Sleep(400 * time.Millisecond)
		_, saved = c.get(auditor, "/v1/chains?event="+run["tool_call_event"]+"&as_of="+asOf)
		return a == saved
	})
	contains(t, c.ok("auditd", "rebuild", "--tenant", "acme"), "index rebuilt")
	_, rebuilt := c.get(auditor, "/v1/chains?event="+run["tool_call_event"]+"&as_of="+asOf)
	if saved != rebuilt || strings.Count(saved, `"asserted_by":`) != 6 {
		i := 0
		for i < len(saved) && i < len(rebuilt) && saved[i] == rebuilt[i] {
			i++
		}
		lo := max(0, i-150)
		t.Fatalf("the chain differs after a rebuild at byte %d (lengths %d and %d)\n was ...%s\n now ...%s", i, len(saved), len(rebuilt), saved[lo:min(len(saved), i+200)], rebuilt[lo:min(len(rebuilt), i+200)])
	}
	contains(t, c.waitSealed(), "verification passed")
}
