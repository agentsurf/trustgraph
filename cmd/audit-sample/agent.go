package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

// agentDemo plays two instrumented services: an agent runtime and a tool
// gateway. The runtime records an approval, a run and each tool call; it
// passes the chain id and a request id into each call; the gateway records
// what came back under the same ids. Together they make one chain.
func agentDemo(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-sample agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	task := fs.String("task", "update-crm", "what the agent is asked to do")
	tools := fs.Int("tools", 1, "how many tool calls the run makes")
	deny := fs.Bool("deny", false, "have policy deny the tool call")
	repeat := fs.Int("repeat", 1, "how many runs to make")
	agentID := fs.String("agent-id", "", "the agent's id (default: a new agent, registered by this run)")
	owner := fs.String("owner", "alice@example.test", "the human who owns the agent and approves the work; empty registers an agent with no owner")
	toolName := fs.String("tool", "crm.update", "the tool the agent calls")
	integration := fs.String("integration", "salesforce", "the system the tool calls go to")
	vendor := fs.String("vendor", "", "have the mock system of record log the change the tool call makes: echo (it keeps the request id) or silent (it keeps only who and when)")
	competing := fs.Int("competing", 0, "with --vendor, make this many other runs by the same agent first, so the change could have come from any of them")
	mockDir := fs.String("mock-dir", os.Getenv("MOCK_DIR"), "where the mock sources keep their records [MOCK_DIR]")
	credential := fs.String("credential", "", "the credential the agent acts with, as the identity provider issued it; recorded on the run")
	collector := fs.String("collector", envOr("TRUSTGRAPH_COLLECTOR", "http://127.0.0.1:4318"), "the local collector [TRUSTGRAPH_COLLECTOR]")
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id [TRUSTGRAPH_TENANT]")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	switch {
	case *vendor != "" && *vendor != "echo" && *vendor != "silent":
		fmt.Fprintln(stderr, "audit-sample: --vendor is echo or silent")
		return 2
	case *vendor != "" && *mockDir == "":
		fmt.Fprintln(stderr, "audit-sample: --vendor needs --mock-dir (or MOCK_DIR): where the mock system of record keeps its log")
		return 2
	case *competing < 0 || (*competing > 0 && *vendor == ""):
		fmt.Fprintln(stderr, "audit-sample: --competing goes with --vendor and cannot be negative")
		return 2
	}
	if *vendor != "" {
		*repeat = *competing + 1
	}
	if *tools < 1 || *repeat < 1 {
		fmt.Fprintln(stderr, "audit-sample: --tools and --repeat must be at least 1")
		return 2
	}

	// The id of each event, by class, as the collector takes it.
	var mu sync.Mutex
	ids := map[string][]string{}
	trace := func(class string, _ int64, id string, err error) {
		if err == nil {
			mu.Lock()
			ids[class] = append(ids[class], id)
			mu.Unlock()
		}
	}
	newEmitter := func(source string) (*audit.Emitter, error) {
		return audit.NewEmitter(audit.Config{Tenant: *tenant, SourceID: source, Endpoint: *collector, HeartbeatInterval: -1, Trace: trace})
	}
	runtime, err := newEmitter("agent-runtime")
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}
	gateway, err := newEmitter("tool-gateway")
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}

	// The tool gateway: a separate service that knows only what arrives on
	// the wire. It reads the chain id and the request id from the headers.
	var seenChain []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tools/{tool}", func(w http.ResponseWriter, r *http.Request) {
		corr := audit.CorrelationFromHeaders(r.Header)
		corr.RequestID = r.Header.Get("Idempotency-Key")
		mu.Lock()
		seenChain = append(seenChain, corr.ChainID)
		mu.Unlock()
		gateway.AgentToolResult(audit.WithCorrelation(r.Context(), corr), audit.AgentToolResultParams{
			Core: audit.Core{
				Principal: []audit.Principal{{Kind: "agent", ID: r.Header.Get("X-Agent-Id")}, {Kind: "service", ID: "tool-gateway"}},
				Outcome:   "succeeded", Resource: "crm/account-42",
			},
			CallID: corr.RequestID, Tool: r.PathValue("tool"), Integration: *integration, Status: "succeeded",
		})
		w.WriteHeader(http.StatusOK)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	defer srv.Close()

	agent := *agentID
	failed := false
	fail := func(what string, err error) {
		fmt.Fprintf(stderr, "audit-sample: %s: %v\n", what, err)
		failed = true
	}
	human := []audit.Principal{{Kind: "human", ID: *owner, System: "okta"}}
	registrar := []audit.Principal{{Kind: "service", ID: "agent-registry"}}
	if agent == "" {
		agent = "crm-helper-" + hex.EncodeToString(randomBytes(3))
		// An agent with no owner is registered with an empty owner field: the
		// registry's own record of the fact.
		if err := runtime.AgentIdentityRegistered(ctx, audit.AgentIdentityRegisteredParams{
			Core:    audit.Core{Principal: registrar, Outcome: "succeeded", Resource: "agent/" + agent},
			AgentID: agent, Owner: *owner, CredentialID: "cred-" + agent,
		}); err != nil {
			fail("registering the agent", err)
		}
	}
	actors := []audit.Principal{{Kind: "agent", ID: agent, System: "agent-registry"}}
	if *owner != "" {
		actors = append(human, actors...)
	}

	var lastRun, lastChain string
	var callIDs []string
	for n := 0; n < *repeat && !failed; n++ {
		chain := audit.NewChain()
		runCtx := audit.WithCorrelation(ctx, chain)
		runID := "run-" + hex.EncodeToString(randomBytes(4))
		approval := "appr-" + hex.EncodeToString(randomBytes(4))
		lastRun, lastChain = runID, chain.ChainID

		if *owner != "" {
			if err := runtime.ApprovalGranted(runCtx, audit.ApprovalGrantedParams{
				Core:       audit.Core{Principal: human, Outcome: "allowed", Resource: "task/" + *task},
				ApprovalID: approval, Task: *task, AgentID: &agent,
			}); err != nil {
				fail("recording the approval", err)
				break
			}
		}
		start := audit.AgentRunStartParams{
			Core:  audit.Core{Principal: actors, Outcome: "succeeded", Authority: approval},
			RunID: runID, AgentID: agent, Task: task,
		}
		if *owner != "" {
			start.ApprovalID = &approval
		}
		if *credential != "" {
			start.CredentialID = credential
		}
		runtime.AgentRunStart(runCtx, start)

		status := "completed"
		for i := 0; i < *tools; i++ {
			call := chain.ForCall()
			callCtx := audit.WithCorrelation(ctx, call)
			decision, outcome := "allowed", "attempted"
			if *deny {
				decision, outcome = "denied", "denied"
			}
			tool := fmt.Sprintf("%s.%d", *toolName, i+1)
			if *tools == 1 {
				tool = *toolName
			}
			reason := "tool is on the allow-list for this agent"
			if *deny {
				reason = "tool is not on the allow-list for this agent"
			}
			if err := runtime.PolicyDecision(callCtx, audit.PolicyDecisionParams{
				Core:   audit.Core{Principal: actors, Outcome: decision, Resource: "tool/" + tool},
				Policy: "tool-allowlist", Decision: decision, RunID: &runID, CallID: &call.RequestID, Reason: &reason,
			}); err != nil {
				fail("recording the policy decision", err)
				break
			}
			arguments := fmt.Sprintf(`{"account":"42","field":"status","value":"run %s"}`, runID)
			sum := sha256.Sum256([]byte(arguments))
			// Fail-closed: the call is recorded before it is made.
			if err := runtime.AgentToolCall(callCtx, audit.AgentToolCallParams{
				Core:  audit.Core{Principal: actors, Outcome: outcome, Resource: "crm/account-42", Authority: approval},
				RunID: runID, CallID: call.RequestID, AgentID: agent, Tool: tool, Integration: *integration, Decision: decision,
				Arguments: &audit.PayloadRef{Ref: "mem://" + runID + "/arguments", Hash: "sha256:" + hex.EncodeToString(sum[:])},
			}); err != nil {
				fail("recording the tool call; it was not made", err)
				break
			}
			if *deny {
				status = "failed"
				break
			}
			// The integration call, carrying the chain id and using the
			// request id as its idempotency key.
			callIDs = append(callIDs, call.RequestID)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+"/tools/"+tool, strings.NewReader(arguments))
			call.Inject(req.Header)
			req.Header.Set("Idempotency-Key", call.RequestID)
			req.Header.Set("X-Agent-Id", agent)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				fail("calling the tool", err)
				break
			}
			resp.Body.Close()
		}
		runtime.AgentRunEnd(runCtx, audit.AgentRunEndParams{
			Core:  audit.Core{Principal: actors, Outcome: "succeeded"},
			RunID: runID, AgentID: agent, Status: status,
		})
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gateway.Close(closeCtx)
	runtime.Close(closeCtx)

	mu.Lock()
	defer mu.Unlock()
	last := func(class string) string {
		if list := ids[class]; len(list) > 0 {
			return list[len(list)-1]
		}
		return ""
	}
	fmt.Fprintf(stdout, "agent_id=%s\nrun_id=%s\nchain_id=%s\n", agent, lastRun, lastChain)
	if *vendor != "" && len(callIDs) > 0 && !failed {
		// The system of record logs the change the last call made. In echo
		// mode it kept the caller's request id; in silent mode it did not.
		change := "chg-" + hex.EncodeToString(randomBytes(4))
		rec := map[string]any{
			"type": "change", "system": *integration, "record": "account/42", "operation": "updated",
			"change_id": change, "actor": agent, "actor_kind": "agent",
		}
		if *vendor == "echo" {
			rec["request_id"] = callIDs[len(callIDs)-1]
		}
		if _, err := appendFeed(*mockDir, "vendor", rec); err != nil {
			fmt.Fprintln(stderr, "audit-sample: the mock system of record could not log the change:", err)
			return 1
		}
		fmt.Fprintf(stdout, "change_id=%s\nsystem=%s\ncall_id=%s\n", change, *integration, callIDs[len(callIDs)-1])
		if len(callIDs) > 1 {
			fmt.Fprintf(stdout, "other_call_id=%s\n", callIDs[0])
		}
	}
	for _, c := range []struct{ name, class string }{
		{"approval_event", "approval.granted"}, {"run_event", "agent.run.start"}, {"decision_event", "policy.decision"},
		{"tool_call_event", "agent.tool.call"}, {"tool_result_event", "agent.tool.result"},
	} {
		if id := last(c.class); id != "" {
			fmt.Fprintf(stdout, "%s=%s\n", c.name, id)
		}
	}
	// What the gateway read from the wire, to show the id survived the hop.
	if len(seenChain) > 0 {
		fmt.Fprintf(stdout, "gateway_saw_chain_id=%s\n", seenChain[len(seenChain)-1])
	}
	if failed {
		return 1
	}
	return 0
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("no randomness: " + err.Error())
	}
	return b
}
