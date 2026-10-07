// audit-sample is a small sample emitter for the lab. It stands in for a
// customer's service.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/ingest"
	"github.com/agentsurf/trustgraph/internal/otlpjson"
	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

const usage = `usage: audit-sample <command> [flags]

  emit    build events with the SDK and hand them to the local collector,
          as a service would
  agent   run a demo agent and tool gateway: an approval, a run, tool calls
          and their results, with the chain id carried into each call
  load    emit a steady stream through the SDK, keeping a ledger of what
          happened to each event; can lose or spoil chosen events on purpose
  account check a load's ledger against the evidence log: is every event
          the emitter issued sealed, refused or reported dropped?
  lines   print events as lines of JSON, for a service that writes its audit
          events to a file the collector reads
  mock    serve the audit logs of a mock identity provider and a mock agent
          registry, for the pull connectors to read
  record  append a record to one of the mock audit logs
  outbox  a demo service that writes a change and its audit event in one
          database transaction, and commits or rolls back
  send    post events straight to the ingest gateway (needs --direct)

Run "audit-sample <command> -h" for a command's flags.
`

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "emit" {
		return emit(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "agent" {
		return agentDemo(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "mock" {
		return mock(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "outbox" {
		return outbox(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "record" {
		return record(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "load" {
		return load(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "account" {
		return account(ctx, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "lines" {
		return lines(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "send" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("audit-sample send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	direct := fs.Bool("direct", false, "post straight to the ingest gateway, bypassing the collector")
	endpoint := fs.String("endpoint", envOr("TRUSTGRAPH_ENDPOINT", "http://127.0.0.1:4318"), "ingest gateway address [TRUSTGRAPH_ENDPOINT]")
	token := fs.String("token", os.Getenv("TRUSTGRAPH_TOKEN"), "emitter bearer token [TRUSTGRAPH_TOKEN]")
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id [TRUSTGRAPH_TENANT]")
	count := fs.Int("count", 10, "number of events to send, alternating sample.action and sample.view")
	rawClass := fs.String("raw-class", "", "send the events with this class name, bypassing the SDK; use it to send an unregistered class")
	asJSON := fs.Bool("json", false, "send OTLP as JSON instead of protobuf")
	instance := fs.String("instance", "", "emitter instance name (default: a new one per run)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	switch {
	case !*direct:
		fmt.Fprintln(stderr, "audit-sample: send posts straight to ingest and needs --direct; use emit to go through the collector")
		return 2
	case *token == "" || *tenant == "":
		fmt.Fprintln(stderr, "audit-sample: --token and --tenant are required (or TRUSTGRAPH_TOKEN and TRUSTGRAPH_TENANT)")
		return 2
	case *count < 1:
		fmt.Fprintln(stderr, "audit-sample: --count must be at least 1")
		return 2
	}
	if *instance == "" {
		*instance = "sample-" + contract.NewUUIDv7(time.Now())[24:]
	}

	events, err := build(*tenant, *instance, *count, *rawClass)
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	accepted, rejected, message, err := post(ctx, *endpoint, *token, events, *asJSON)
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	fmt.Fprintf(stdout, "sent %d, accepted %d, rejected %d\n", len(events), accepted, rejected)
	if rejected > 0 {
		fmt.Fprintf(stdout, "rejected because: %s\n", message)
	}
	return 0
}

// build makes count events with a sequence per class, as an SDK would.
func build(tenant, instance string, count int, rawClass string) ([]map[string]any, error) {
	who := []audit.Principal{{Kind: "human", ID: "alice@example.test", System: "okta"}, {Kind: "service", ID: "audit-sample"}}
	seq := map[string]int64{}
	var events []map[string]any
	for i := 0; i < count; i++ {
		var draft audit.Draft
		var err error
		if i%2 == 0 {
			amount := float64(10 + i)
			draft, err = audit.SampleAction(audit.SampleActionParams{
				Core:      audit.Core{Principal: who, Outcome: "succeeded", Resource: fmt.Sprintf("account-%d", i), Authority: "grant-sample"},
				Operation: "transfer", Amount: &amount,
			})
		} else {
			draft, err = audit.SampleView(audit.SampleViewParams{
				Core: audit.Core{Principal: who, Outcome: "succeeded"},
				Page: fmt.Sprintf("/accounts/%d", i),
			})
		}
		if err != nil {
			return nil, err
		}
		ev := draft.Map()
		if rawClass != "" {
			// Deliberately outside the SDK: this is how an unclassified
			// event would reach ingest.
			ev[contract.FieldClass] = rawClass
			ev[contract.FieldAction] = rawClass
		}
		class := ev[contract.FieldClass].(string)
		seq[class]++
		now := time.Now()
		ev[contract.FieldID] = contract.NewUUIDv7(now)
		ev[contract.FieldTenant] = tenant
		ev[contract.FieldSourceID] = "audit-sample"
		ev[contract.FieldEmitterInstance] = instance
		ev[contract.FieldEmitterSeq] = seq[class]
		ev[contract.FieldEventTime] = contract.FormatTime(now)
		events = append(events, ev)
	}
	return events, nil
}

func post(ctx context.Context, endpoint, token string, events []map[string]any, asJSON bool) (accepted, rejected int, message string, err error) {
	req, err := ingest.EncodeRequest(events)
	if err != nil {
		return 0, 0, "", err
	}
	var body []byte
	contentType := "application/x-protobuf"
	if asJSON {
		contentType = "application/json"
		body, err = otlpjson.EncodeRequest(req)
	} else {
		body, err = proto.Marshal(req)
	}
	if err != nil {
		return 0, 0, "", err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(endpoint, "/")+"/v1/logs", bytes.NewReader(body))
	if err != nil {
		return 0, 0, "", err
	}
	httpReq.Header.Set("Content-Type", contentType)
	httpReq.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(httpReq)
	if err != nil {
		return 0, 0, "", fmt.Errorf("ingest is not reachable at %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, 0, "", fmt.Errorf("ingest answered %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	out := &collogspb.ExportLogsServiceResponse{}
	if asJSON {
		out, err = otlpjson.DecodeResponse(raw)
	} else {
		err = proto.Unmarshal(raw, out)
	}
	if err != nil {
		return 0, 0, "", fmt.Errorf("ingest's answer could not be read: %w", err)
	}
	rejected = int(out.GetPartialSuccess().GetRejectedLogRecords())
	return len(events) - rejected, rejected, out.GetPartialSuccess().GetErrorMessage(), nil
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// emit is the path a real service takes: the SDK builds each event and hands
// it to the local collector.
func emit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-sample emit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	class := fs.String("class", "sample.action", "class to emit: sample.action (fail-closed) or sample.view (fail-open)")
	count := fs.Int("count", 1, "number of events")
	collector := fs.String("collector", envOr("TRUSTGRAPH_COLLECTOR", "http://127.0.0.1:4318"), "the local collector [TRUSTGRAPH_COLLECTOR]")
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id [TRUSTGRAPH_TENANT]")
	note := fs.String("note", "", "a sensitive value to put in sample.action's note field; the collector encrypts it")
	instance := fs.String("instance", "", "emitter instance name (default: a new one per run)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *class != "sample.action" && *class != "sample.view" && *class != "sample.metric" {
		fmt.Fprintln(stderr, "audit-sample: --class must be sample.action, sample.view or sample.metric")
		return 2
	}
	if *count < 1 {
		fmt.Fprintln(stderr, "audit-sample: --count must be at least 1")
		return 2
	}
	em, err := audit.NewEmitter(audit.Config{
		Tenant: *tenant, SourceID: "audit-sample", Endpoint: *collector, Instance: *instance,
		HeartbeatInterval: -1, // one final heartbeat at the end is enough for a short run
	})
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 2
	}
	who := []audit.Principal{{Kind: "human", ID: "alice@example.test", System: "okta"}, {Kind: "service", ID: "audit-sample"}}
	// One chain for the run, as one piece of work would have.
	ctx = audit.WithCorrelation(ctx, audit.NewChain())
	recorded, ran := 0, 0
	for i := 0; i < *count; i++ {
		if *class == "sample.view" {
			em.SampleView(ctx, audit.SampleViewParams{Core: audit.Core{Principal: who, Outcome: "succeeded"}, Page: fmt.Sprintf("/accounts/%d", i)})
			continue
		}
		if *class == "sample.metric" {
			// A sampled class: the collector keeps one in ten, by the class's published rule.
			em.SampleMetric(ctx, audit.SampleMetricParams{Core: audit.Core{Principal: who, Outcome: "succeeded"}, Name: "latency_ms", Value: float64(i % 100)})
			continue
		}
		p := audit.SampleActionParams{
			Core:      audit.Core{Principal: who, Outcome: "attempted", Resource: fmt.Sprintf("account-%d", i), Authority: "grant-sample"},
			Operation: "transfer",
		}
		if *note != "" {
			p.Note = note
		}
		// Fail-closed: record first, and act only if the record is safe.
		if err := em.SampleAction(ctx, p); err != nil {
			fmt.Fprintf(stderr, "audit-sample: %v\n", err)
			fmt.Fprintln(stdout, "the business action did NOT run")
			break
		}
		recorded++
		ran++
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	closeErr := em.Close(closeCtx)
	if *class == "sample.view" || *class == "sample.metric" {
		fmt.Fprintf(stdout, "handed off %d fail-open events, dropped %d\n", int64(*count)-em.Dropped(), em.Dropped())
		return 0
	}
	fmt.Fprintf(stdout, "recorded %d of %d fail-closed events; the business action ran %d times\n", recorded, *count, ran)
	if recorded < *count {
		return 1
	}
	if closeErr != nil {
		fmt.Fprintln(stderr, "audit-sample:", closeErr)
	}
	return 0
}

// lines prints events as one line of JSON each: the stdout convention.
func lines(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-sample lines", flag.ContinueOnError)
	fs.SetOutput(stderr)
	count := fs.Int("count", 1, "number of lines")
	tenant := fs.String("tenant", os.Getenv("TRUSTGRAPH_TENANT"), "tenant id [TRUSTGRAPH_TENANT]")
	instance := fs.String("instance", "", "emitter instance name (default: a new one per run)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *tenant == "" || *count < 1 {
		fmt.Fprintln(stderr, "audit-sample: lines needs --tenant (or TRUSTGRAPH_TENANT) and a --count of at least 1")
		return 2
	}
	if *instance == "" {
		*instance = "sample-lines-" + contract.NewUUIDv7(time.Now())[24:]
	}
	events, err := build(*tenant, *instance, *count, "")
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	for _, ev := range events {
		ev[contract.FieldSourceID] = "audit-sample-lines"
		line, err := contract.Canonicalize(ev)
		if err != nil {
			fmt.Fprintln(stderr, "audit-sample:", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s\n", line)
	}
	return 0
}
