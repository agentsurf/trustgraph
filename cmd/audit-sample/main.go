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
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"trustgraph/internal/contract"
	"trustgraph/internal/ingest"
	"trustgraph/sdk/go/audit"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "send" {
		fmt.Fprintln(stderr, "usage: audit-sample send --direct [flags]")
		return 2
	}
	fs := flag.NewFlagSet("audit-sample send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	direct := fs.Bool("direct", false, "post straight to the ingest gateway (the collector path arrives at stage 2)")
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
		fmt.Fprintln(stderr, "audit-sample: the collector path arrives at stage 2; pass --direct")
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
		body, err = protojson.Marshal(req)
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
	var out collogspb.ExportLogsServiceResponse
	if asJSON {
		err = protojson.Unmarshal(raw, &out)
	} else {
		err = proto.Unmarshal(raw, &out)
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
