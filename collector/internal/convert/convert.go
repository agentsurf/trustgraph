// Package convert moves between the collector's log data and audit events,
// so the collector components apply the same contract code as ingest.
package convert

import (
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// Events maps every log record to an event. See contract.DecodeRequest.
func Events(ld plog.Logs, jsonLines bool) ([]contract.Mapped, error) {
	raw, err := plogotlp.NewExportRequestFromLogs(ld).MarshalProto()
	if err != nil {
		return nil, err
	}
	var req collogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return contract.DecodeRequest(&req, jsonLines), nil
}

// Request encodes events as the bytes of an OTLP export request.
func Request(events []map[string]any) ([]byte, error) {
	req, err := contract.EncodeRequest(events)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(req)
}

// Logs turns events back into the collector's log data.
func Logs(events []map[string]any) (plog.Logs, error) {
	raw, err := Request(events)
	if err != nil {
		return plog.Logs{}, err
	}
	req := plogotlp.NewExportRequest()
	if err := req.UnmarshalProto(raw); err != nil {
		return plog.Logs{}, err
	}
	return req.Logs(), nil
}
