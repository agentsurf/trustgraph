// Package otlpjson reads and writes the JSON encoding of OTLP, in which trace
// and span ids are hex. The general protobuf JSON mapping would read them as
// base64, so it must not be used for OTLP.
package otlpjson

import (
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
)

// DecodeRequest reads a logs export request from OTLP JSON.
func DecodeRequest(body []byte) (*collogspb.ExportLogsServiceRequest, error) {
	pd := plogotlp.NewExportRequest()
	if err := pd.UnmarshalJSON(body); err != nil {
		return nil, err
	}
	raw, err := pd.MarshalProto()
	if err != nil {
		return nil, err
	}
	req := &collogspb.ExportLogsServiceRequest{}
	return req, proto.Unmarshal(raw, req)
}

// EncodeRequest writes a logs export request as OTLP JSON.
func EncodeRequest(req *collogspb.ExportLogsServiceRequest) ([]byte, error) {
	raw, err := proto.Marshal(req)
	if err != nil {
		return nil, err
	}
	pd := plogotlp.NewExportRequest()
	if err := pd.UnmarshalProto(raw); err != nil {
		return nil, err
	}
	return pd.MarshalJSON()
}

// EncodeResponse writes a logs export response as OTLP JSON.
func EncodeResponse(resp *collogspb.ExportLogsServiceResponse) ([]byte, error) {
	raw, err := proto.Marshal(resp)
	if err != nil {
		return nil, err
	}
	pd := plogotlp.NewExportResponse()
	if err := pd.UnmarshalProto(raw); err != nil {
		return nil, err
	}
	return pd.MarshalJSON()
}

// DecodeResponse reads a logs export response from OTLP JSON.
func DecodeResponse(body []byte) (*collogspb.ExportLogsServiceResponse, error) {
	pd := plogotlp.NewExportResponse()
	if err := pd.UnmarshalJSON(body); err != nil {
		return nil, err
	}
	raw, err := pd.MarshalProto()
	if err != nil {
		return nil, err
	}
	resp := &collogspb.ExportLogsServiceResponse{}
	return resp, proto.Unmarshal(raw, resp)
}
