package contract

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
)

// FromOTLP maps one OTLP log record to an event, as docs/spec/otlp-mapping.md
// defines. It only maps: the result still has to pass ValidateEmitted.
func FromOTLP(res *resourcepb.Resource, rec *logspb.LogRecord) (map[string]any, error) {
	ev := map[string]any{}
	if name := rec.GetEventName(); name != "" {
		ev[FieldClass] = name
	}
	for _, kv := range res.GetAttributes() {
		switch kv.GetKey() {
		case OTLPResourceSourceID:
			ev[FieldSourceID] = kv.GetValue().GetStringValue()
		case OTLPResourceEmitterInstance:
			ev[FieldEmitterInstance] = kv.GetValue().GetStringValue()
		}
	}
	if ns := rec.GetTimeUnixNano(); ns != 0 {
		ev[FieldEventTime] = FormatTime(time.Unix(0, int64(ns)))
	}
	corr := map[string]any{}
	if id := rec.GetTraceId(); len(id) > 0 {
		corr[CorrTraceID] = hex.EncodeToString(id)
	}
	if id := rec.GetSpanId(); len(id) > 0 {
		corr[CorrSpanID] = hex.EncodeToString(id)
	}
	direct := map[string]string{
		OTLPAttrID: FieldID, OTLPAttrClassVersion: FieldClassVersion, OTLPAttrTenant: FieldTenant,
		OTLPAttrSeq: FieldEmitterSeq, OTLPAttrPrincipal: FieldPrincipal, OTLPAttrAction: FieldAction,
		OTLPAttrOutcome: FieldOutcome, OTLPAttrResource: FieldResource, OTLPAttrAuthority: FieldAuthority,
		OTLPAttrPayloadRef: FieldPayloadRef, OTLPAttrPayloadHash: FieldPayloadHash,
		OTLPAttrRedactions: FieldRedactions,
	}
	sig := map[string]any{}
	for _, kv := range rec.GetAttributes() {
		v, err := fromAny(kv.GetValue())
		if err != nil {
			return nil, fmt.Errorf("attribute %s: %w", kv.GetKey(), err)
		}
		switch key := kv.GetKey(); key {
		case OTLPAttrChainID:
			corr[CorrChainID] = v
		case OTLPAttrRequestID:
			corr[CorrRequestID] = v
		case OTLPAttrSigKeyID:
			sig[SigKeyID] = v
		case OTLPAttrSig:
			sig[SigValue] = v
		default:
			field, ok := direct[key]
			if !ok {
				return nil, fmt.Errorf("attribute %s is not part of the contract", key)
			}
			if _, dup := ev[field]; dup {
				return nil, fmt.Errorf("attribute %s appears more than once", key)
			}
			ev[field] = v
		}
	}
	if len(corr) > 0 {
		ev[FieldCorrelation] = corr
	}
	if len(sig) > 0 {
		ev[FieldEmitterSignature] = sig
	}
	if body := rec.GetBody(); body != nil {
		v, err := fromAny(body)
		if err != nil {
			return nil, fmt.Errorf("body: %w", err)
		}
		ev[FieldExtension] = v
	} else {
		ev[FieldExtension] = map[string]any{}
	}
	return ev, nil
}

func fromAny(v *commonpb.AnyValue) (any, error) {
	switch t := v.GetValue().(type) {
	case nil:
		return nil, nil
	case *commonpb.AnyValue_StringValue:
		return t.StringValue, nil
	case *commonpb.AnyValue_BoolValue:
		return t.BoolValue, nil
	case *commonpb.AnyValue_IntValue:
		if t.IntValue > MaxSafeInteger || t.IntValue < -MaxSafeInteger {
			return nil, errors.New("integer is outside the safe range")
		}
		return float64(t.IntValue), nil
	case *commonpb.AnyValue_DoubleValue:
		if math.IsNaN(t.DoubleValue) || math.IsInf(t.DoubleValue, 0) {
			return nil, errors.New("number is not finite")
		}
		return t.DoubleValue, nil
	case *commonpb.AnyValue_ArrayValue:
		out := make([]any, 0, len(t.ArrayValue.GetValues()))
		for _, e := range t.ArrayValue.GetValues() {
			x, err := fromAny(e)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		return out, nil
	case *commonpb.AnyValue_KvlistValue:
		out := map[string]any{}
		for _, kv := range t.KvlistValue.GetValues() {
			if _, dup := out[kv.GetKey()]; dup {
				return nil, fmt.Errorf("key %q appears more than once", kv.GetKey())
			}
			x, err := fromAny(kv.GetValue())
			if err != nil {
				return nil, err
			}
			out[kv.GetKey()] = x
		}
		return out, nil
	}
	return nil, errors.New("bytes values are not part of the contract")
}

// ToOTLP maps an emitter-form event to its OTLP resource and log record. It is
// the inverse of FromOTLP for any event that passes ValidateEmitted.
func ToOTLP(ev map[string]any) (*resourcepb.Resource, *logspb.LogRecord, error) {
	res := &resourcepb.Resource{}
	rec := &logspb.LogRecord{}
	str := func(field string) string { s, _ := ev[field].(string); return s }
	if s := str(FieldSourceID); s != "" {
		res.Attributes = append(res.Attributes, kv(OTLPResourceSourceID, s))
	}
	if s := str(FieldEmitterInstance); s != "" {
		res.Attributes = append(res.Attributes, kv(OTLPResourceEmitterInstance, s))
	}
	rec.EventName = str(FieldClass)
	if s := str(FieldEventTime); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return nil, nil, fmt.Errorf("event_time: %w", err)
		}
		rec.TimeUnixNano = uint64(t.UnixNano())
	}
	attrs := []struct{ field, attr string }{
		{FieldID, OTLPAttrID}, {FieldClassVersion, OTLPAttrClassVersion}, {FieldTenant, OTLPAttrTenant},
		{FieldEmitterSeq, OTLPAttrSeq}, {FieldPrincipal, OTLPAttrPrincipal}, {FieldAction, OTLPAttrAction},
		{FieldOutcome, OTLPAttrOutcome}, {FieldResource, OTLPAttrResource}, {FieldAuthority, OTLPAttrAuthority},
		{FieldPayloadRef, OTLPAttrPayloadRef}, {FieldPayloadHash, OTLPAttrPayloadHash},
		{FieldRedactions, OTLPAttrRedactions},
	}
	for _, a := range attrs {
		v, ok := ev[a.field]
		if !ok {
			continue
		}
		av, err := toAny(v)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", a.field, err)
		}
		rec.Attributes = append(rec.Attributes, &commonpb.KeyValue{Key: a.attr, Value: av})
	}
	if corr, ok := ev[FieldCorrelation].(map[string]any); ok {
		if s, _ := corr[CorrTraceID].(string); s != "" {
			b, err := hex.DecodeString(s)
			if err != nil {
				return nil, nil, fmt.Errorf("trace_id: %w", err)
			}
			rec.TraceId = b
		}
		if s, _ := corr[CorrSpanID].(string); s != "" {
			b, err := hex.DecodeString(s)
			if err != nil {
				return nil, nil, fmt.Errorf("span_id: %w", err)
			}
			rec.SpanId = b
		}
		if s, _ := corr[CorrChainID].(string); s != "" {
			rec.Attributes = append(rec.Attributes, kv(OTLPAttrChainID, s))
		}
		if s, _ := corr[CorrRequestID].(string); s != "" {
			rec.Attributes = append(rec.Attributes, kv(OTLPAttrRequestID, s))
		}
	}
	if sig, ok := ev[FieldEmitterSignature].(map[string]any); ok {
		if s, _ := sig[SigKeyID].(string); s != "" {
			rec.Attributes = append(rec.Attributes, kv(OTLPAttrSigKeyID, s))
		}
		if s, _ := sig[SigValue].(string); s != "" {
			rec.Attributes = append(rec.Attributes, kv(OTLPAttrSig, s))
		}
	}
	if ext, ok := ev[FieldExtension]; ok {
		body, err := toAny(ext)
		if err != nil {
			return nil, nil, fmt.Errorf("extension: %w", err)
		}
		rec.Body = body
	}
	return res, rec, nil
}

func kv(key, value string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: key, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: value}}}
}

func toAny(v any) (*commonpb.AnyValue, error) {
	switch t := v.(type) {
	case nil:
		return &commonpb.AnyValue{}, nil
	case string:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: t}}, nil
	case bool:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: t}}, nil
	case int:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: int64(t)}}, nil
	case int64:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: t}}, nil
	case float64:
		// A whole number travels as an integer; both sides read it as the
		// same JSON number.
		if t == math.Trunc(t) && math.Abs(t) <= MaxSafeInteger {
			return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: int64(t)}}, nil
		}
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: t}}, nil
	case []any:
		arr := &commonpb.ArrayValue{}
		for _, e := range t {
			x, err := toAny(e)
			if err != nil {
				return nil, err
			}
			arr.Values = append(arr.Values, x)
		}
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: arr}}, nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		list := &commonpb.KeyValueList{}
		for _, k := range keys {
			x, err := toAny(t[k])
			if err != nil {
				return nil, err
			}
			list.Values = append(list.Values, &commonpb.KeyValue{Key: k, Value: x})
		}
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: list}}, nil
	}
	return nil, fmt.Errorf("cannot carry a %T", v)
}

// EncodeRequest wraps events in an OTLP export request, one resource per
// event, since each event names its own source and instance.
func EncodeRequest(events []map[string]any) (*collogspb.ExportLogsServiceRequest, error) {
	req := &collogspb.ExportLogsServiceRequest{}
	for i, ev := range events {
		res, rec, err := ToOTLP(ev)
		if err != nil {
			return nil, fmt.Errorf("event %d: %w", i, err)
		}
		req.ResourceLogs = append(req.ResourceLogs, &logspb.ResourceLogs{
			Resource:  res,
			ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{rec}}},
		})
	}
	return req, nil
}

// Mapped is one log record of a request, mapped to an event.
type Mapped struct {
	Event map[string]any
	// Err is set when the record cannot be mapped at all. Event then holds
	// only what could be read, for a refusal record.
	Err error
}

// DecodeRequest maps every log record of a request to an event. With
// jsonLines set, a record with no event name and a text body is read as an
// event written as one line of JSON: the stdout convention.
func DecodeRequest(req *collogspb.ExportLogsServiceRequest, jsonLines bool) []Mapped {
	var out []Mapped
	for _, rl := range req.GetResourceLogs() {
		for _, sl := range rl.GetScopeLogs() {
			for _, rec := range sl.GetLogRecords() {
				if line := rec.GetBody().GetStringValue(); jsonLines && rec.GetEventName() == "" && line != "" {
					v, err := ParseJSON([]byte(line))
					ev, ok := v.(map[string]any)
					if err == nil && !ok {
						err = errors.New("the line is not a JSON object")
					}
					if err != nil {
						out = append(out, Mapped{Event: map[string]any{}, Err: fmt.Errorf("stdout line: %w", err)})
						continue
					}
					out = append(out, Mapped{Event: ev})
					continue
				}
				ev, err := FromOTLP(rl.GetResource(), rec)
				if err != nil {
					ev = map[string]any{}
					if name := rec.GetEventName(); name != "" {
						ev[FieldClass] = name
					}
				}
				out = append(out, Mapped{Event: ev, Err: err})
			}
		}
	}
	return out
}
