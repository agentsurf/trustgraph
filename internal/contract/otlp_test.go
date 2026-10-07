package contract

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
)

func TestUUIDv7(t *testing.T) {
	now := time.UnixMilli(1791350000123).UTC()
	a, b := NewUUIDv7(now), NewUUIDv7(now)
	if !IsUUIDv7(a) || !IsUUIDv7(b) || a == b {
		t.Fatalf("%s %s", a, b)
	}
	got, err := UUIDv7Time(a)
	if err != nil || !got.Equal(now) {
		t.Fatalf("time %v err %v", got, err)
	}
	if later := NewUUIDv7(now.Add(time.Millisecond)); later <= a {
		t.Fatalf("ids do not sort by time: %s then %s", a, later)
	}
	if _, err := UUIDv7Time("not-a-uuid"); err == nil {
		t.Fatal("bad id accepted")
	}
	if s := FormatTime(time.Date(2026, 10, 6, 14, 2, 0, 250000000, time.FixedZone("x", 3600))); s != "2026-10-06T13:02:00.25Z" {
		t.Fatal(s)
	}
	if !IsTimestamp(FormatTime(now)) || !IsTimestamp(FormatTime(time.Unix(0, 1))) {
		t.Fatal("FormatTime output is not a contract timestamp")
	}
}

// An event survives the trip to OTLP and back exactly.
func TestOTLPRoundTrip(t *testing.T) {
	ev := parse(t, validEvent)
	res, rec, err := ToOTLP(ev)
	if err != nil {
		t.Fatal(err)
	}
	if rec.GetEventName() != "audit.query" || len(rec.GetTraceId()) != 16 || len(rec.GetSpanId()) != 8 {
		t.Fatalf("record %+v", rec)
	}
	back, err := FromOTLP(res, rec)
	if err != nil {
		t.Fatal(err)
	}
	// The wire carries nanoseconds, so the time is re-rendered.
	if back[FieldEventTime] != "2026-10-06T14:02:00.25Z" {
		t.Fatalf("event_time %v", back[FieldEventTime])
	}
	back[FieldEventTime] = ev[FieldEventTime]
	if !reflect.DeepEqual(ev, back) {
		a, _ := Canonicalize(ev)
		b, _ := Canonicalize(back)
		t.Fatalf("round trip changed the event\n was %s\n now %s", a, b)
	}
	if probs := ValidateEmitted(back, loadRegistry(t)); len(probs) > 0 {
		t.Fatalf("%v", probs)
	}
}

func TestOTLPMinimal(t *testing.T) {
	ev, err := FromOTLP(nil, &logspb.LogRecord{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 1 || ev[FieldExtension] == nil {
		t.Fatalf("an empty record should map to an empty extension only: %v", ev)
	}
	// It maps, and then validation refuses it.
	if probs := ValidateEmitted(ev, loadRegistry(t)); len(probs) == 0 {
		t.Fatal("an empty record passed validation")
	}
}

func TestOTLPRefusals(t *testing.T) {
	str := func(s string) *commonpb.AnyValue {
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
	}
	cases := map[string]*logspb.LogRecord{
		"not part of the contract": {Attributes: []*commonpb.KeyValue{{Key: "http.method", Value: str("GET")}}},
		"more than once":           {Attributes: []*commonpb.KeyValue{{Key: OTLPAttrID, Value: str("a")}, {Key: OTLPAttrID, Value: str("b")}}},
		"bytes values":             {Attributes: []*commonpb.KeyValue{{Key: OTLPAttrID, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{1}}}}}},
		"outside the safe range":   {Attributes: []*commonpb.KeyValue{{Key: OTLPAttrSeq, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 1 << 60}}}}},
		"not finite":               {Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: math.Inf(1)}}},
		"key \"k\" appears":        {Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{Values: []*commonpb.KeyValue{{Key: "k", Value: str("1")}, {Key: "k", Value: str("2")}}}}}},
	}
	for want, rec := range cases {
		if _, err := FromOTLP(&resourcepb.Resource{}, rec); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	for name, ev := range map[string]map[string]any{
		"bad time":  {FieldEventTime: "yesterday"},
		"bad trace": {FieldCorrelation: map[string]any{CorrTraceID: "zz"}},
		"bad span":  {FieldCorrelation: map[string]any{CorrSpanID: "zz"}},
		"bad value": {FieldAction: struct{}{}},
		"bad ext":   {FieldExtension: map[string]any{"x": []any{struct{}{}}}},
	} {
		if _, _, err := ToOTLP(ev); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Values of every kind map both ways.
	ev := map[string]any{FieldExtension: map[string]any{"s": "x", "b": true, "i": 3.0, "f": 1.5, "n": nil, "l": []any{"a", 2.0}, "o": map[string]any{"k": false}}}
	res, rec, err := ToOTLP(ev)
	if err != nil {
		t.Fatal(err)
	}
	back, err := FromOTLP(res, rec)
	if err != nil || !reflect.DeepEqual(back, ev) {
		t.Fatalf("%v %v", back, err)
	}
	for _, v := range []any{int(4), int64(5)} {
		if a, err := toAny(v); err != nil || a.GetIntValue() == 0 {
			t.Errorf("%T not carried as an integer", v)
		}
	}
}

func TestSortableTime(t *testing.T) {
	// As the contract writes them, these do not sort as text; made sortable, they do.
	inOrder := []string{"2026-10-06T14:02:00Z", "2026-10-06T14:02:00.000000001Z", "2026-10-06T14:02:00.25Z", "2026-10-06T14:02:00.5Z", "2026-10-06T14:02:01Z"}
	for i := 1; i < len(inOrder); i++ {
		a, b := SortableTime(inOrder[i-1]), SortableTime(inOrder[i])
		if !(a < b) || len(a) != 30 || !IsTimestamp(a) {
			t.Fatalf("%s then %s", a, b)
		}
	}
	if inOrder[0] < inOrder[2] {
		t.Fatal("the test no longer shows why sortable times are needed")
	}
	if SortableTime("not a time") != "not a time" {
		t.Fatal("an unparseable value should pass through")
	}
}
