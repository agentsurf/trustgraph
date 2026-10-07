package contract

import (
	"os"
	"strings"
	"testing"

	"trustgraph/internal/registry"
)

func loadRegistry(t *testing.T) *registry.Registry {
	t.Helper()
	reg, probs := registry.Load("../../registry")
	if len(probs) > 0 {
		t.Fatalf("registry: %v", probs)
	}
	return reg
}

const validEvent = `{
  "id": "0199be2f-6a00-7c3a-9f41-2b6d8e0a1c55",
  "class": "audit.query",
  "class_version": 1,
  "tenant": "0199be00-0000-7000-8000-00000000ac3e",
  "source_id": "audit-api",
  "emitter_instance": "audit-api-7d9f",
  "emitter_seq": 1,
  "event_time": "2026-10-06T14:02:00.250Z",
  "principal": [{"kind": "human", "id": "alice@acme.test", "system": "okta"}, {"kind": "agent", "id": "agent-7"}],
  "action": "audit.query",
  "outcome": "attempted",
  "resource": "events",
  "authority": "grant-0042",
  "correlation": {"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "span_id": "00f067aa0ba902b7", "chain_id": "0199be2f-69ff-7000-8000-000000000001", "request_id": "r-1"},
  "payload_ref": "s3://bucket/key",
  "payload_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "redactions": ["extension.query"],
  "extension": {"query": "principal=alice", "scope": {"service": "crm"}}
}`

func parse(t *testing.T, s string) map[string]any {
	t.Helper()
	v, err := ParseJSON([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func TestValidEvent(t *testing.T) {
	if probs := ValidateEmitted(parse(t, validEvent), loadRegistry(t)); len(probs) > 0 {
		t.Fatalf("valid event refused: %v", probs)
	}
}

func TestInvalidEvents(t *testing.T) {
	reg := loadRegistry(t)
	cases := []struct {
		name   string
		change func(ev map[string]any)
		path   string
		want   string
	}{
		{"unregistered class", func(ev map[string]any) { ev["class"] = "made.up.thing" }, "class", "not a registered class"},
		{"unknown version", func(ev map[string]any) { ev["class_version"] = float64(9) }, "class_version", "no version 9"},
		{"missing class", func(ev map[string]any) { delete(ev, "class") }, "class", "required"},
		{"class not a string", func(ev map[string]any) { ev["class"] = float64(3) }, "class", "non-empty string"},
		{"missing id", func(ev map[string]any) { delete(ev, "id") }, "id", "required"},
		{"id not v7", func(ev map[string]any) { ev["id"] = "0199be2f-6a00-4c3a-9f41-2b6d8e0a1c55" }, "id", "UUIDv7"},
		{"missing tenant", func(ev map[string]any) { delete(ev, "tenant") }, "tenant", "required"},
		{"tenant not a uuid", func(ev map[string]any) { ev["tenant"] = "acme" }, "tenant", "lowercase UUID"},
		{"empty source", func(ev map[string]any) { ev["source_id"] = "" }, "source_id", "non-empty"},
		{"missing instance", func(ev map[string]any) { delete(ev, "emitter_instance") }, "emitter_instance", "required"},
		{"seq zero", func(ev map[string]any) { ev["emitter_seq"] = float64(0) }, "emitter_seq", "starts at 1"},
		{"seq fractional", func(ev map[string]any) { ev["emitter_seq"] = 1.5 }, "emitter_seq", "integer"},
		{"seq string", func(ev map[string]any) { ev["emitter_seq"] = "1" }, "emitter_seq", "integer"},
		{"time with offset", func(ev map[string]any) { ev["event_time"] = "2026-10-06T14:02:00+01:00" }, "event_time", "RFC 3339"},
		{"impossible time", func(ev map[string]any) { ev["event_time"] = "2026-13-40T14:02:00Z" }, "event_time", "RFC 3339"},
		{"bad outcome", func(ev map[string]any) { ev["outcome"] = "ok" }, "outcome", "one of"},
		{"missing action", func(ev map[string]any) { delete(ev, "action") }, "action", "required"},
		{"empty resource", func(ev map[string]any) { ev["resource"] = "" }, "resource", "non-empty"},
		{"authority not string", func(ev map[string]any) { ev["authority"] = true }, "authority", "non-empty"},
		{"missing principal", func(ev map[string]any) { delete(ev, "principal") }, "principal", "required"},
		{"empty principal", func(ev map[string]any) { ev["principal"] = []any{} }, "principal", "non-empty list"},
		{"principal kind", func(ev map[string]any) { ev["principal"] = []any{map[string]any{"kind": "robot", "id": "x"}} }, "principal[0].kind", "one of"},
		{"principal id", func(ev map[string]any) { ev["principal"] = []any{map[string]any{"kind": "human"}} }, "principal[0].id", "non-empty"},
		{"principal extra", func(ev map[string]any) {
			ev["principal"] = []any{map[string]any{"kind": "human", "id": "a", "email": "a@b"}}
		}, "principal[0].email", "not a principal field"},
		{"principal not object", func(ev map[string]any) { ev["principal"] = []any{"alice"} }, "principal[0]", "object"},
		{"stamped field", func(ev map[string]any) { ev["source_class"] = "observed" }, "source_class", "stamped at ingest"},
		{"stamped receipt", func(ev map[string]any) { ev["receipt_time"] = "2026-10-06T14:02:00Z" }, "receipt_time", "stamped at ingest"},
		{"unknown top field", func(ev map[string]any) { ev["kind"] = "custom" }, "kind", "not a core field"},
		{"missing extension", func(ev map[string]any) { delete(ev, "extension") }, "extension", "required"},
		{"extension not object", func(ev map[string]any) { ev["extension"] = "x" }, "extension", "object"},
		{"extension unknown field", func(ev map[string]any) { ev["extension"].(map[string]any)["extra"] = 1.0 }, "extension.extra", "not a field"},
		{"extension missing required", func(ev map[string]any) { delete(ev["extension"].(map[string]any), "scope") }, "extension.scope", "required"},
		{"extension wrong type", func(ev map[string]any) { ev["extension"].(map[string]any)["query"] = 7.0 }, "extension.query", "string"},
		{"extension bad timestamp", func(ev map[string]any) { ev["extension"].(map[string]any)["as_of"] = "yesterday" }, "extension.as_of", "RFC 3339"},
		{"payload ref alone", func(ev map[string]any) { delete(ev, "payload_hash") }, "payload_ref", "together"},
		{"payload hash form", func(ev map[string]any) { ev["payload_hash"] = "md5:abc" }, "payload_hash", "sha256"},
		{"redactions form", func(ev map[string]any) { ev["redactions"] = "all" }, "redactions", "list"},
		{"correlation extra", func(ev map[string]any) { ev["correlation"].(map[string]any)["session"] = "s" }, "correlation.session", "not a correlation field"},
		{"trace id form", func(ev map[string]any) { ev["correlation"].(map[string]any)["trace_id"] = "abc" }, "correlation.trace_id", "32"},
		{"span id zero", func(ev map[string]any) { ev["correlation"].(map[string]any)["span_id"] = "0000000000000000" }, "correlation.span_id", "16"},
		{"chain id form", func(ev map[string]any) { ev["correlation"].(map[string]any)["chain_id"] = "chain-1" }, "correlation.chain_id", "UUIDv7"},
		{"correlation not object", func(ev map[string]any) { ev["correlation"] = "x" }, "correlation", "object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev := parse(t, validEvent)
			c.change(ev)
			probs := ValidateEmitted(ev, reg)
			for _, p := range probs {
				if p.Path == c.path && strings.Contains(p.Message, c.want) {
					return
				}
			}
			t.Fatalf("want a problem at %q containing %q, got %v", c.path, c.want, probs)
		})
	}
}

func TestExtensionTypes(t *testing.T) {
	cls := &registry.Class{Name: "t.types", Version: 1, Fields: []registry.Field{
		{Name: "s", Type: registry.TypeString}, {Name: "i", Type: registry.TypeInteger},
		{Name: "n", Type: registry.TypeNumber}, {Name: "b", Type: registry.TypeBoolean},
		{Name: "ts", Type: registry.TypeTimestamp}, {Name: "e", Type: registry.TypeEnum, Values: []string{"a", "b"}},
		{Name: "p", Type: registry.TypePayloadRef}, {Name: "l", Type: registry.TypeStringList},
		{Name: "o", Type: registry.TypeObject},
	}}
	hash := "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	good := map[string]any{
		"s": "", "i": -3.0, "n": 1.25, "b": false, "ts": "2026-01-01T00:00:00Z", "e": "b",
		"p": map[string]any{"ref": "s3://x", "hash": hash}, "l": []any{"a"}, "o": map[string]any{},
	}
	p := &problems{}
	validateExtension(p, cls, good)
	if len(p.list) > 0 {
		t.Fatalf("good values refused: %v", p.list)
	}
	bad := map[string]any{
		"s": 1.0, "i": 1.5, "n": "1", "b": "false", "ts": "2026-01-01", "e": "c",
		"p": map[string]any{"ref": "s3://x"}, "l": []any{1.0}, "o": []any{},
	}
	p = &problems{}
	validateExtension(p, cls, bad)
	if len(p.list) != len(bad) {
		t.Fatalf("want %d problems, got %d: %v", len(bad), len(p.list), p.list)
	}
	for _, v := range []any{1e16, "9", nil} {
		if checkType(cls.Fields[1], v) == "" {
			t.Errorf("integer accepted %v", v)
		}
	}
	for _, v := range []any{
		map[string]any{"ref": "", "hash": hash},
		map[string]any{"ref": "x", "hash": "sha256:zz"},
		map[string]any{"ref": "x", "hash": hash, "extra": 1.0},
	} {
		if checkType(cls.Fields[6], v) == "" {
			t.Errorf("payload_ref accepted %v", v)
		}
	}
}

// The prose specs and the code must name the same things.
func TestSpecsCarryFrozenNames(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("../../docs/spec/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	check := func(doc, text string, names []string) {
		for _, n := range names {
			if !strings.Contains(text, "`"+n+"`") {
				t.Errorf("%s does not mention `%s`", doc, n)
			}
		}
	}
	core := read("core-contract.md")
	check("core-contract.md", core, EmitterFields)
	check("core-contract.md", core, IngestFields)
	check("core-contract.md", core, CorrelationFields)
	check("core-contract.md", core, Outcomes)
	check("core-contract.md", core, PrincipalKinds)
	check("core-contract.md", core, SourceClasses)
	for _, ce := range CloudEventsNames {
		check("core-contract.md", core, []string{ce})
	}
	check("otlp-mapping.md", read("otlp-mapping.md"), OTLPNames)
	check("correlation.md", read("correlation.md"), CorrelationNames)
	reg := read("registry-format.md")
	check("registry-format.md", reg, registry.FieldTypes)
	check("registry-format.md", reg, registry.RetentionClasses)
	if len(RetentionClasses) != len(registry.RetentionClasses) {
		t.Error("retention classes differ between contract and registry")
	}
}
