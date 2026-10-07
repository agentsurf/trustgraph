package contract

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/agentsurf/trustgraph/internal/registry"
)

// Classes is what validation needs from the class registry.
type Classes interface {
	Has(name string) bool
	Lookup(name string, version int) (*registry.Class, bool)
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	uuidV7Re  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	timeRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`)
	hashRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	traceIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanIDRe  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sigKeyRe  = regexp.MustCompile(`^ed25519:[0-9a-f]{16}$`)
	sigRe     = regexp.MustCompile(`^[0-9a-f]{128}$`)
	envKeyRe  = regexp.MustCompile(`^x25519:[0-9a-f]{16}$`)
	base64Re  = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// IsUUIDv7 reports whether s is a lowercase UUID version 7.
func IsUUIDv7(s string) bool { return uuidV7Re.MatchString(s) }

// IsUUID reports whether s is a lowercase UUID of any version.
func IsUUID(s string) bool { return uuidRe.MatchString(s) }

// IsTimestamp reports whether s is an RFC 3339 UTC time ending in Z.
func IsTimestamp(s string) bool {
	if !timeRe.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// IsPayloadHash reports whether s is "sha256:" followed by 64 hex digits.
func IsPayloadHash(s string) bool { return hashRe.MatchString(s) }

type problems struct{ list []registry.Problem }

func (p *problems) add(path, format string, a ...any) {
	p.list = append(p.list, registry.Problem{Path: path, Message: fmt.Sprintf(format, a...)})
}

// ValidateEmitted checks an event as an emitter sends it: the core fields it
// must set, none of the fields ingest stamps, a registered class and version,
// and an extension that matches the class schema.
func ValidateEmitted(ev map[string]any, classes Classes) []registry.Problem {
	p := &problems{}
	known := map[string]bool{}
	for _, f := range EmitterFields {
		known[f] = true
	}
	stamped := map[string]bool{}
	for _, f := range IngestFields {
		stamped[f] = true
	}
	keys := make([]string, 0, len(ev))
	for k := range ev {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch {
		case stamped[k]:
			p.add(k, "is stamped at ingest; an emitter must not set it")
		case !known[k]:
			p.add(k, "is not a core field; class-specific data belongs in extension")
		}
	}

	if s, ok := reqString(p, ev, FieldID); ok && !IsUUIDv7(s) {
		p.add(FieldID, "must be a lowercase UUIDv7")
	}
	if s, ok := reqString(p, ev, FieldTenant); ok && !IsUUID(s) {
		p.add(FieldTenant, "must be a lowercase UUID")
	}
	reqString(p, ev, FieldSourceID)
	reqString(p, ev, FieldEmitterInstance)
	if n, ok := reqInteger(p, ev, FieldEmitterSeq); ok && n < 1 {
		p.add(FieldEmitterSeq, "starts at 1")
	}
	if s, ok := reqString(p, ev, FieldEventTime); ok && !IsTimestamp(s) {
		p.add(FieldEventTime, "must be an RFC 3339 UTC time ending in Z")
	}
	reqString(p, ev, FieldAction)
	if s, ok := reqString(p, ev, FieldOutcome); ok && !in(Outcomes, s) {
		p.add(FieldOutcome, "must be one of %s", strings.Join(Outcomes, ", "))
	}
	optString(p, ev, FieldResource)
	optString(p, ev, FieldAuthority)
	validatePrincipal(p, ev)
	validateCorrelation(p, ev)
	validatePayload(p, ev)
	validateSignature(p, ev)

	name, haveName := reqString(p, ev, FieldClass)
	version, haveVersion := reqInteger(p, ev, FieldClassVersion)
	ext, haveExt := ev[FieldExtension].(map[string]any)
	if _, present := ev[FieldExtension]; !present {
		p.add(FieldExtension, "is required (use {} when the class has no fields)")
	} else if !haveExt {
		p.add(FieldExtension, "must be an object")
	}
	if haveName {
		switch {
		case !classes.Has(name):
			p.add(FieldClass, "%q is not a registered class", name)
		case haveVersion:
			cls, ok := classes.Lookup(name, int(version))
			if !ok {
				p.add(FieldClassVersion, "class %s has no version %d", name, version)
			} else if haveExt {
				validateExtension(p, cls, ext, redactedFields(p, ev, cls))
			}
		}
	}
	return p.list
}

// redactedFields returns the extension fields the event says were redacted.
// Only a sensitive field of the class may be redacted.
func redactedFields(p *problems, ev map[string]any, cls *registry.Class) map[string]bool {
	out := map[string]bool{}
	list, _ := ev[FieldRedactions].([]any)
	for _, e := range list {
		path, _ := e.(string)
		name, ok := strings.CutPrefix(path, FieldExtension+".")
		if !ok || !in(cls.Sensitive, name) {
			p.add(FieldRedactions, "%q is not a sensitive field of %s v%d", path, cls.Name, cls.Version)
			continue
		}
		out[name] = true
	}
	return out
}

// IsEnvelope reports whether v is a redaction envelope: the encrypted form a
// sensitive field takes once the collector has redacted it.
func IsEnvelope(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 || m[EnvelopeAlg] != EnvelopeAlgorithm {
		return false
	}
	keyID, _ := m[EnvelopeKeyID].(string)
	data, _ := m[EnvelopeData].(string)
	return envKeyRe.MatchString(keyID) && len(data) >= 64 && base64Re.MatchString(data)
}

// RequireRedacted reports every sensitive field that is present in the clear.
// Ingest applies it: sensitive values are encrypted at the collector and must
// never reach the evidence log readable.
func RequireRedacted(ev map[string]any, cls *registry.Class) []registry.Problem {
	p := &problems{}
	ext, _ := ev[FieldExtension].(map[string]any)
	for _, name := range cls.Sensitive {
		if v, present := ext[name]; present && !IsEnvelope(v) {
			p.add(FieldExtension+"."+name, "is sensitive and arrived unencrypted; it must be redacted at the collector")
		}
	}
	return p.list
}

func validateSignature(p *problems, ev map[string]any) {
	v, present := ev[FieldEmitterSignature]
	if !present {
		return
	}
	m, ok := v.(map[string]any)
	keyID, _ := m[SigKeyID].(string)
	sig, _ := m[SigValue].(string)
	if !ok || len(m) != 2 || !sigKeyRe.MatchString(keyID) || !sigRe.MatchString(sig) {
		p.add(FieldEmitterSignature, "must hold exactly a key_id of ed25519: plus 16 hex digits and a sig of 128 hex digits")
	}
}

// validateExtension checks extension data against the class schema.
func validateExtension(p *problems, cls *registry.Class, ext map[string]any, redacted map[string]bool) {
	keys := make([]string, 0, len(ext))
	for k := range ext {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := cls.Field(k); !ok {
			p.add("extension."+k, "is not a field of %s v%d", cls.Name, cls.Version)
		}
	}
	for _, f := range cls.Fields {
		path := "extension." + f.Name
		v, present := ext[f.Name]
		if !present {
			if f.Required {
				p.add(path, "is required by %s v%d", cls.Name, cls.Version)
			}
			continue
		}
		if redacted[f.Name] {
			if !IsEnvelope(v) {
				p.add(path, "is listed in redactions, so it must be a redaction envelope")
			}
			continue
		}
		if msg := checkType(f, v); msg != "" {
			p.add(path, "%s", msg)
		}
	}
	for name := range redacted {
		if _, present := ext[name]; !present {
			p.add("extension."+name, "is listed in redactions but is not in the event")
		}
	}
}

func checkType(f registry.Field, v any) string {
	switch f.Type {
	case registry.TypeString:
		if _, ok := v.(string); !ok {
			return "must be a string"
		}
	case registry.TypeInteger:
		n, ok := v.(float64)
		if !ok || n != math.Trunc(n) || math.Abs(n) > MaxSafeInteger {
			return "must be an integer within the safe range"
		}
	case registry.TypeNumber:
		if _, ok := v.(float64); !ok {
			return "must be a number"
		}
	case registry.TypeBoolean:
		if _, ok := v.(bool); !ok {
			return "must be true or false"
		}
	case registry.TypeTimestamp:
		if s, ok := v.(string); !ok || !IsTimestamp(s) {
			return "must be an RFC 3339 UTC time ending in Z"
		}
	case registry.TypeEnum:
		if s, ok := v.(string); !ok || !in(f.Values, s) {
			return "must be one of " + strings.Join(f.Values, ", ")
		}
	case registry.TypePayloadRef:
		m, ok := v.(map[string]any)
		if !ok || len(m) != 2 {
			return `must be an object with exactly "ref" and "hash"`
		}
		ref, okRef := m["ref"].(string)
		hash, okHash := m["hash"].(string)
		if !okRef || ref == "" || !okHash || !IsPayloadHash(hash) {
			return `must hold a non-empty "ref" and a "hash" of sha256: plus 64 hex digits`
		}
	case registry.TypeStringList:
		a, ok := v.([]any)
		if !ok {
			return "must be a list of strings"
		}
		for _, e := range a {
			if _, ok := e.(string); !ok {
				return "must be a list of strings"
			}
		}
	case registry.TypeObject:
		if _, ok := v.(map[string]any); !ok {
			return "must be an object"
		}
	}
	return ""
}

func validatePrincipal(p *problems, ev map[string]any) {
	v, present := ev[FieldPrincipal]
	if !present {
		p.add(FieldPrincipal, "is required")
		return
	}
	a, ok := v.([]any)
	if !ok || len(a) == 0 {
		p.add(FieldPrincipal, "must be a non-empty list, from the originating actor to the one that acted")
		return
	}
	for i, e := range a {
		path := fmt.Sprintf("%s[%d]", FieldPrincipal, i)
		m, ok := e.(map[string]any)
		if !ok {
			p.add(path, "must be an object with kind and id")
			continue
		}
		for k := range m {
			if k != "kind" && k != "id" && k != "system" {
				p.add(path+"."+k, "is not a principal field")
			}
		}
		if kind, ok := m["kind"].(string); !ok || !in(PrincipalKinds, kind) {
			p.add(path+".kind", "must be one of %s", strings.Join(PrincipalKinds, ", "))
		}
		if id, ok := m["id"].(string); !ok || id == "" {
			p.add(path+".id", "must be a non-empty string, as the source wrote it")
		}
		if s, present := m["system"]; present {
			if str, ok := s.(string); !ok || str == "" {
				p.add(path+".system", "must be a non-empty string when present")
			}
		}
	}
}

func validateCorrelation(p *problems, ev map[string]any) {
	v, present := ev[FieldCorrelation]
	if !present {
		return
	}
	m, ok := v.(map[string]any)
	if !ok {
		p.add(FieldCorrelation, "must be an object")
		return
	}
	for k, val := range m {
		path := FieldCorrelation + "." + k
		if !in(CorrelationFields, k) {
			p.add(path, "is not a correlation field")
			continue
		}
		s, ok := val.(string)
		if !ok || s == "" {
			p.add(path, "must be a non-empty string")
			continue
		}
		switch k {
		case CorrTraceID:
			if !traceIDRe.MatchString(s) || s == strings.Repeat("0", 32) {
				p.add(path, "must be 32 lowercase hex digits, not all zero")
			}
		case CorrSpanID:
			if !spanIDRe.MatchString(s) || s == strings.Repeat("0", 16) {
				p.add(path, "must be 16 lowercase hex digits, not all zero")
			}
		case CorrChainID:
			if !IsUUIDv7(s) {
				p.add(path, "must be a lowercase UUIDv7")
			}
		}
	}
}

func validatePayload(p *problems, ev map[string]any) {
	ref, hasRef := ev[FieldPayloadRef]
	hash, hasHash := ev[FieldPayloadHash]
	if hasRef != hasHash {
		p.add(FieldPayloadRef, "payload_ref and payload_hash are set together or not at all")
	}
	if hasRef {
		if s, ok := ref.(string); !ok || s == "" {
			p.add(FieldPayloadRef, "must be a non-empty string")
		}
	}
	if hasHash {
		if s, ok := hash.(string); !ok || !IsPayloadHash(s) {
			p.add(FieldPayloadHash, "must be sha256: plus 64 lowercase hex digits")
		}
	}
	if v, present := ev[FieldRedactions]; present {
		a, ok := v.([]any)
		if !ok {
			p.add(FieldRedactions, "must be a list of field paths")
			return
		}
		for _, e := range a {
			if s, ok := e.(string); !ok || s == "" {
				p.add(FieldRedactions, "must be a list of field paths")
				return
			}
		}
	}
}

func reqString(p *problems, ev map[string]any, field string) (string, bool) {
	v, present := ev[field]
	if !present {
		p.add(field, "is required")
		return "", false
	}
	s, ok := v.(string)
	if !ok || s == "" {
		p.add(field, "must be a non-empty string")
		return "", false
	}
	return s, true
}

func optString(p *problems, ev map[string]any, field string) {
	if v, present := ev[field]; present {
		if s, ok := v.(string); !ok || s == "" {
			p.add(field, "must be a non-empty string when present")
		}
	}
}

func reqInteger(p *problems, ev map[string]any, field string) (int64, bool) {
	v, present := ev[field]
	if !present {
		p.add(field, "is required")
		return 0, false
	}
	n, ok := v.(float64)
	if !ok || n != math.Trunc(n) || math.Abs(n) > MaxSafeInteger {
		p.add(field, "must be an integer")
		return 0, false
	}
	return int64(n), true
}

func in(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
