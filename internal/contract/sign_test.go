package contract

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/agentsurf/trustgraph/internal/registry"
)

const envelopeData = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func envelope() map[string]any {
	return map[string]any{EnvelopeAlg: EnvelopeAlgorithm, EnvelopeKeyID: "x25519:0123456789abcdef", EnvelopeData: envelopeData}
}

func TestSignAndVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ev := parse(t, validEvent)
	if err := VerifySignature(ev, pub); !errors.Is(err, ErrWrongSigner) || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("unsigned event: %v", err)
	}
	if err := Sign(ev, priv); err != nil {
		t.Fatal(err)
	}
	if probs := ValidateEmitted(ev, loadRegistry(t)); len(probs) > 0 {
		t.Fatalf("a signed event does not fit the contract: %v", probs)
	}
	if err := VerifySignature(ev, pub); err != nil {
		t.Fatal(err)
	}
	// The collector signs the event as it maps from the wire, where the time
	// is carried in nanoseconds and re-rendered. That form survives the next
	// trip, and the stamps ingest adds.
	res, rec, err := ToOTLP(parse(t, validEvent))
	if err != nil {
		t.Fatal(err)
	}
	atCollector, _ := FromOTLP(res, rec)
	if err := Sign(atCollector, priv); err != nil {
		t.Fatal(err)
	}
	res, rec, _ = ToOTLP(atCollector)
	back, _ := FromOTLP(res, rec)
	back[FieldReceiptTime] = "2026-10-06T14:02:01Z"
	back[FieldSourceClass] = "observed"
	if err := VerifySignature(back, pub); err != nil {
		t.Fatalf("after the wire and ingest stamps: %v", err)
	}
	// Any change to the event breaks it.
	back[FieldOutcome] = "denied"
	if err := VerifySignature(back, pub); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("altered event: %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifySignature(ev, otherPub); !errors.Is(err, ErrWrongSigner) || !strings.Contains(err.Error(), "enrolled key is") {
		t.Fatalf("wrong key: %v", err)
	}
	ev[FieldEmitterSignature].(map[string]any)[SigValue] = "zz"
	if err := VerifySignature(ev, pub); err == nil {
		t.Fatal("non-hex signature accepted")
	}
	if id := SigningKeyID(pub); !sigKeyRe.MatchString(id) {
		t.Fatal(id)
	}

	reg := loadRegistry(t)
	for name, sig := range map[string]any{
		"not an object": "sig",
		"extra field":   map[string]any{SigKeyID: "ed25519:0123456789abcdef", SigValue: strings.Repeat("a", 128), "alg": "x"},
		"bad key id":    map[string]any{SigKeyID: "rsa:1", SigValue: strings.Repeat("a", 128)},
		"short sig":     map[string]any{SigKeyID: "ed25519:0123456789abcdef", SigValue: "abcd"},
	} {
		bad := parse(t, validEvent)
		bad[FieldEmitterSignature] = sig
		if probs := ValidateEmitted(bad, reg); len(probs) != 1 || probs[0].Path != FieldEmitterSignature {
			t.Errorf("%s: %v", name, probs)
		}
	}
}

func TestRedactionRules(t *testing.T) {
	cls := &registry.Class{Name: "t.secret", Version: 1, Sensitive: []string{"note"}, Fields: []registry.Field{
		{Name: "note", Type: registry.TypeString}, {Name: "plain", Type: registry.TypeString},
	}}
	check := func(ext map[string]any, redactions []any) []registry.Problem {
		ev := map[string]any{FieldExtension: ext}
		if redactions != nil {
			ev[FieldRedactions] = redactions
		}
		p := &problems{}
		validateExtension(p, cls, ext, redactedFields(p, ev, cls))
		return p.list
	}
	// In the clear, before the collector: fine.
	if probs := check(map[string]any{"note": "secret"}, nil); len(probs) != 0 {
		t.Fatalf("%v", probs)
	}
	// Redacted: an envelope, listed.
	if probs := check(map[string]any{"note": envelope()}, []any{"extension.note"}); len(probs) != 0 {
		t.Fatalf("%v", probs)
	}
	bad := []struct {
		name       string
		ext        map[string]any
		redactions []any
		want       string
	}{
		{"envelope not listed", map[string]any{"note": envelope()}, nil, "must be a string"},
		{"listed but in the clear", map[string]any{"note": "secret"}, []any{"extension.note"}, "must be a redaction envelope"},
		{"listed but absent", map[string]any{}, []any{"extension.note"}, "is not in the event"},
		{"not a sensitive field", map[string]any{"plain": envelope()}, []any{"extension.plain"}, "is not a sensitive field"},
		{"not an extension path", map[string]any{"note": "x"}, []any{"resource"}, "is not a sensitive field"},
	}
	for _, c := range bad {
		probs := check(c.ext, c.redactions)
		found := false
		for _, p := range probs {
			found = found || strings.Contains(p.Message, c.want)
		}
		if !found {
			t.Errorf("%s: want %q in %v", c.name, c.want, probs)
		}
	}

	for name, v := range map[string]any{
		"string":        "x",
		"wrong alg":     map[string]any{EnvelopeAlg: "rot13", EnvelopeKeyID: "x25519:0123456789abcdef", EnvelopeData: envelopeData},
		"bad key id":    map[string]any{EnvelopeAlg: EnvelopeAlgorithm, EnvelopeKeyID: "k1", EnvelopeData: envelopeData},
		"short data":    map[string]any{EnvelopeAlg: EnvelopeAlgorithm, EnvelopeKeyID: "x25519:0123456789abcdef", EnvelopeData: "AAAA"},
		"not base64":    map[string]any{EnvelopeAlg: EnvelopeAlgorithm, EnvelopeKeyID: "x25519:0123456789abcdef", EnvelopeData: strings.Repeat("!", 80)},
		"extra field":   map[string]any{EnvelopeAlg: EnvelopeAlgorithm, EnvelopeKeyID: "x25519:0123456789abcdef", EnvelopeData: envelopeData, "x": 1.0},
		"missing field": map[string]any{EnvelopeAlg: EnvelopeAlgorithm, EnvelopeKeyID: "x25519:0123456789abcdef"},
	} {
		if IsEnvelope(v) {
			t.Errorf("%s accepted as an envelope", name)
		}
	}
	if !IsEnvelope(envelope()) {
		t.Fatal("a good envelope was refused")
	}

	// Ingest's rule: nothing sensitive in the clear.
	if probs := RequireRedacted(map[string]any{FieldExtension: map[string]any{"note": "secret", "plain": "x"}}, cls); len(probs) != 1 || probs[0].Path != "extension.note" {
		t.Fatalf("%v", probs)
	}
	for _, ext := range []map[string]any{{"note": envelope()}, {"plain": "x"}, {}} {
		if probs := RequireRedacted(map[string]any{FieldExtension: ext}, cls); len(probs) != 0 {
			t.Fatalf("%v: %v", ext, probs)
		}
	}
}
