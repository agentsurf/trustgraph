package redact

import (
	"reflect"
	"strings"
	"testing"

	"github.com/agentsurf/trustgraph/internal/contract"
)

func TestSealAndOpen(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{"a secret note", 12.5, true, []any{"a", "b"}, map[string]any{"ref": "s3://x", "hash": "sha256:00"}, ""} {
		env, err := Seal(pub, value)
		if err != nil {
			t.Fatal(err)
		}
		if !contract.IsEnvelope(env) {
			t.Fatalf("Seal did not produce an envelope: %v", env)
		}
		if s, ok := value.(string); ok && s != "" && strings.Contains(env[contract.EnvelopeData].(string), s) {
			t.Fatal("the envelope holds the value in the clear")
		}
		got, err := Open(pub, priv, env)
		if err != nil || !reflect.DeepEqual(got, value) {
			t.Fatalf("opened %v (%v), want %v", got, err, value)
		}
	}
	// The same value seals differently each time, so equal values cannot be matched.
	a, _ := Seal(pub, "same")
	b, _ := Seal(pub, "same")
	if a[contract.EnvelopeData] == b[contract.EnvelopeData] {
		t.Fatal("sealing is deterministic")
	}

	otherPub, otherPriv, _ := GenerateKey()
	if _, err := Open(otherPub, otherPriv, a); err == nil || !strings.Contains(err.Error(), "sealed to key") {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := Open(pub, otherPriv, a); err == nil || !strings.Contains(err.Error(), "cannot be opened") {
		t.Fatalf("wrong private key: %v", err)
	}
	if _, err := Open(pub, priv, "not an envelope"); err == nil {
		t.Fatal("opened a string")
	}
	tampered, _ := Seal(pub, "x")
	ct := tampered[contract.EnvelopeData].(string)
	tampered[contract.EnvelopeData] = ct[:10] + flip(ct[10:11]) + ct[11:]
	if _, err := Open(pub, priv, tampered); err == nil {
		t.Fatal("opened a tampered envelope")
	}

	back, err := DecodeKey(EncodeKey(pub) + "\n")
	if err != nil || *back != *pub {
		t.Fatal("key does not round trip")
	}
	for _, bad := range []string{"", "zz", "abcd"} {
		if _, err := DecodeKey(bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	if id := KeyID(pub); !strings.HasPrefix(id, "x25519:") || len(id) != 23 || id == KeyID(otherPub) {
		t.Fatal(id)
	}
}

func flip(s string) string {
	if s == "A" {
		return "B"
	}
	return "A"
}

func TestEvent(t *testing.T) {
	pub, priv, _ := GenerateKey()
	ev := map[string]any{contract.FieldExtension: map[string]any{"note": "secret", "operation": "transfer", "other": "also secret"}}
	n, err := Event(ev, []string{"note", "other", "absent"}, pub)
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	ext := ev[contract.FieldExtension].(map[string]any)
	if ext["operation"] != "transfer" || !contract.IsEnvelope(ext["note"]) || !contract.IsEnvelope(ext["other"]) {
		t.Fatalf("%v", ext)
	}
	if got := ev[contract.FieldRedactions]; !reflect.DeepEqual(got, []any{"extension.note", "extension.other"}) {
		t.Fatalf("redactions %v", got)
	}
	if v, _ := Open(pub, priv, ext["note"]); v != "secret" {
		t.Fatalf("opened %v", v)
	}
	// Running it again changes nothing: an envelope is not sealed twice.
	before := ext["note"].(map[string]any)[contract.EnvelopeData]
	if n, _ := Event(ev, []string{"note", "other"}, pub); n != 0 || ext["note"].(map[string]any)[contract.EnvelopeData] != before || len(ev[contract.FieldRedactions].([]any)) != 2 {
		t.Fatal("a second pass changed the event")
	}
	// Nothing sensitive present: the event is untouched.
	plain := map[string]any{contract.FieldExtension: map[string]any{"operation": "x"}}
	if n, _ := Event(plain, []string{"note"}, pub); n != 0 || plain[contract.FieldRedactions] != nil {
		t.Fatal("an event with nothing sensitive was changed")
	}
	if n, err := Event(map[string]any{}, []string{"note"}, pub); n != 0 || err != nil {
		t.Fatal("an event with no extension failed")
	}
}
