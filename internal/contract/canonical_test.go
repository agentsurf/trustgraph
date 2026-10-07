package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

type vector struct {
	Name      string `json:"name"`
	Input     string `json:"input"`
	Canonical string `json:"canonical"`
	SHA256    string `json:"sha256"`
	Refused   bool   `json:"refused"`
}

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("../../docs/spec/vectors/canonical.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) < 8 {
		t.Fatalf("only %d vectors", len(vs))
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			parsed, err := ParseJSON([]byte(v.Input))
			var got []byte
			if err == nil {
				got, err = Canonicalize(parsed)
			}
			if v.Refused {
				if err == nil {
					t.Fatalf("accepted, want refusal; got %s", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != v.Canonical {
				t.Fatalf("canonical form\n got %s\nwant %s", got, v.Canonical)
			}
			sum := sha256.Sum256(got)
			if h := hex.EncodeToString(sum[:]); h != v.SHA256 {
				t.Fatalf("hash %s, want %s", h, v.SHA256)
			}
			// Canonical output is a fixed point.
			again, err := ParseJSON(got)
			if err != nil {
				t.Fatal(err)
			}
			if c, _ := Canonicalize(again); string(c) != v.Canonical {
				t.Fatalf("not a fixed point: %s", c)
			}
		})
	}
}

func TestParseJSONRefuses(t *testing.T) {
	cases := map[string]string{
		"duplicate key":        `{"a":1,"a":2}`,
		"nested duplicate key": `{"a":{"b":1,"b":1}}`,
		"trailing data":        `{"a":1} {"b":2}`,
		"overflow":             `1e999`,
		"invalid utf-8":        "\"\xff\"",
		"empty":                ``,
		"not json":             `{a:1}`,
		"unterminated":         `{"a":`,
	}
	for name, in := range cases {
		if v, err := ParseJSON([]byte(in)); err == nil {
			t.Errorf("%s: accepted %q as %v", name, in, v)
		}
	}
}

func TestParseJSONAccepts(t *testing.T) {
	for _, in := range []string{`9007199254740993`, `123456789012345680000`, `1e30`, `"😀"`, `"a\\ud800"`, `[]`, `null`} {
		if _, err := ParseJSON([]byte(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestCanonicalizeGoValues(t *testing.T) {
	got, err := Canonicalize(map[string]any{"b": int64(2), "a": []string{"x"}, "c": 1.5, "d": 3, "e": json.Number("4.0")})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":["x"],"b":2,"c":1.5,"d":3,"e":4}`; string(got) != want {
		t.Fatalf("got %s want %s", got, want)
	}
	for name, v := range map[string]any{
		"NaN":            math.NaN(),
		"Inf":            math.Inf(1),
		"unsafe integer": int64(1) << 60,
		"bad utf-8":      "\xff",
		"struct":         struct{}{},
		"nested bad":     map[string]any{"k": []any{math.NaN()}},
	} {
		if _, err := Canonicalize(v); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Hash(map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if h, _ := Hash(map[string]any{}); !strings.HasPrefix(h, "44136fa3") {
		t.Fatalf("hash of {} is %s", h)
	}
}
