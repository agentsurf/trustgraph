package registry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodClass = `class: demo.thing
version: 1
owner: demo-team
retention_class: execution
fail_closed: false
sampling: {rate: 0.05, rule: head, rule_version: 1}
ocsf: null
extension:
  name:   {type: string, required: true}
  mode:   {type: enum, values: [a, b]}
  body:   {type: payload_ref}
sensitive: [body]
`

func write(t *testing.T, dir, rel, content string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func wantProblem(t *testing.T, probs []Problem, want string) {
	t.Helper()
	for _, p := range probs {
		if strings.Contains(p.String(), want) {
			return
		}
	}
	t.Fatalf("want a problem containing %q, got %v", want, probs)
}

func TestPlatformRegistry(t *testing.T) {
	reg, probs := Load("../../registry")
	if len(probs) > 0 {
		t.Fatalf("%v", probs)
	}
	want := []string{
		"audit.query", "audit.export", "audit.reidentify", "audit.staff_access",
		"audit.refusal", "audit.drop", "audit.tombstone", "audit.hold",
		"emitter.heartbeat", "resolution.override",
	}
	for _, name := range want {
		c, ok := reg.Latest(name)
		if !ok {
			t.Errorf("platform class %s is missing", name)
			continue
		}
		if c.Owner == "" || c.RetentionClass == "" {
			t.Errorf("%s lacks owner or retention class", name)
		}
	}
	if q, _ := reg.Latest("audit.query"); !q.FailClosed {
		t.Error("audit.query must be fail-closed: an unrecorded read is not served")
	}
	if !strings.HasPrefix(reg.Digest(), "sha256:") {
		t.Errorf("digest %q", reg.Digest())
	}
	if reg.Has("made.up.thing") {
		t.Error("unregistered class reported as registered")
	}
	if _, ok := reg.Lookup("audit.query", 2); ok {
		t.Error("unknown version found")
	}
}

func TestGoodClass(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "demo/thing.yaml", goodClass)
	reg, probs := Load(dir)
	if len(probs) > 0 {
		t.Fatalf("%v", probs)
	}
	c, _ := reg.Latest("demo.thing")
	if c.Sampling.None || c.Sampling.Rate != 0.05 || c.Sampling.Rule != "head" {
		t.Errorf("sampling %+v", c.Sampling)
	}
	if len(c.Fields) != 3 || c.Fields[0].Name != "name" || !c.Fields[0].Required || c.Fields[1].Required {
		t.Errorf("fields %+v", c.Fields)
	}
	if f, _ := c.Field("mode"); len(f.Values) != 2 {
		t.Errorf("enum values %+v", f)
	}
	if len(c.Sensitive) != 1 {
		t.Errorf("sensitive %v", c.Sensitive)
	}
	// Full class name as the file stem is also accepted.
	dir2 := t.TempDir()
	write(t, dir2, "platform/demo.thing.yaml", goodClass)
	if _, probs := Load(dir2); len(probs) > 0 {
		t.Fatalf("%v", probs)
	}
}

func TestBadClassFiles(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(goodClass, old) {
			t.Fatalf("fixture has no %q", old)
		}
		return strings.Replace(goodClass, old, new, 1)
	}
	cases := []struct{ name, content, want string }{
		{"missing owner", replace("owner: demo-team\n", ""), `missing required key "owner"`},
		{"missing retention", replace("retention_class: execution\n", ""), `missing required key "retention_class"`},
		{"missing fail_closed", replace("fail_closed: false\n", ""), `missing required key "fail_closed"`},
		{"missing sampling", replace("sampling: {rate: 0.05, rule: head, rule_version: 1}\n", ""), `missing required key "sampling"`},
		{"missing ocsf", replace("ocsf: null\n", ""), `missing required key "ocsf"`},
		{"missing sensitive", replace("sensitive: [body]\n", ""), `missing required key "sensitive"`},
		{"missing version", replace("version: 1\n", ""), `missing required key "version"`},
		{"empty owner", replace("owner: demo-team", `owner: ""`), "owner must name a team"},
		{"unknown key", goodClass + "color: blue\n", `unknown key "color"`},
		{"duplicate key", goodClass + "owner: other\n", "more than once"},
		{"bad class name", replace("class: demo.thing", "class: DemoThing"), "dotted lowercase name"},
		{"single segment name", replace("class: demo.thing", "class: demo"), "dotted lowercase name"},
		{"version zero", replace("version: 1", "version: 0"), "version must be an integer"},
		{"version text", replace("version: 1", "version: one"), "version must be an integer"},
		{"bad retention", replace("retention_class: execution", "retention_class: forever"), "retention_class must be one of"},
		{"fail_closed text", replace("fail_closed: false", "fail_closed: maybe"), "fail_closed must be true or false"},
		{"control sampled", replace("retention_class: execution", "retention_class: control"), "never sampled"},
		{"sampling text", replace("sampling: {rate: 0.05, rule: head, rule_version: 1}", "sampling: some"), `must be "none"`},
		{"sampling rate", replace("rate: 0.05", "rate: 1.5"), "rate must be above 0"},
		{"sampling no rule", replace(", rule: head", ""), "missing rule"},
		{"sampling no version", replace(", rule_version: 1", ""), "missing rule_version"},
		{"sampling extra", replace("rule_version: 1}", "rule_version: 1, burst: 2}"), `unknown key "burst"`},
		{"bad ocsf", replace("ocsf: null", "ocsf: API Activity"), "ocsf must be null"},
		{"extension list", replace("extension:\n  name:   {type: string, required: true}\n  mode:   {type: enum, values: [a, b]}\n  body:   {type: payload_ref}\n", "extension: [name]\n"), "extension must be a mapping"},
		{"field type", replace("{type: string, required: true}", "{type: text, required: true}"), "type must be one of"},
		{"field no type", replace("{type: string, required: true}", "{required: true}"), "missing type"},
		{"field unknown key", replace("{type: string, required: true}", "{type: string, max: 5}"), `unknown key "max"`},
		{"field required text", replace("required: true", "required: yes please"), "required must be true or false"},
		{"enum no values", replace("{type: enum, values: [a, b]}", "{type: enum}"), "an enum needs values"},
		{"enum empty values", replace("values: [a, b]", "values: []"), "non-empty list"},
		{"enum duplicate value", replace("values: [a, b]", "values: [a, a]"), "more than once"},
		{"values on string", replace("{type: string, required: true}", "{type: string, values: [x]}"), "values is only for an enum"},
		{"field name case", replace("  name: ", "  Name: "), "lowercase with underscores"},
		{"reserved field", replace("  name: ", "  principal: "), "reserved"},
		{"sensitive unknown", replace("sensitive: [body]", "sensitive: [secret]"), "not an extension field"},
		{"sensitive not list", replace("sensitive: [body]", "sensitive: body"), "sensitive must be a list"},
		{"not a mapping", "- a\n- b\n", "one YAML mapping"},
		{"not yaml", "class: [unclosed\n", "not valid YAML"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			p := write(t, dir, "demo/thing.yaml", c.content)
			_, single := ParseClassFile(p)
			wantProblem(t, single, c.want)
			reg, probs := Load(dir)
			if reg != nil {
				t.Fatal("registry returned despite problems")
			}
			wantProblem(t, probs, c.want)
		})
	}
}

func TestCrossFileRules(t *testing.T) {
	v2 := strings.Replace(goodClass, "version: 1", "version: 2", 1)
	t.Run("file name mismatch", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/other.yaml", goodClass)
		_, probs := Load(dir)
		wantProblem(t, probs, "file name does not match class demo.thing")
	})
	t.Run("too deep", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/sub/thing.yaml", goodClass)
		_, probs := Load(dir)
		wantProblem(t, probs, "one level down")
	})
	t.Run("version suffix", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/thing.yaml", goodClass)
		write(t, dir, "demo/thing.v3.yaml", v2)
		_, probs := Load(dir)
		wantProblem(t, probs, "ending .v2.yaml")
	})
	t.Run("two versions", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/thing.yaml", goodClass)
		write(t, dir, "demo/thing.v2.yaml", v2)
		reg, probs := Load(dir)
		if len(probs) > 0 {
			t.Fatalf("%v", probs)
		}
		if c, _ := reg.Latest("demo.thing"); c.Version != 2 {
			t.Errorf("latest is v%d", c.Version)
		}
		if len(reg.All()) != 2 || len(reg.LatestAll()) != 1 {
			t.Errorf("all=%d latest=%d", len(reg.All()), len(reg.LatestAll()))
		}
	})
	t.Run("version gap", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/thing.v2.yaml", v2)
		_, probs := Load(dir)
		wantProblem(t, probs, "no version 1")
	})
	t.Run("duplicate definition", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/thing.yaml", goodClass)
		write(t, dir, "other/demo.thing.yaml", goodClass)
		_, probs := Load(dir)
		wantProblem(t, probs, "already defined")
	})
	t.Run("constructor name collision", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/thing.yaml", strings.Replace(goodClass, "class: demo.thing", "class: demo.some.thing", 1))
		os.Rename(filepath.Join(dir, "demo/thing.yaml"), filepath.Join(dir, "demo/some.thing.yaml"))
		write(t, dir, "demo/some_thing.yaml", strings.Replace(goodClass, "class: demo.thing", "class: demo.some_thing", 1))
		_, probs := Load(dir)
		wantProblem(t, probs, "same constructor name")
	})
	t.Run("empty and missing", func(t *testing.T) {
		_, probs := Load(t.TempDir())
		wantProblem(t, probs, "no class files")
		_, probs = Load(filepath.Join(t.TempDir(), "nope"))
		if len(probs) == 0 {
			t.Fatal("missing directory accepted")
		}
		f := write(t, t.TempDir(), "x.yaml", goodClass)
		_, probs = Load(f)
		wantProblem(t, probs, "not a directory")
	})
}

func TestCheckAgainst(t *testing.T) {
	load := func(content string) *Registry {
		dir := t.TempDir()
		write(t, dir, "demo/thing.yaml", content)
		reg, probs := Load(dir)
		if len(probs) > 0 {
			t.Fatalf("%v", probs)
		}
		return reg
	}
	base := load(goodClass)
	r := func(old, new string) string { return strings.Replace(goodClass, old, new, 1) }

	additive := load(r("  body:   {type: payload_ref}\n", "  body:   {type: payload_ref}\n  note:   {type: string}\n"))
	if probs := additive.CheckAgainst(base); len(probs) > 0 {
		t.Fatalf("additive change refused: %v", probs)
	}
	moreValues := load(r("values: [a, b]", "values: [a, b, c]"))
	if probs := moreValues.CheckAgainst(base); len(probs) > 0 {
		t.Fatalf("new enum value refused: %v", probs)
	}
	if probs := base.CheckAgainst(base); len(probs) > 0 {
		t.Fatalf("no change refused: %v", probs)
	}

	cases := []struct{ name, content, want string }{
		{"field removed", r("  mode:   {type: enum, values: [a, b]}\n", ""), "removing a field is a new class version"},
		{"type changed", r("name:   {type: string, required: true}", "name:   {type: integer, required: true}"), "changed type"},
		{"required changed", r("name:   {type: string, required: true}", "name:   {type: string}"), "changed whether it is required"},
		{"enum value lost", r("values: [a, b]", "values: [a]"), `lost enum value "b"`},
		{"new required field", r("sensitive: [body]", "sensitive: [body]") + "", ""},
		{"retention changed", r("retention_class: execution", "retention_class: payload"), "retention_class changed"},
		{"fail_closed changed", r("fail_closed: false", "fail_closed: true"), "fail_closed changed"},
	}
	for _, c := range cases {
		if c.want == "" {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			wantProblem(t, load(c.content).CheckAgainst(base), c.want)
		})
	}
	t.Run("new required field", func(t *testing.T) {
		next := load(r("  body:   {type: payload_ref}\n", "  body:   {type: payload_ref}\n  must:   {type: string, required: true}\n"))
		wantProblem(t, next.CheckAgainst(base), "must be optional")
	})
	t.Run("version removed", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "demo/other.yaml", strings.Replace(goodClass, "demo.thing", "demo.other", 1))
		other, probs := Load(dir)
		if len(probs) > 0 {
			t.Fatal(probs)
		}
		wantProblem(t, other.CheckAgainst(base), "was removed")
	})
}
