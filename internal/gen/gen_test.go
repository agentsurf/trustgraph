package gen

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/agentsurf/trustgraph/internal/registry"
)

func load(t *testing.T) *registry.Registry {
	t.Helper()
	reg, probs := registry.Load("../../registry")
	if len(probs) > 0 {
		t.Fatalf("%v", probs)
	}
	return reg
}

// The committed SDK code must be what the registry generates.
func TestGeneratedCodeIsCurrent(t *testing.T) {
	reg := load(t)
	for _, lang := range LangNames() {
		files, err := Generate(lang, reg)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			path := filepath.Join("../..", Langs[lang], f.Name)
			have, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("%s: %v", path, err)
				continue
			}
			if string(have) != f.Content {
				t.Errorf("%s is out of date; run audit-gen", path)
			}
			if !strings.Contains(f.Content, reg.Digest()) {
				t.Errorf("%s does not carry the registry digest", f.Name)
			}
		}
	}
}

// One constructor per class, and nothing that takes a class name.
func TestOneConstructorPerClass(t *testing.T) {
	reg := load(t)
	patterns := map[string]*regexp.Regexp{
		"python":     regexp.MustCompile(`(?m)^def (\w+)\(`),
		"typescript": regexp.MustCompile(`(?m)^export function (\w+)\(`),
		"go":         regexp.MustCompile(`(?m)^func (\w+)\(`),
	}
	names := map[string]func(string) string{"python": snake, "typescript": camel, "go": pascal}
	for _, lang := range LangNames() {
		files, _ := Generate(lang, reg)
		var src string
		for _, f := range files {
			if strings.HasPrefix(f.Name, "classes") {
				src = f.Content
			}
		}
		got := map[string]bool{}
		for _, m := range patterns[lang].FindAllStringSubmatch(src, -1) {
			got[m[1]] = true
		}
		want := map[string]bool{}
		for _, c := range reg.LatestAll() {
			want[names[lang](c.Name)] = true
		}
		for n := range want {
			if !got[n] {
				t.Errorf("%s: no constructor %s", lang, n)
			}
		}
		for n := range got {
			if !want[n] {
				t.Errorf("%s: constructor %s matches no class", lang, n)
			}
		}
		for _, generic := range []string{"event_class", "eventClass", "className", "class_name"} {
			if strings.Contains(src, generic) {
				t.Errorf("%s: generated constructors mention %q, which suggests a generic constructor", lang, generic)
			}
		}
	}
}

func TestNaming(t *testing.T) {
	cases := []struct{ in, snake, camel, pascal string }{
		{"audit.staff_access", "audit_staff_access", "auditStaffAccess", "AuditStaffAccess"},
		{"agent.tool.call", "agent_tool_call", "agentToolCall", "AgentToolCall"},
		{"hold_id", "hold_id", "holdId", "HoldID"},
	}
	for _, c := range cases {
		if snake(c.in) != c.snake || camel(c.in) != c.camel || pascal(c.in) != c.pascal {
			t.Errorf("%s: %s %s %s", c.in, snake(c.in), camel(c.in), pascal(c.in))
		}
	}
	if _, err := Generate("cobol", load(t)); err == nil {
		t.Error("unknown language accepted")
	}
}

// Only the newest version of a class gets a constructor, and every field
// type is generated in every language.
func TestAllTypesAndVersions(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	v1 := `class: demo.all
version: 1
owner: demo
retention_class: execution
fail_closed: false
sampling: none
ocsf: null
extension:
  s: {type: string, required: true}
sensitive: []
`
	v2 := `class: demo.all
version: 2
owner: demo
description: Every type.
retention_class: execution
fail_closed: true
sampling: none
ocsf: null
extension:
  s:  {type: string, required: true}
  i:  {type: integer, required: true}
  n:  {type: number, required: true}
  b:  {type: boolean, required: true}
  ts: {type: timestamp, required: true}
  e:  {type: enum, values: [x, y], required: true}
  p:  {type: payload_ref, required: true}
  l:  {type: string_list, required: true}
  o:  {type: object, required: true}
  os: {type: string}
  oi: {type: integer}
  on: {type: number}
  ob: {type: boolean}
  ot: {type: timestamp}
  oe: {type: enum, values: [x, y]}
  op: {type: payload_ref}
  ol: {type: string_list}
  oo: {type: object}
sensitive: []
`
	write("demo/all.yaml", v1)
	write("demo/all.v2.yaml", v2)
	reg, probs := registry.Load(dir)
	if len(probs) > 0 {
		t.Fatalf("%v", probs)
	}
	for _, lang := range LangNames() {
		files, err := Generate(lang, reg)
		if err != nil {
			t.Fatal(err)
		}
		src := files[1].Content
		if !strings.Contains(src, `"demo.all", 2`) || strings.Contains(src, `"demo.all", 1`) {
			t.Errorf("%s: want only version 2", lang)
		}
		if !strings.Contains(src, "fail-closed") {
			t.Errorf("%s: summary missing", lang)
		}
	}
	// Generated Go must parse: gofmt leaves broken source as written.
	files, _ := Generate("go", reg)
	for _, f := range files {
		if _, err := parser.ParseFile(token.NewFileSet(), f.Name, f.Content, parser.AllErrors); err != nil {
			t.Errorf("%s is not valid Go: %v", f.Name, err)
		}
	}
}
