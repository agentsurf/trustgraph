package gen

import (
	"fmt"
	"go/format"
	"strings"

	"github.com/agentsurf/trustgraph/internal/registry"
)

func goType(f registry.Field) string {
	t := "string"
	switch f.Type {
	case registry.TypeInteger:
		t = "int64"
	case registry.TypeNumber:
		t = "float64"
	case registry.TypeBoolean:
		t = "bool"
	case registry.TypePayloadRef:
		t = "PayloadRef"
	case registry.TypeStringList:
		return "[]string"
	case registry.TypeObject:
		return "map[string]any"
	}
	if !f.Required {
		return "*" + t
	}
	return t
}

func goIsRef(f registry.Field) bool {
	return f.Type == registry.TypeStringList || f.Type == registry.TypeObject
}

func goCheck(f registry.Field, value string) string {
	if f.Type == registry.TypeEnum {
		return fmt.Sprintf("checkEnum(%s, %s, []string{%s})", q(f.Name), value, strings.Join(quoteAll(f.Values), ", "))
	}
	return fmt.Sprintf("check%s(%s, %s)", pascal(f.Type), q(f.Name), value)
}

func golang(reg *registry.Registry) []File {
	var c strings.Builder
	c.WriteString(header("//", reg))
	c.WriteString("\npackage audit\n\n")
	fmt.Fprintf(&c, "// RegistryDigest identifies the registry this code was generated from.\nconst RegistryDigest = %s\n\n", q(reg.Digest()))
	fmt.Fprintf(&c, "// Outcomes are the values the outcome field may take.\nvar Outcomes = []string{%s}\n\n", strings.Join(quoteAll(outcomes()), ", "))
	fmt.Fprintf(&c, "// PrincipalKinds are the kinds a principal may be.\nvar PrincipalKinds = []string{%s}\n", strings.Join(quoteAll(principalKinds()), ", "))

	var b strings.Builder
	b.WriteString(header("//", reg))
	b.WriteString("\npackage audit\n")
	for _, cls := range reg.LatestAll() {
		name := pascal(cls.Name)
		req, opt := ordered(cls)
		fmt.Fprintf(&b, "\n// %sParams are the fields of %s v%d.\ntype %sParams struct {\n\tCore\n", name, cls.Name, cls.Version, name)
		for _, f := range append(append([]registry.Field{}, req...), opt...) {
			note := "optional"
			if f.Required {
				note = "required"
			}
			if f.Description != "" {
				note += ". " + strings.ReplaceAll(f.Description, "\n", " ")
			}
			fmt.Fprintf(&b, "\t%s %s // %s\n", pascal(f.Name), goType(f), note)
		}
		b.WriteString("}\n\n")
		fmt.Fprintf(&b, "// %s builds %s\nfunc %s(p %sParams) (Draft, error) {\n", name, strings.ReplaceAll(summary(cls), "\n", " "), name, name)
		b.WriteString("\text := map[string]any{}\n\tvar errs fieldErrors\n")
		for _, f := range req {
			field := "p." + pascal(f.Name)
			if goIsRef(f) {
				fmt.Fprintf(&b, "\tif %s == nil {\n\t\terrs.missing(%s)\n\t} else {\n\t\terrs.set(ext, %s, %s)\n\t}\n", field, q(f.Name), q(f.Name), goCheck(f, field))
			} else {
				fmt.Fprintf(&b, "\terrs.set(ext, %s, %s)\n", q(f.Name), goCheck(f, field))
			}
		}
		for _, f := range opt {
			field := "p." + pascal(f.Name)
			value := "*" + field
			if goIsRef(f) {
				value = field
			}
			fmt.Fprintf(&b, "\tif %s != nil {\n\t\terrs.set(ext, %s, %s)\n\t}\n", field, q(f.Name), goCheck(f, value))
		}
		fmt.Fprintf(&b, "\treturn newDraft(%s, %d, %t, p.Core, ext, errs)\n}\n", q(cls.Name), cls.Version, cls.FailClosed)
	}

	// One emitter method per class: build the event and emit it.
	var m strings.Builder
	m.WriteString(header("//", reg))
	m.WriteString("\npackage audit\n\nimport \"context\"\n")
	for _, cls := range reg.LatestAll() {
		name := pascal(cls.Name)
		fmt.Fprintf(&m, "\n// %s emits %s\nfunc (e *Emitter) %s(ctx context.Context, p %sParams) error {\n\td, err := %s(p)\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn e.Emit(ctx, d)\n}\n",
			name, strings.ReplaceAll(summary(cls), "\n", " "), name, name, name)
	}
	return []File{{"contract_gen.go", gofmt(c.String())}, {"classes_gen.go", gofmt(b.String())}, {"class_methods_gen.go", gofmt(m.String())}}
}

func gofmt(src string) string {
	out, err := format.Source([]byte(src))
	if err != nil {
		// Leave the source as written so the compile error points at it.
		return src
	}
	return string(out)
}
