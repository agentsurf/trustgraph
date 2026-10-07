package gen

import (
	"fmt"
	"strings"

	"github.com/agentsurf/trustgraph/internal/registry"
)

func tsType(f registry.Field) string {
	switch f.Type {
	case registry.TypeInteger, registry.TypeNumber:
		return "number"
	case registry.TypeBoolean:
		return "boolean"
	case registry.TypeEnum:
		return strings.Join(quoteAll(f.Values), " | ")
	case registry.TypePayloadRef:
		return "PayloadRef"
	case registry.TypeStringList:
		return "readonly string[]"
	case registry.TypeObject:
		return "Readonly<Record<string, unknown>>"
	}
	return "string"
}

func tsCheck(f registry.Field) string {
	fn := camel(f.Type)
	if f.Type == registry.TypeEnum {
		return fmt.Sprintf("fields.enumOf(%s, p.%s, [%s])", q(f.Name), f.Name, strings.Join(quoteAll(f.Values), ", "))
	}
	return fmt.Sprintf("fields.%s(%s, p.%s)", fn, q(f.Name), f.Name)
}

func typescript(reg *registry.Registry) []File {
	var c strings.Builder
	c.WriteString(header("//", reg))
	fmt.Fprintf(&c, "\nexport const REGISTRY_DIGEST = %s;\n\n", q(reg.Digest()))
	fmt.Fprintf(&c, "export const OUTCOMES = [%s] as const;\n", strings.Join(quoteAll(outcomes()), ", "))
	c.WriteString("export type Outcome = (typeof OUTCOMES)[number];\n\n")
	fmt.Fprintf(&c, "export const PRINCIPAL_KINDS = [%s] as const;\n", strings.Join(quoteAll(principalKinds()), ", "))
	c.WriteString("export type PrincipalKind = (typeof PRINCIPAL_KINDS)[number];\n")

	var b strings.Builder
	b.WriteString(header("//", reg))
	b.WriteString(`// One constructor per registered class. There is no generic constructor.

import * as fields from "./fields.ts";
import { makeDraft } from "./core.ts";
import type { CoreParams, Draft, PayloadRef } from "./core.ts";
`)
	for _, cls := range reg.LatestAll() {
		params := pascal(cls.Name) + "Params"
		req, opt := ordered(cls)
		fmt.Fprintf(&b, "\n/** Fields of %s v%d. */\nexport interface %s extends CoreParams {\n", cls.Name, cls.Version, params)
		for _, f := range req {
			fmt.Fprintf(&b, "%s  %s: %s;\n", tsDoc(f.Description), f.Name, tsType(f))
		}
		for _, f := range opt {
			fmt.Fprintf(&b, "%s  %s?: %s;\n", tsDoc(f.Description), f.Name, tsType(f))
		}
		b.WriteString("}\n\n")
		fmt.Fprintf(&b, "/** %s */\nexport function %s(p: %s): Draft {\n", strings.ReplaceAll(summary(cls), "*/", "* /"), camel(cls.Name), params)
		b.WriteString("  const ext: Record<string, unknown> = {};\n")
		for _, f := range req {
			fmt.Fprintf(&b, "  ext[%s] = %s;\n", q(f.Name), tsCheck(f))
		}
		for _, f := range opt {
			fmt.Fprintf(&b, "  if (p.%s !== undefined) ext[%s] = %s;\n", f.Name, q(f.Name), tsCheck(f))
		}
		fmt.Fprintf(&b, "  return makeDraft(%s, %d, %t, p, ext);\n}\n", q(cls.Name), cls.Version, cls.FailClosed)
	}

	// One emitter method per class: build the event and emit it.
	var m strings.Builder
	m.WriteString(header("//", reg))
	m.WriteString(`// One emit method per registered class, inherited by the Emitter.

import * as classes from "./classes.gen.ts";
import type { Draft } from "./core.ts";

export abstract class ClassMethods {
  abstract emit(draft: Draft): Promise<void>;
`)
	for _, cls := range reg.LatestAll() {
		fmt.Fprintf(&m, "\n  /** Emit %s */\n  %s(p: classes.%sParams): Promise<void> {\n    return this.emit(classes.%s(p));\n  }\n",
			strings.ReplaceAll(summary(cls), "*/", "* /"), camel(cls.Name), pascal(cls.Name), camel(cls.Name))
	}
	m.WriteString("}\n")
	return []File{{"contract.gen.ts", c.String()}, {"classes.gen.ts", b.String()}, {"class-methods.gen.ts", m.String()}}
}

func tsDoc(s string) string {
	if s == "" {
		return ""
	}
	return "  /** " + strings.ReplaceAll(s, "*/", "* /") + " */\n"
}
