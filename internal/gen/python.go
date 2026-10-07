package gen

import (
	"fmt"
	"strings"

	"github.com/agentsurf/trustgraph/internal/registry"
)

func pyType(f registry.Field) string {
	switch f.Type {
	case registry.TypeInteger:
		return "int"
	case registry.TypeNumber:
		return "float"
	case registry.TypeBoolean:
		return "bool"
	case registry.TypeEnum:
		return "Literal[" + strings.Join(quoteAll(f.Values), ", ") + "]"
	case registry.TypePayloadRef:
		return "PayloadRef"
	case registry.TypeStringList:
		return "Sequence[str]"
	case registry.TypeObject:
		return "Mapping[str, Any]"
	}
	return "str"
}

func pyCheck(f registry.Field) string {
	name := q(f.Name)
	if f.Type == registry.TypeEnum {
		return fmt.Sprintf("_fields.enum(%s, %s, (%s,))", name, f.Name, strings.Join(quoteAll(f.Values), ", "))
	}
	return fmt.Sprintf("_fields.%s(%s, %s)", f.Type, name, f.Name)
}

func python(reg *registry.Registry) []File {
	var c strings.Builder
	c.WriteString(header("#", reg))
	c.WriteString("\nfrom typing import Literal\n\n")
	fmt.Fprintf(&c, "REGISTRY_DIGEST = %s\n\n", q(reg.Digest()))
	fmt.Fprintf(&c, "Outcome = Literal[%s]\n", strings.Join(quoteAll(outcomes()), ", "))
	fmt.Fprintf(&c, "PrincipalKind = Literal[%s]\n\n", strings.Join(quoteAll(principalKinds()), ", "))
	fmt.Fprintf(&c, "OUTCOMES: tuple[str, ...] = (%s,)\n", strings.Join(quoteAll(outcomes()), ", "))
	fmt.Fprintf(&c, "PRINCIPAL_KINDS: tuple[str, ...] = (%s,)\n", strings.Join(quoteAll(principalKinds()), ", "))

	var b strings.Builder
	b.WriteString(header("#", reg))
	b.WriteString(`"""One constructor per registered class. There is no generic constructor."""

from __future__ import annotations

from typing import Any, Literal, Mapping, Optional, Sequence

from . import _fields
from ._contract import Outcome
from .core import Draft, PayloadRef, Principal, _draft

`)
	var names []string
	for _, cls := range reg.LatestAll() {
		fn := snake(cls.Name)
		names = append(names, fn)
		req, opt := ordered(cls)
		fmt.Fprintf(&b, "\ndef %s(\n    *,\n    principal: Sequence[Principal],\n    outcome: Outcome,\n", fn)
		for _, f := range req {
			fmt.Fprintf(&b, "    %s: %s,\n", f.Name, pyType(f))
		}
		b.WriteString("    action: Optional[str] = None,\n    resource: Optional[str] = None,\n    authority: Optional[str] = None,\n    payload: Optional[PayloadRef] = None,\n")
		for _, f := range opt {
			fmt.Fprintf(&b, "    %s: Optional[%s] = None,\n", f.Name, pyType(f))
		}
		fmt.Fprintf(&b, ") -> Draft:\n    %s\n", pyDoc(summary(cls)))
		b.WriteString("    ext: dict[str, Any] = {}\n")
		for _, f := range req {
			fmt.Fprintf(&b, "    ext[%s] = %s\n", q(f.Name), pyCheck(f))
		}
		for _, f := range opt {
			fmt.Fprintf(&b, "    if %s is not None:\n        ext[%s] = %s\n", f.Name, q(f.Name), pyCheck(f))
		}
		fmt.Fprintf(&b, "    return _draft(%s, %d, %s, principal, action, outcome, resource, authority, payload, ext)\n\n", q(cls.Name), cls.Version, pyBool(cls.FailClosed))
	}
	fmt.Fprintf(&b, "\n__all__ = [%s]\n", strings.Join(quoteAll(names), ", "))

	// One emitter method per class: build the event and emit it.
	var m strings.Builder
	m.WriteString(header("#", reg))
	m.WriteString(`"""One emit method per registered class, mixed into the Emitter."""

from __future__ import annotations

from typing import Any, Literal, Mapping, Optional, Sequence

from . import classes
from ._contract import Outcome
from .core import Draft, PayloadRef, Principal


class ClassMethods:
    """Emit methods, one per class. Emitter provides emit."""

    def emit(self, draft: Draft) -> None:
        raise NotImplementedError
`)
	for _, cls := range reg.LatestAll() {
		fn := snake(cls.Name)
		req, opt := ordered(cls)
		fmt.Fprintf(&m, "\n    def %s(\n        self,\n        *,\n        principal: Sequence[Principal],\n        outcome: Outcome,\n", fn)
		args := []string{"principal=principal", "outcome=outcome"}
		for _, f := range req {
			fmt.Fprintf(&m, "        %s: %s,\n", f.Name, pyType(f))
			args = append(args, f.Name+"="+f.Name)
		}
		m.WriteString("        action: Optional[str] = None,\n        resource: Optional[str] = None,\n        authority: Optional[str] = None,\n        payload: Optional[PayloadRef] = None,\n")
		args = append(args, "action=action", "resource=resource", "authority=authority", "payload=payload")
		for _, f := range opt {
			fmt.Fprintf(&m, "        %s: Optional[%s] = None,\n", f.Name, pyType(f))
			args = append(args, f.Name+"="+f.Name)
		}
		fmt.Fprintf(&m, "    ) -> None:\n        %s\n", pyDoc("Emit "+summary(cls)))
		fmt.Fprintf(&m, "        self.emit(classes.%s(%s))\n", fn, strings.Join(args, ", "))
	}
	return []File{{"_contract.py", c.String()}, {"classes.py", b.String()}, {"_class_methods.py", m.String()}}
}

func pyBool(b bool) string {
	if b {
		return "True"
	}
	return "False"
}

func pyDoc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"""`, `'''`)
	return `"""` + s + `"""`
}
