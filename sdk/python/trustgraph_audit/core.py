"""The classed part of an event, as built by a generated constructor."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from . import _fields
from ._contract import OUTCOMES, PRINCIPAL_KINDS, Outcome, PrincipalKind
from ._fields import ContractError

_TOKEN = object()


@dataclass(frozen=True)
class Principal:
    """One actor in the chain, as the source names it."""

    kind: PrincipalKind
    id: str
    system: Optional[str] = None


@dataclass(frozen=True)
class PayloadRef:
    """A reference to content held elsewhere, with its hash."""

    ref: str
    hash: str


class Draft:
    """A classed event before the emitter stamps tenant, sequence and time.

    Build one with a generated constructor in ``classes``. There is no
    constructor that takes a class name.
    """

    __slots__ = ("_data", "_fail_closed")

    def __init__(self, token: object, data: dict[str, Any], fail_closed: bool = False) -> None:
        if token is not _TOKEN:
            raise TypeError("build a Draft with a generated class constructor")
        self._data = data
        self._fail_closed = fail_closed

    @property
    def fail_closed(self) -> bool:
        """Whether the class is fail-closed: the emit returns only once the
        event is durably recorded, and raises if it cannot be."""
        return self._fail_closed

    @property
    def event_class(self) -> str:
        return str(self._data["class"])

    @property
    def class_version(self) -> int:
        return int(self._data["class_version"])

    def to_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self._data)


def _draft(
    event_class: str,
    version: int,
    fail_closed: bool,
    principal: Sequence[Principal],
    action: Optional[str],
    outcome: Outcome,
    resource: Optional[str],
    authority: Optional[str],
    payload: Optional[PayloadRef],
    extension: dict[str, Any],
) -> Draft:
    if isinstance(principal, (str, Principal)) or not isinstance(principal, Sequence) or len(principal) == 0:
        raise ContractError("principal must be a non-empty list, from the originating actor to the one that acted")
    chain: list[dict[str, str]] = []
    for i, p in enumerate(principal):
        if not isinstance(p, Principal):
            raise ContractError(f"principal[{i}] must be a Principal")
        if p.kind not in PRINCIPAL_KINDS:
            raise ContractError(f"principal[{i}].kind must be one of {', '.join(PRINCIPAL_KINDS)}")
        if not isinstance(p.id, str) or not p.id:
            raise ContractError(f"principal[{i}].id must be a non-empty string")
        entry = {"kind": p.kind, "id": p.id}
        if p.system is not None:
            if not isinstance(p.system, str) or not p.system:
                raise ContractError(f"principal[{i}].system must be a non-empty string when given")
            entry["system"] = p.system
        chain.append(entry)
    if outcome not in OUTCOMES:
        raise ContractError(f"outcome must be one of {', '.join(OUTCOMES)}")

    data: dict[str, Any] = {
        "class": event_class,
        "class_version": version,
        "principal": chain,
        "action": _non_empty("action", action if action is not None else event_class),
        "outcome": outcome,
        "extension": extension,
    }
    if resource is not None:
        data["resource"] = _non_empty("resource", resource)
    if authority is not None:
        data["authority"] = _non_empty("authority", authority)
    if payload is not None:
        checked = _fields.payload_ref("payload", payload)
        data["payload_ref"] = checked["ref"]
        data["payload_hash"] = checked["hash"]
    return Draft(_TOKEN, data, fail_closed)


def _non_empty(name: str, value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ContractError(f"{name} must be a non-empty string")
    return value
