"""Checks for extension field values. Each returns the value in its JSON form."""

from __future__ import annotations

import math
import re
from typing import Any, Mapping, Sequence, cast

from .canonical import MAX_SAFE_INTEGER

_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")
_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")


class ContractError(ValueError):
    """A value does not fit the event contract."""


def string(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise ContractError(f"{name} must be a string")
    return value


def integer(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or abs(value) > MAX_SAFE_INTEGER:
        raise ContractError(f"{name} must be an integer within the safe range")
    return cast(int, value)


def number(name: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ContractError(f"{name} must be a finite number")
    return cast(float, value)


def boolean(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ContractError(f"{name} must be True or False")
    return value


def is_timestamp(value: Any) -> bool:
    return isinstance(value, str) and _TIME.match(value) is not None


def timestamp(name: str, value: Any) -> str:
    if not is_timestamp(value):
        raise ContractError(f"{name} must be an RFC 3339 UTC time ending in Z")
    return str(value)


def enum(name: str, value: Any, values: Sequence[str]) -> str:
    if not isinstance(value, str) or value not in values:
        raise ContractError(f"{name} must be one of {', '.join(values)}")
    return value


def is_payload_hash(value: Any) -> bool:
    return isinstance(value, str) and _HASH.match(value) is not None


def payload_ref(name: str, value: Any) -> dict[str, str]:
    ref = getattr(value, "ref", None)
    digest = getattr(value, "hash", None)
    if not isinstance(ref, str) or not ref or not is_payload_hash(digest):
        raise ContractError(f"{name} must be a PayloadRef with a ref and a sha256: hash")
    return {"ref": ref, "hash": str(digest)}


def string_list(name: str, value: Any) -> list[str]:
    if isinstance(value, str) or not isinstance(value, Sequence):
        raise ContractError(f"{name} must be a list of strings")
    out = list(value)
    if not all(isinstance(item, str) for item in out):
        raise ContractError(f"{name} must be a list of strings")
    return out


def object(name: str, value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(k, str) for k in value):
        raise ContractError(f"{name} must be a mapping with string keys")
    return dict(value)
