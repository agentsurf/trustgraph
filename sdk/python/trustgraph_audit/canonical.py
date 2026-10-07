"""Canonical JSON (RFC 8785) and the hash every language must agree on."""

from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


class CanonicalError(ValueError):
    """The value cannot be written as canonical JSON."""


def parse_json(text: str) -> Any:
    """Decode one JSON value strictly: no duplicate keys, no NaN or Infinity."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            if key in out:
                raise CanonicalError(f"duplicate object key {key!r}")
            out[key] = value
        return out

    def constant(name: str) -> Any:
        raise CanonicalError(f"{name} is not allowed")

    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except json.JSONDecodeError as exc:
        raise CanonicalError(str(exc)) from exc


def canonicalize(value: Any) -> bytes:
    """Serialise a value as canonical JSON."""
    parts: list[str] = []
    _write(parts, value)
    try:
        return "".join(parts).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalError("string holds a lone surrogate") from exc


def hash_hex(value: Any) -> str:
    """Lowercase hex SHA-256 of the canonical form."""
    return hashlib.sha256(canonicalize(value)).hexdigest()


def _write(parts: list[str], value: Any) -> None:
    if value is None:
        parts.append("null")
    elif value is True:
        parts.append("true")
    elif value is False:
        parts.append("false")
    elif isinstance(value, str):
        _write_string(parts, value)
    elif isinstance(value, int):
        # Every JSON number is a double (RFC 8785); a large integer rounds.
        try:
            parts.append(_number(float(value)))
        except OverflowError as exc:
            raise CanonicalError("number is out of range") from exc
    elif isinstance(value, float):
        parts.append(_number(value))
    elif isinstance(value, (list, tuple)):
        parts.append("[")
        for i, item in enumerate(value):
            if i:
                parts.append(",")
            _write(parts, item)
        parts.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalError("object keys must be strings")
        parts.append("{")
        # RFC 8785 orders keys by UTF-16 code unit.
        ordered = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        for i, key in enumerate(ordered):
            if i:
                parts.append(",")
            _write_string(parts, key)
            parts.append(":")
            _write(parts, value[key])
        parts.append("}")
    else:
        raise CanonicalError(f"canonical JSON cannot hold a {type(value).__name__}")


def _write_string(parts: list[str], text: str) -> None:
    parts.append('"')
    for ch in text:
        if ch in _ESCAPES:
            parts.append(_ESCAPES[ch])
        elif ord(ch) < 0x20:
            parts.append(f"\\u{ord(ch):04x}")
        else:
            parts.append(ch)
    parts.append('"')


def _number(f: float) -> str:
    """Format a double the way ECMAScript Number::toString does."""
    if math.isnan(f) or math.isinf(f):
        raise CanonicalError("canonical JSON cannot hold NaN or Infinity")
    if f == 0:
        return "0"
    sign = "-" if f < 0 else ""
    # repr gives the shortest digits that round-trip.
    _, digit_tuple, exponent = Decimal(repr(abs(f))).as_tuple()
    assert isinstance(exponent, int)
    digits = "".join(map(str, digit_tuple)).lstrip("0")
    stripped = digits.rstrip("0")
    exponent += len(digits) - len(stripped)
    digits = stripped
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
        body = f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + body
