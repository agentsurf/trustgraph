"""The correlation convention: trace context inside a run, a chain id across it.

See docs/spec/correlation.md.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
import re
import time
from dataclasses import dataclass, replace
from typing import Iterator, Mapping, MutableMapping, Optional

HEADER_TRACEPARENT = "traceparent"
HEADER_BAGGAGE = "baggage"
HEADER_CHAIN_ID = "audit-chain-id"
BAGGAGE_CHAIN_ID = "audit.chain_id"

_TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
_UUID_V7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def new_uuid_v7(unix_ms: Optional[int] = None) -> str:
    """A lowercase UUID version 7 for the given time."""
    ms = int(time.time() * 1000) if unix_ms is None else unix_ms
    b = bytearray(ms.to_bytes(6, "big") + os.urandom(10))
    b[6] = 0x70 | (b[6] & 0x0F)
    b[8] = 0x80 | (b[8] & 0x3F)
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


@dataclass(frozen=True)
class Correlation:
    """Ties an event to its request and to the chain of work it belongs to."""

    trace_id: str
    span_id: str
    chain_id: str
    request_id: Optional[str] = None

    @staticmethod
    def new_chain() -> "Correlation":
        """Start a chain where the work begins."""
        return Correlation(os.urandom(16).hex(), os.urandom(8).hex(), new_uuid_v7())

    @staticmethod
    def from_headers(headers: Mapping[str, str]) -> "Correlation":
        """Read what a caller sent. A hop that receives no chain id starts one."""
        lower = {k.lower(): v for k, v in headers.items()}
        trace_id = span_id = ""
        m = _TRACEPARENT.match(lower.get(HEADER_TRACEPARENT, "").strip())
        if m and m.group(1) != "0" * 32:
            trace_id, span_id = m.group(1), m.group(2)
        chain = lower.get(HEADER_CHAIN_ID, "").strip()
        if not chain:
            for member in lower.get(HEADER_BAGGAGE, "").split(","):
                key, _, value = member.strip().partition("=")
                if key.strip() == BAGGAGE_CHAIN_ID:
                    chain = value.split(";", 1)[0].strip()
        if not _UUID_V7.match(chain):
            chain = new_uuid_v7()
        if not trace_id:
            trace_id, span_id = os.urandom(16).hex(), os.urandom(8).hex()
        return Correlation(trace_id, span_id, chain)

    def child_span(self) -> "Correlation":
        """The same trace and chain, with a new span."""
        return replace(self, span_id=os.urandom(8).hex(), request_id=None)

    def for_call(self) -> "Correlation":
        """Correlation for one call to an external system.

        Pass ``request_id`` as that system's request id or idempotency key: it
        is unique per call and carries the chain id.
        """
        child = self.child_span()
        return replace(child, request_id=f"{child.chain_id}.{child.span_id}")

    def inject(self, headers: MutableMapping[str, str]) -> None:
        """Write the trace context and chain id onto an outgoing request."""
        headers[HEADER_TRACEPARENT] = f"00-{self.trace_id}-{self.span_id}-01"
        headers[HEADER_CHAIN_ID] = self.chain_id
        kept = [
            m.strip()
            for m in headers.get(HEADER_BAGGAGE, "").split(",")
            if m.strip() and m.strip().partition("=")[0].strip() != BAGGAGE_CHAIN_ID
        ]
        headers[HEADER_BAGGAGE] = ",".join(kept + [f"{BAGGAGE_CHAIN_ID}={self.chain_id}"])

    def fields(self) -> dict[str, str]:
        out = {"trace_id": self.trace_id, "span_id": self.span_id, "chain_id": self.chain_id}
        if self.request_id:
            out["request_id"] = self.request_id
        return out


_current: contextvars.ContextVar[Optional[Correlation]] = contextvars.ContextVar("audit_correlation", default=None)


def current() -> Optional[Correlation]:
    """The correlation that emitted events carry right now, if any."""
    return _current.get()


@contextlib.contextmanager
def correlation(value: Correlation) -> Iterator[Correlation]:
    """Events emitted inside the block carry ``value``."""
    token = _current.set(value)
    try:
        yield value
    finally:
        _current.reset(token)
