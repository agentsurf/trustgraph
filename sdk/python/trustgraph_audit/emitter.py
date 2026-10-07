"""The emitter: hands classed events to the local collector.

It does five things: build, stamp sequence and correlation, post to the local
collector, wait if the class is fail-closed, and count drops if it is not.
"""

from __future__ import annotations

import json
import math
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Optional, cast

from . import classes
from ._class_methods import ClassMethods
from .canonical import MAX_SAFE_INTEGER
from .core import Draft, Principal
from .correlation import current, new_uuid_v7

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ATTRIBUTES = (
    ("id", "audit.id"), ("class_version", "audit.class_version"), ("tenant", "audit.tenant"),
    ("emitter_seq", "audit.seq"), ("principal", "audit.principal"), ("action", "audit.action"),
    ("outcome", "audit.outcome"), ("resource", "audit.resource"), ("authority", "audit.authority"),
    ("payload_ref", "audit.payload_ref"), ("payload_hash", "audit.payload_hash"),
)


_SPOOL_FULL = "spool_full"  # the collector's spool, or the hand-off queue, was full
_UNAVAILABLE = "collector_unavailable"  # the collector could not be reached
_REFUSED = "collector_refused"  # the collector refused the event
_FLUSH = "flush"


class _CollectorError(RuntimeError):
    """An answer from the collector other than success."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _reason_for(exc: BaseException) -> str:
    if isinstance(exc, _CollectorError):
        # OTLP names the answers worth retrying: 429, 502, 503 and 504. Any
        # other answer means the collector will not take this event.
        if exc.status in (503, 429):
            return _SPOOL_FULL
        if exc.status in (502, 504):
            return _UNAVAILABLE
        return _REFUSED
    return _UNAVAILABLE


class NotRecorded(Exception):
    """A fail-closed event could not be handed to the collector.

    The business action must not proceed.
    """


class Emitter(ClassMethods):
    """Hands classed events to the local collector.

    Use it as a context manager, or call ``close`` when the process stops.
    """

    def __init__(
        self,
        *,
        tenant: str,
        source_id: str,
        endpoint: str = "http://127.0.0.1:4318",
        instance: Optional[str] = None,
        timeout: float = 5.0,
        queue_size: int = 1000,
        heartbeat_interval: Optional[float] = 30.0,
    ) -> None:
        if not isinstance(tenant, str) or not _UUID.match(tenant):
            raise ValueError("tenant must be the tenant id, a lowercase UUID")
        if not source_id:
            raise ValueError("source_id is required")
        self.tenant = tenant
        self.source_id = source_id
        self.instance = instance or f"{source_id}-{os.urandom(6).hex()}"
        self._url = endpoint.rstrip("/") + "/v1/logs"
        self._endpoint = endpoint
        self._timeout = timeout
        self._lock = threading.Lock()
        self._seq: dict[str, int] = {}
        self._dropped_since_heartbeat = 0
        self._dropped = 0
        self._closed = False
        # Sequence numbers issued but not handed off, by class and reason,
        # until an audit.drop record for them is built; and the records built
        # but not yet delivered. Every number the emitter issues is thereby
        # either sent or reported.
        self._not_sent: dict[tuple[str, str], list[list[int]]] = {}
        self._unsent: list[dict[str, Any]] = []
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self._worker = threading.Thread(target=self._hand_off, name="audit-hand-off", daemon=True)
        self._worker.start()
        self._beat: Optional[threading.Thread] = None
        if heartbeat_interval is not None and heartbeat_interval > 0:
            self._beat = threading.Thread(
                target=self._heartbeats, args=(heartbeat_interval,), name="audit-heartbeat", daemon=True
            )
            self._beat.start()

    def __enter__(self) -> "Emitter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def dropped(self) -> int:
        """Fail-open events dropped since the emitter started."""
        with self._lock:
            return self._dropped

    def emit(self, draft: Draft) -> None:
        """Record an event.

        For a fail-closed class this returns only once the local collector has
        the event on disk, and raises ``NotRecorded`` otherwise.

        For a fail-open class this hands the event off without waiting. If it
        cannot be handed off it is dropped and counted.
        """
        if not isinstance(draft, Draft):
            raise TypeError("emit needs a Draft built by a class constructor")
        event = self._stamp(draft)
        if event is None:
            if draft.fail_closed:
                raise NotRecorded("the emitter is closed")
            with self._lock:
                self._dropped += 1
                self._dropped_since_heartbeat += 1
            return
        if draft.fail_closed:
            try:
                self._post(event)
            except Exception as exc:
                # The number was issued and the event is not recorded. The
                # caller is told, and a drop record will say so too.
                self._not_handed_off(event, _reason_for(exc), fail_open=False)
                raise NotRecorded(str(exc)) from exc
            self._wake()
            return
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            self._not_handed_off(event, _SPOOL_FULL, fail_open=True)

    def close(self, timeout: float = 5.0) -> None:
        """Hand off what is waiting, report what was not, send a final heartbeat and stop.

        If the collector will not take the last records, this keeps trying
        until ``timeout`` seconds have passed.
        """
        deadline = time.monotonic() + timeout
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._stop.set()
        self._queue.put(None)
        self._worker.join(timeout)
        if self._beat is not None:
            self._beat.join(timeout)
        # Everything not handed off is reported before the goodbye, so the
        # final heartbeat's numbers are all accounted for. A collector that
        # is full or restarting right now may take them in a moment.
        while True:
            self._flush_drops()
            with self._lock:
                left = len(self._unsent) + len(self._not_sent)
            if left == 0 or time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        if left:
            return
        final = self._stamp(self._heartbeat("final"), even_if_closed=True)
        # Sent last and waited for, so a clean stop is told apart from a kill.
        while final is not None:
            try:
                self._post(final)
                return
            except Exception:
                if time.monotonic() >= deadline:
                    return
                time.sleep(0.2)

    def _not_handed_off(self, event: dict[str, Any], reason: str, *, fail_open: bool) -> None:
        """Note a number that was issued for an event that was not sent."""
        cls, seq = event["class"], event["emitter_seq"]
        with self._lock:
            if fail_open:
                self._dropped += 1
                self._dropped_since_heartbeat += 1
            if cls == "audit.drop":
                return  # a drop record is retried, never itself reported as dropped
            ranges = self._not_sent.setdefault((cls, reason), [])
            if ranges and ranges[-1][1] == seq - 1:
                ranges[-1][1] = seq
            else:
                ranges.append([seq, seq])

    def _wake(self) -> None:
        """Ask for pending drop records to be sent: the collector just took an event."""
        with self._lock:
            pending = bool(self._not_sent or self._unsent)
        if pending:
            try:
                self._queue.put_nowait(_FLUSH)
            except queue.Full:
                pass

    def _flush_drops(self) -> None:
        """Build a drop record for every run of numbers not yet reported, and deliver what can be.

        A record that cannot be delivered is kept, unchanged, and sent again
        later: the same id, so a resend is recognised.
        """
        with self._lock:
            build = [(key, r) for key in sorted(self._not_sent) for r in self._not_sent[key]]
            self._not_sent = {}
        for (cls, reason), (first, last) in build:
            draft = classes.audit_drop(
                principal=[Principal("service", self.source_id)], outcome="failed",
                emitter_instance=self.instance, dropped_class=cls,
                first_seq=first, last_seq=last, count=last - first + 1, reason=cast(Any, reason),
            )
            event = self._stamp(draft, even_if_closed=True)
            if event is not None:
                with self._lock:
                    self._unsent.append(event)
        while True:
            with self._lock:
                if not self._unsent:
                    return
                event = self._unsent[0]
            try:
                self._post(event)
            except Exception:
                return  # kept for the next try
            with self._lock:
                self._unsent.pop(0)

    def _stamp(self, draft: Draft, *, even_if_closed: bool = False) -> Optional[dict[str, Any]]:
        """Add what only the emitter knows."""
        event = draft.to_dict()
        now_ns = time.time_ns()
        with self._lock:
            if self._closed and not even_if_closed:
                return None
            seq = self._seq.get(draft.event_class, 0) + 1
            self._seq[draft.event_class] = seq
        event.update(
            id=new_uuid_v7(now_ns // 1_000_000),
            tenant=self.tenant,
            source_id=self.source_id,
            emitter_instance=self.instance,
            emitter_seq=seq,
            _time_unix_nano=now_ns,
        )
        corr = current()
        if corr is not None:
            event["correlation"] = corr.fields()
        return event

    def _hand_off(self) -> None:
        """Send fail-open events one at a time. A failure is a drop."""
        while True:
            event = self._queue.get()
            if event is None:
                return
            if event == _FLUSH:
                self._flush_drops()
                continue
            try:
                self._post(event)
            except Exception as exc:
                self._not_handed_off(event, _reason_for(exc), fail_open=True)
            else:
                self._flush_drops()

    def _heartbeats(self, interval: float) -> None:
        while not self._stop.wait(interval):
            self.emit(self._heartbeat("running"))

    def _heartbeat(self, state: Any) -> Draft:
        """Report the last sequence number per class."""
        with self._lock:
            last = dict(self._seq)
            dropped = self._dropped_since_heartbeat
            self._dropped_since_heartbeat = 0
        return classes.emitter_heartbeat(
            principal=[Principal("service", self.source_id)],
            outcome="succeeded",
            last_seq=last,
            state=state,
            dropped=dropped if dropped > 0 else None,
        )

    def _post(self, event: dict[str, Any]) -> None:
        """Send one event as OTLP JSON and wait for the collector's answer."""
        body = json.dumps(_otlp_request(event)).encode("utf-8")
        request = urllib.request.Request(
            self._url, data=body, method="POST", headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                if response.status != 200:
                    raise _CollectorError(response.status, f"the collector answered {response.status}")
        except urllib.error.HTTPError as exc:
            detail = exc.read(65536).decode("utf-8", "replace").strip()
            raise _CollectorError(exc.code, f"the collector answered {exc.code}: {detail}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise RuntimeError(f"the collector at {self._endpoint} is not reachable: {exc}") from exc


def _otlp_request(event: dict[str, Any]) -> dict[str, Any]:
    """One event as an OTLP logs export request, as docs/spec/otlp-mapping.md defines."""

    def attr(key: str, value: Any) -> dict[str, Any]:
        return {"key": key, "value": _any_value(value)}

    attrs = [attr(name, event[field]) for field, name in _ATTRIBUTES if field in event]
    record: dict[str, Any] = {
        "eventName": event["class"],
        "timeUnixNano": str(event["_time_unix_nano"]),
        "body": _any_value(event["extension"]),
    }
    corr = event.get("correlation") or {}
    if corr.get("trace_id"):
        record["traceId"] = corr["trace_id"]
    if corr.get("span_id"):
        record["spanId"] = corr["span_id"]
    if corr.get("chain_id"):
        attrs.append(attr("audit.chain_id", corr["chain_id"]))
    if corr.get("request_id"):
        attrs.append(attr("audit.request_id", corr["request_id"]))
    record["attributes"] = attrs
    resource = [attr("service.name", event["source_id"]), attr("service.instance.id", event["emitter_instance"])]
    return {"resourceLogs": [{"resource": {"attributes": resource}, "scopeLogs": [{"logRecords": [record]}]}]}


def _any_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        if value == math.trunc(value) and abs(value) <= MAX_SAFE_INTEGER:
            return {"intValue": str(int(value))}
        return {"doubleValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [_any_value(v) for v in value]}}
    if isinstance(value, dict):
        return {"kvlistValue": {"values": [{"key": k, "value": _any_value(value[k])} for k in sorted(value)]}}
    return {}
