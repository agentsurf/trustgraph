from __future__ import annotations

import json
import re
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

from trustgraph_audit import Correlation, Emitter, NotRecorded, PayloadRef, Principal, classes, correlation
from trustgraph_audit.correlation import current, new_uuid_v7

TENANT = "0199be00-0000-7000-8000-00000000ac3e"
WHO = [Principal("human", "alice", "okta"), Principal("service", "svc")]
UUID_V7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


class FakeCollector:
    """Accepts OTLP JSON as the collector does, and can be told to fail."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.status = 200
        self.delay = 0.0
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                time.sleep(outer.delay)
                if self.path != "/v1/logs" or self.headers.get("Content-Type") != "application/json":
                    self.send_error(404)
                    return
                if outer.status != 200:
                    payload = b"sending queue is full"
                    self.send_response(outer.status)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                request = json.loads(body)
                with outer.lock:
                    for rl in request["resourceLogs"]:
                        resource = {a["key"]: a["value"] for a in rl["resource"]["attributes"]}
                        for sl in rl["scopeLogs"]:
                            for rec in sl["logRecords"]:
                                outer.records.append({"resource": resource, **rec})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def got(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.records)

    def wait_for(self, n: int) -> list[dict[str, Any]]:
        deadline = time.time() + 5
        while len(self.got()) < n:
            if time.time() > deadline:
                raise AssertionError(f"collector has {len(self.got())} records, want {n}")
            time.sleep(0.005)
        return self.got()


def attrs(record: dict[str, Any]) -> dict[str, Any]:
    return {a["key"]: a["value"] for a in record["attributes"]}


def wait_until(cond: Any, what: str) -> None:
    deadline = time.time() + 5
    while not cond():
        if time.time() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.005)


class EmitterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.collector = FakeCollector()
        self.addCleanup(self.collector.close)

    def emitter(self, **change: Any) -> Emitter:
        args: dict[str, Any] = dict(
            tenant=TENANT, source_id="svc", endpoint=self.collector.url, heartbeat_interval=None, timeout=2.0
        )
        args.update(change)
        e = Emitter(**args)
        self.addCleanup(e.close)
        return e

    def test_wire_format(self) -> None:
        e = self.emitter()
        chain = Correlation.new_chain().for_call()
        with correlation(chain):
            e.sample_action(
                principal=WHO, outcome="attempted", resource="account-1", authority="grant-1",
                payload=PayloadRef("s3://b/k", "sha256:" + "0" * 64),
                operation="transfer", amount=12.5, note="a secret",
            )
        # A fail-closed emit has returned, so the collector already has it.
        records = self.collector.got()
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["eventName"], "sample.action")
        self.assertEqual(rec["resource"]["service.name"], {"stringValue": "svc"})
        self.assertEqual(rec["resource"]["service.instance.id"], {"stringValue": e.instance})
        self.assertTrue(rec["timeUnixNano"].isdigit())
        self.assertLess(abs(int(rec["timeUnixNano"]) / 1e9 - time.time()), 60)
        self.assertEqual(rec["traceId"], chain.trace_id)
        self.assertEqual(rec["spanId"], chain.span_id)
        a = attrs(rec)
        self.assertRegex(a["audit.id"]["stringValue"], UUID_V7)
        self.assertEqual(a["audit.class_version"], {"intValue": "1"})
        self.assertEqual(a["audit.tenant"], {"stringValue": TENANT})
        self.assertEqual(a["audit.seq"], {"intValue": "1"})
        self.assertEqual(a["audit.action"], {"stringValue": "sample.action"})
        self.assertEqual(a["audit.outcome"], {"stringValue": "attempted"})
        self.assertEqual(a["audit.resource"], {"stringValue": "account-1"})
        self.assertEqual(a["audit.authority"], {"stringValue": "grant-1"})
        self.assertEqual(a["audit.payload_ref"], {"stringValue": "s3://b/k"})
        self.assertEqual(a["audit.chain_id"], {"stringValue": chain.chain_id})
        self.assertEqual(a["audit.request_id"], {"stringValue": f"{chain.chain_id}.{chain.span_id}"})
        first = a["audit.principal"]["arrayValue"]["values"][0]["kvlistValue"]["values"]
        self.assertEqual(
            first,
            [
                {"key": "id", "value": {"stringValue": "alice"}},
                {"key": "kind", "value": {"stringValue": "human"}},
                {"key": "system", "value": {"stringValue": "okta"}},
            ],
        )
        body = {kv["key"]: kv["value"] for kv in rec["body"]["kvlistValue"]["values"]}
        self.assertEqual(body["amount"], {"doubleValue": 12.5})
        self.assertEqual(body["note"], {"stringValue": "a secret"})
        self.assertNotIn("_time_unix_nano", json.dumps(rec))

    def test_sequence_is_per_class(self) -> None:
        e = self.emitter()
        for _ in range(3):
            e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        e.sample_view(principal=WHO, outcome="succeeded", page="/home")
        e.emit(classes.sample_view(principal=WHO, outcome="succeeded", page="/again"))
        records = self.collector.wait_for(5)
        seqs = [(r["eventName"], attrs(r)["audit.seq"]["intValue"]) for r in records]
        self.assertEqual(seqs[:3], [("sample.action", "1"), ("sample.action", "2"), ("sample.action", "3")])
        self.assertEqual(sorted(seqs[3:]), [("sample.view", "1"), ("sample.view", "2")])
        self.assertEqual(len({attrs(r)["audit.id"]["stringValue"] for r in records}), 5)
        self.assertNotIn("traceId", records[0])

    def test_fail_closed_raises_and_the_action_must_not_run(self) -> None:
        e = self.emitter()
        ran = []
        for status in (503, 400, 500):
            self.collector.status = status
            with self.assertRaises(NotRecorded) as caught:
                e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
                ran.append(status)
            self.assertIn(str(status), str(caught.exception))
        self.assertIn("sending queue is full", str(caught.exception))
        self.assertEqual(ran, [])
        self.assertEqual(e.dropped, 0)
        self.collector.status = 200
        e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        # Each attempt used a sequence number: the hole is visible.
        actions = [r for r in self.collector.got() if r["eventName"] == "sample.action"]
        self.assertEqual(attrs(actions[0])["audit.seq"], {"intValue": "4"})

        slow = self.emitter(timeout=0.05)
        self.collector.delay = 0.3
        with self.assertRaises(NotRecorded):
            slow.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        self.collector.delay = 0.0

        down = self.emitter(endpoint="http://127.0.0.1:1")
        with self.assertRaises(NotRecorded) as caught:
            down.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        self.assertIn("not reachable", str(caught.exception))

    def test_fail_open_never_blocks_and_counts_drops(self) -> None:
        e = self.emitter()
        self.collector.delay = 0.1
        start = time.time()
        for _ in range(5):
            e.sample_view(principal=WHO, outcome="succeeded", page="/a")
        self.assertLess(time.time() - start, 0.08)
        self.collector.wait_for(5)
        self.assertEqual(e.dropped, 0)

        self.collector.delay = 0.0
        self.collector.status = 503
        for _ in range(3):
            e.sample_view(principal=WHO, outcome="succeeded", page="/b")
        wait_until(lambda: e.dropped == 3, "three drops")
        self.assertEqual(len([r for r in self.collector.got() if r["eventName"] == "sample.view"]), 5)

        self.collector.status = 200
        self.collector.delay = 0.2
        small = self.emitter(queue_size=2)
        for _ in range(10):
            small.sample_view(principal=WHO, outcome="succeeded", page="/c")
        self.assertIn(small.dropped, (7, 8))
        self.collector.delay = 0.0

        down = self.emitter(endpoint="http://127.0.0.1:1")
        down.sample_view(principal=WHO, outcome="succeeded", page="/d")
        wait_until(lambda: down.dropped == 1, "a drop when the collector is down")

    def test_heartbeat_and_close(self) -> None:
        e = self.emitter(heartbeat_interval=0.04)
        e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        self.collector.status = 503
        e.sample_view(principal=WHO, outcome="succeeded", page="/dropped")
        wait_until(lambda: e.dropped >= 1, "a drop")
        self.collector.status = 200

        def heartbeats() -> list[dict[str, Any]]:
            return [r for r in self.collector.got() if r["eventName"] == "emitter.heartbeat"]

        wait_until(lambda: len(heartbeats()) >= 2, "two heartbeats")
        saw_drop = False
        for hb in heartbeats():
            body = {kv["key"]: kv["value"] for kv in hb["body"]["kvlistValue"]["values"]}
            last = {kv["key"]: kv["value"] for kv in body["last_seq"]["kvlistValue"]["values"]}
            self.assertEqual(body["state"], {"stringValue": "running"})
            self.assertEqual(last["sample.action"], {"intValue": "2"})
            self.assertEqual(last["sample.view"], {"intValue": "1"})
            saw_drop = saw_drop or "dropped" in body
        self.assertTrue(saw_drop, "no heartbeat reported the dropped event")

        e.close()
        final = self.collector.got()[-1]
        body = {kv["key"]: kv["value"] for kv in final["body"]["kvlistValue"]["values"]}
        self.assertEqual(final["eventName"], "emitter.heartbeat")
        self.assertEqual(body["state"], {"stringValue": "final"})
        e.close()  # twice is fine

        count = len(self.collector.got())
        with self.assertRaises(NotRecorded):
            e.sample_action(principal=WHO, outcome="attempted", operation="late")
        before = e.dropped
        e.sample_view(principal=WHO, outcome="succeeded", page="/late")
        self.assertEqual(e.dropped, before + 1)
        self.assertEqual(len(self.collector.got()), count)

    def drops(self) -> list[dict[str, Any]]:
        out = []
        for r in self.collector.got():
            if r["eventName"] == "audit.drop":
                body = {kv["key"]: next(iter(kv["value"].values())) for kv in r["body"]["kvlistValue"]["values"]}
                body["_seq"] = attrs(r)["audit.seq"]["intValue"]
                body["_instance"] = r["resource"]["service.instance.id"]["stringValue"]
                out.append(body)
        return out

    def test_every_number_not_sent_is_reported_in_a_drop_record(self) -> None:
        e = self.emitter()
        self.collector.status = 503
        for _ in range(2):
            with self.assertRaises(NotRecorded):
                e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        self.collector.status = 400
        with self.assertRaises(NotRecorded):
            e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        self.collector.status = 503
        e.sample_view(principal=WHO, outcome="succeeded", page="/x")
        e.sample_view(principal=WHO, outcome="succeeded", page="/y")
        wait_until(lambda: e.dropped == 2, "two drops")
        self.assertEqual(self.collector.got(), [])

        # The collector is back: the next event that gets through carries the drop records after it.
        self.collector.status = 200
        e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        wait_until(lambda: len(self.drops()) == 3, "three drop records")
        got = {(d["dropped_class"], d["reason"]): (d["first_seq"], d["last_seq"], d["count"]) for d in self.drops()}
        self.assertEqual(
            got,
            {
                ("sample.action", "spool_full"): ("1", "2", "2"),
                ("sample.action", "collector_refused"): ("3", "3", "1"),
                ("sample.view", "spool_full"): ("1", "2", "2"),
            },
        )
        self.assertEqual(sorted(d["_seq"] for d in self.drops()), ["1", "2", "3"])
        self.assertTrue(all(d["emitter_instance"] == e.instance for d in self.drops()))
        # Reported once.
        e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        time.sleep(0.1)
        self.assertEqual(len(self.drops()), 3)

    def test_drops_are_reported_on_close_before_the_final_heartbeat(self) -> None:
        e = self.emitter()
        self.collector.status = 503
        with self.assertRaises(NotRecorded):
            e.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        self.collector.status = 200
        e.close()
        records = self.collector.got()
        self.assertEqual([r["eventName"] for r in records], ["audit.drop", "emitter.heartbeat"])
        body = {kv["key"]: kv["value"] for kv in records[1]["body"]["kvlistValue"]["values"]}
        last = {kv["key"]: kv["value"] for kv in body["last_seq"]["kvlistValue"]["values"]}
        self.assertEqual(last["audit.drop"], {"intValue": "1"})
        self.assertEqual(last["sample.action"], {"intValue": "1"})

    def test_a_collector_that_is_down_is_reported_as_unavailable(self) -> None:
        down = self.emitter(endpoint="http://127.0.0.1:1")
        with self.assertRaises(NotRecorded):
            down.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        down._url = self.collector.url + "/v1/logs"  # the collector comes back
        down.sample_action(principal=WHO, outcome="attempted", operation="transfer")
        wait_until(lambda: len(self.drops()) == 1, "a drop record")
        self.assertEqual((self.drops()[0]["reason"], self.drops()[0]["first_seq"]), ("collector_unavailable", "1"))

    def test_context_manager_sends_the_final_heartbeat(self) -> None:
        with Emitter(tenant=TENANT, source_id="svc", endpoint=self.collector.url, heartbeat_interval=None) as e:
            e.sample_view(principal=WHO, outcome="succeeded", page="/x")
        records = self.collector.got()
        self.assertEqual([r["eventName"] for r in records], ["sample.view", "emitter.heartbeat"])

    def test_configuration(self) -> None:
        for bad in (dict(tenant="acme", source_id="svc"), dict(tenant=TENANT, source_id=""), dict(tenant=None, source_id="svc")):
            with self.subTest(bad), self.assertRaises(ValueError):
                Emitter(**bad)
        a = Emitter(tenant=TENANT, source_id="svc", heartbeat_interval=None)
        b = Emitter(tenant=TENANT, source_id="svc", heartbeat_interval=None)
        self.addCleanup(a.close, 0.1)
        self.addCleanup(b.close, 0.1)
        self.assertNotEqual(a.instance, b.instance)
        self.assertTrue(a.instance.startswith("svc-"))
        with self.assertRaises(TypeError):
            a.emit({"class": "made.up.thing"})  # type: ignore[arg-type]


class CorrelationTest(unittest.TestCase):
    def test_chain_and_calls(self) -> None:
        root = Correlation.new_chain()
        self.assertRegex(root.chain_id, UUID_V7)
        self.assertEqual((len(root.trace_id), len(root.span_id), root.request_id), (32, 16, None))
        child = root.child_span()
        self.assertEqual((child.trace_id, child.chain_id), (root.trace_id, root.chain_id))
        self.assertNotEqual(child.span_id, root.span_id)
        call = root.for_call()
        self.assertEqual(call.request_id, f"{root.chain_id}.{call.span_id}")
        self.assertEqual(len(call.request_id or ""), 53)
        self.assertNotEqual(root.for_call().request_id, call.request_id)

    def test_headers_round_trip(self) -> None:
        root = Correlation.new_chain()
        call = root.for_call()
        headers = {"baggage": "user=alice, audit.chain_id=stale;prop=1"}
        call.inject(headers)
        self.assertEqual(headers["traceparent"], f"00-{call.trace_id}-{call.span_id}-01")
        self.assertEqual(headers["audit-chain-id"], root.chain_id)
        self.assertEqual(headers["baggage"], f"user=alice,audit.chain_id={root.chain_id}")
        received = Correlation.from_headers({k.title(): v for k, v in headers.items()})
        self.assertEqual((received.chain_id, received.trace_id, received.span_id), (root.chain_id, root.trace_id, call.span_id))
        self.assertIsNone(received.request_id)
        del headers["audit-chain-id"]
        self.assertEqual(Correlation.from_headers(headers).chain_id, root.chain_id)
        for bad in ({}, {"traceparent": "garbage", "audit-chain-id": "not-a-uuid"}, {"traceparent": f"00-{'0' * 32}-{'1' * 16}-01"}):
            got = Correlation.from_headers(bad)
            self.assertRegex(got.chain_id, UUID_V7)
            self.assertEqual(len(got.trace_id), 32)
            self.assertNotEqual(got.trace_id, "0" * 32)

    def test_context(self) -> None:
        self.assertIsNone(current())
        a, b = Correlation.new_chain(), Correlation.new_chain()
        with correlation(a):
            self.assertEqual(current(), a)
            with correlation(b):
                self.assertEqual(current(), b)
            self.assertEqual(current(), a)
            seen: list[Optional[Correlation]] = []
            t = threading.Thread(target=lambda: seen.append(current()))
            t.start()
            t.join()
            self.assertEqual(seen, [None])  # another thread is another request
        self.assertIsNone(current())

    def test_uuid_v7_sorts_by_time(self) -> None:
        self.assertLess(new_uuid_v7(1_000), new_uuid_v7(2_000))
        self.assertRegex(new_uuid_v7(), UUID_V7)


if __name__ == "__main__":
    unittest.main()
