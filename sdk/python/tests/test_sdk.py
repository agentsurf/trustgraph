from __future__ import annotations

import inspect
import json
import unittest
from pathlib import Path
from typing import Any

from trustgraph_audit import (
    CanonicalError,
    ContractError,
    Draft,
    PayloadRef,
    Principal,
    canonicalize,
    classes,
    hash_hex,
    parse_json,
)

from .samples import HASH, WHO, drafts, stamped

VECTORS = Path(__file__).resolve().parents[3] / "docs" / "spec" / "vectors" / "canonical.json"


class Vectors(unittest.TestCase):
    def test_vectors(self) -> None:
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(vectors), 8)
        for v in vectors:
            with self.subTest(v["name"]):
                if v.get("refused"):
                    with self.assertRaises(CanonicalError):
                        canonicalize(parse_json(v["input"]))
                    continue
                value = parse_json(v["input"])
                self.assertEqual(canonicalize(value).decode("utf-8"), v["canonical"])
                self.assertEqual(hash_hex(value), v["sha256"])

    def test_strict_parsing(self) -> None:
        for text in ('{"a":1,"a":2}', '{"a":{"b":1,"b":1}}', "NaN", "[Infinity]", "{a:1}", ""):
            with self.subTest(text), self.assertRaises(CanonicalError):
                parse_json(text)

    def test_unsupported_values(self) -> None:
        bad: list[Any] = [float("nan"), float("inf"), {1: "x"}, {"k": object()}, b"bytes", 10**400]
        for value in bad:
            with self.subTest(repr(value)), self.assertRaises(CanonicalError):
                canonicalize(value)
        self.assertEqual(canonicalize({"b": (1, 2), "a": True, "c": -0.0}), b'{"a":true,"b":[1,2],"c":0}')


class Constructors(unittest.TestCase):
    def test_one_constructor_per_class(self) -> None:
        built = {d.event_class for d in drafts()}
        names = {name.replace(".", "_") for name in built}
        self.assertEqual(names, set(classes.__all__))
        for name in classes.__all__:
            params = inspect.signature(getattr(classes, name)).parameters
            self.assertNotIn("event_class", params)
            self.assertTrue(all(p.kind is p.KEYWORD_ONLY for p in params.values()))

    def test_draft_shape(self) -> None:
        event = drafts()[0].to_dict()
        self.assertEqual(event["class"], "audit.query")
        self.assertEqual(event["class_version"], 1)
        self.assertEqual(event["action"], "audit.query")
        self.assertEqual(event["principal"][0], {"kind": "human", "id": "alice@acme.test", "system": "okta"})
        self.assertEqual(event["principal"][1], {"kind": "agent", "id": "agent-7"})
        self.assertEqual(event["payload_hash"], HASH)
        self.assertEqual(event["extension"]["as_of"], "2026-10-06T14:02:00Z")
        self.assertNotIn("question", event["extension"])
        canonicalize(stamped())

    def test_optional_core_is_omitted(self) -> None:
        d = classes.audit_hold(principal=WHO, outcome="succeeded", hold_id="h", operation="released", scope={})
        event = d.to_dict()
        for key in ("resource", "authority", "payload_ref", "payload_hash"):
            self.assertNotIn(key, event)
        event["extension"]["scope"]["x"] = 1
        self.assertEqual(d.to_dict()["extension"]["scope"], {})

    def test_no_generic_constructor(self) -> None:
        with self.assertRaises(TypeError):
            Draft(object(), {"class": "made.up.thing"})
        with self.assertRaises(TypeError):
            Draft()  # type: ignore[call-arg]

    def test_missing_required_field(self) -> None:
        with self.assertRaises(TypeError):
            classes.audit_hold(principal=WHO, outcome="succeeded", hold_id="h", operation="placed")  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            classes.audit_hold(WHO, "succeeded")  # type: ignore[misc,call-arg]

    def test_refusals(self) -> None:
        def hold(**change: Any) -> Draft:
            args: dict[str, Any] = dict(principal=WHO, outcome="succeeded", hold_id="h", operation="placed", scope={})
            args.update(change)
            return classes.audit_hold(**args)

        hold()
        cases: dict[str, dict[str, Any]] = {
            "principal must be a non-empty list": {"principal": []},
            "principal[0] must be a Principal": {"principal": [{"kind": "human", "id": "a"}]},
            "principal[0].kind": {"principal": [Principal("robot", "x")]},  # type: ignore[arg-type]
            "principal[0].id": {"principal": [Principal("human", "")]},
            "principal[0].system": {"principal": [Principal("human", "a", "")]},
            "outcome must be one of": {"outcome": "ok"},
            "operation must be one of": {"operation": "paused"},
            "hold_id must be a string": {"hold_id": 7},
            "scope must be a mapping": {"scope": ["a"]},
            "reason must be a string": {"reason": 1},
            "action must be a non-empty string": {"action": ""},
            "resource must be a non-empty string": {"resource": ""},
            "authority must be a non-empty string": {"authority": 5},
            "payload must be a PayloadRef": {"payload": PayloadRef("x", "md5:1")},
        }
        for message, change in cases.items():
            with self.subTest(message):
                with self.assertRaises(ContractError) as caught:
                    hold(**change)
                self.assertIn(message, str(caught.exception))
        with self.assertRaises(ContractError):
            hold(principal="alice")
        with self.assertRaises(ContractError):
            hold(principal=WHO[0])

    def test_field_types(self) -> None:
        base: dict[str, Any] = dict(
            principal=WHO, outcome="failed", emitter_instance="i", dropped_class="c",
            first_seq=1, last_seq=2, count=2, reason="spool_full",
        )
        classes.audit_drop(**base)
        for change in ({"count": True}, {"count": 1.5}, {"count": 2**60}, {"count": "2"}):
            with self.subTest(change), self.assertRaises(ContractError):
                classes.audit_drop(**{**base, **change})
        with self.assertRaises(ContractError):
            classes.audit_export(principal=WHO, outcome="succeeded", scope={}, format="jsonl", with_proofs=1)  # type: ignore[arg-type]
        with self.assertRaises(ContractError):
            classes.audit_query(principal=WHO, outcome="attempted", query="q", scope={}, as_of="today")
        tomb: dict[str, Any] = dict(
            principal=WHO, outcome="succeeded", retention_class="execution", rule="30d", rule_version=1, event_count=1,
        )
        not_lists: list[Any] = ["t/a/seg/1", [1], None]
        for segments in not_lists:
            with self.subTest(segments), self.assertRaises(ContractError):
                classes.audit_tombstone(segments=segments, **tomb)


if __name__ == "__main__":
    unittest.main()
