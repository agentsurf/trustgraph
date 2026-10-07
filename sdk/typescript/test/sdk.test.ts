import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as audit from "../src/index.ts";
import { CanonicalError, ContractError, Draft, canonicalize, hashHex, parseJson } from "../src/index.ts";
import type { AuditHoldParams } from "../src/index.ts";
import { HASH, WHO, drafts, stamped } from "./samples.ts";

interface Vector {
  name: string;
  input: string;
  canonical: string;
  sha256: string;
  refused?: boolean;
}

test("hash vectors", () => {
  const file = new URL("../../../docs/spec/vectors/canonical.json", import.meta.url);
  const vectors = JSON.parse(readFileSync(file, "utf8")) as Vector[];
  assert.ok(vectors.length >= 8);
  for (const v of vectors) {
    if (v.refused) {
      assert.throws(() => canonicalize(parseJson(v.input)), CanonicalError, v.name);
      continue;
    }
    const value = parseJson(v.input);
    assert.equal(canonicalize(value), v.canonical, v.name);
    assert.equal(hashHex(value), v.sha256, v.name);
  }
});

test("values canonical JSON cannot hold", () => {
  for (const value of [NaN, Infinity, undefined, () => 1, 10n, { k: undefined }, [Symbol("s")]]) {
    assert.throws(() => canonicalize(value), CanonicalError);
  }
  assert.throws(() => parseJson("{a:1}"), CanonicalError);
  assert.equal(canonicalize({ b: [1, 2], a: true, c: -0 }), '{"a":true,"b":[1,2],"c":0}');
});

test("one constructor per class", () => {
  const built = new Set(drafts().map((d) => d.eventClass));
  assert.equal(built.size, 29);
  const constructors = Object.entries(audit)
    .filter(([name, value]) => typeof value === "function" && /^(audit|emitter|resolution|source|record|order|sample|agent|policy|approval|iam)[A-Z]/.test(name))
    .map(([name]) => name);
  assert.equal(constructors.length, built.size);
  for (const fn of constructors) {
    assert.equal((audit as Record<string, unknown>)[fn] instanceof Function, true);
    assert.equal(((audit as unknown as Record<string, Function>)[fn] as Function).length, 1);
  }
  assert.equal("makeDraft" in audit, false);
});

test("draft shape", () => {
  const event = drafts()[0]!.toJSON();
  assert.equal(event["class"], "audit.query");
  assert.equal(event["class_version"], 1);
  assert.equal(event["action"], "audit.query");
  assert.deepEqual(event["principal"], [
    { kind: "human", id: "alice@acme.test", system: "okta" },
    { kind: "agent", id: "agent-7" },
  ]);
  assert.equal(event["payload_hash"], HASH);
  const ext = event["extension"] as Record<string, unknown>;
  assert.equal(ext["as_of"], "2026-10-06T14:02:00Z");
  assert.equal("question" in ext, false);
  canonicalize(stamped());
});

const hold = (change: Record<string, unknown> = {}) =>
  audit.auditHold({
    principal: WHO, outcome: "succeeded", hold_id: "h", operation: "placed", scope: {}, ...change,
  } as AuditHoldParams);

test("optional core fields are omitted and the draft is a copy", () => {
  const d = hold();
  const event = d.toJSON();
  for (const key of ["resource", "authority", "payload_ref", "payload_hash"]) {
    assert.equal(key in event, false);
  }
  (event["extension"] as Record<string, Record<string, unknown>>)["scope"]!["x"] = 1;
  assert.deepEqual((d.toJSON()["extension"] as Record<string, unknown>)["scope"], {});
  assert.equal(JSON.stringify(d), JSON.stringify(d.toJSON()));
});

test("no generic constructor", () => {
  assert.throws(() => new Draft(Symbol("draft"), { class: "made.up.thing" }), TypeError);
});

test("refusals", () => {
  const cases: [string, Record<string, unknown>][] = [
    ["principal must be a non-empty list", { principal: [] }],
    ["principal must be a non-empty list", { principal: "alice" }],
    ["principal[0] must be an object", { principal: [null] }],
    ["principal[0].kind", { principal: [{ kind: "robot", id: "x" }] }],
    ["principal[0].id", { principal: [{ kind: "human", id: "" }] }],
    ["principal[0].system", { principal: [{ kind: "human", id: "a", system: "" }] }],
    ["outcome must be one of", { outcome: "ok" }],
    ["operation must be one of", { operation: "paused" }],
    ["hold_id must be a string", { hold_id: 7 }],
    ["scope must be an object", { scope: ["a"] }],
    ["scope must be an object", { scope: null }],
    ["reason must be a string", { reason: 1 }],
    ["action must be a non-empty string", { action: "" }],
    ["resource must be a non-empty string", { resource: "" }],
    ["authority must be a non-empty string", { authority: 5 }],
    ["payload must hold", { payload: { ref: "x", hash: "md5:1" } }],
  ];
  for (const [message, change] of cases) {
    assert.throws(() => hold(change), (err: unknown) => err instanceof ContractError && err.message.includes(message), message);
  }
});

test("field types", () => {
  const drop = (change: Record<string, unknown>) =>
    audit.auditDrop({
      principal: WHO, outcome: "failed", emitter_instance: "i", dropped_class: "c",
      first_seq: 1, last_seq: 2, count: 2, reason: "spool_full", ...change,
    } as audit.AuditDropParams);
  drop({});
  for (const count of [true, 1.5, 2 ** 60, "2", NaN]) {
    assert.throws(() => drop({ count }), ContractError);
  }
  assert.throws(
    () => audit.auditExport({ principal: WHO, outcome: "succeeded", scope: {}, format: "jsonl", with_proofs: 1 as unknown as boolean }),
    ContractError,
  );
  assert.throws(
    () => audit.auditQuery({ principal: WHO, outcome: "attempted", query: "q", scope: {}, as_of: "today" }),
    ContractError,
  );
  for (const segments of ["t/a/seg/1", [1], null]) {
    assert.throws(
      () =>
        audit.auditTombstone({
          principal: WHO, outcome: "succeeded", segments: segments as unknown as string[],
          retention_class: "execution", rule: "30d", rule_version: 1, event_count: 1,
        }),
      ContractError,
    );
  }
});
