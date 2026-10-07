import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, afterEach, before, beforeEach, test } from "node:test";

import { Correlation, Emitter, NotRecorded, currentCorrelation, newUuidV7, sampleView, withCorrelation } from "../src/index.ts";
import type { EmitterOptions, Principal } from "../src/index.ts";

const TENANT = "0199be00-0000-7000-8000-00000000ac3e";
const WHO: Principal[] = [
  { kind: "human", id: "alice", system: "okta" },
  { kind: "service", id: "svc" },
];
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type Value = Record<string, unknown>;
interface Rec {
  eventName: string;
  timeUnixNano: string;
  traceId?: string;
  spanId?: string;
  attributes: { key: string; value: Value }[];
  body: { kvlistValue: { values: { key: string; value: Value }[] } };
  resource: Record<string, Value>;
}

// Accepts OTLP JSON as the collector does, and can be told to fail.
const collector = { records: [] as Rec[], status: 200, delayMs: 0, url: "" };
let server: Server;
const emitters: Emitter[] = [];

before(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      setTimeout(() => {
        if (req.url !== "/v1/logs" || req.headers["content-type"] !== "application/json") {
          res.writeHead(404).end();
          return;
        }
        if (collector.status !== 200) {
          res.writeHead(collector.status).end("sending queue is full");
          return;
        }
        const request = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        for (const rl of request.resourceLogs) {
          const resource: Record<string, Value> = {};
          for (const a of rl.resource.attributes) resource[a.key] = a.value;
          for (const sl of rl.scopeLogs) for (const rec of sl.logRecords) collector.records.push({ ...rec, resource });
        }
        res.writeHead(200, { "Content-Type": "application/json" }).end("{}");
      }, collector.delayMs);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  collector.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(async () => {
  await Promise.all(emitters.map((e) => e.close()));
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  collector.records = [];
  collector.status = 200;
  collector.delayMs = 0;
});

// Each test's emitters are stopped before the next test starts, so nothing
// from one test arrives during another.
afterEach(async () => {
  collector.status = 200;
  collector.delayMs = 0;
  await Promise.all(emitters.splice(0).map((e) => e.close()));
  await new Promise((r) => setTimeout(r, 350));
});

/** The records one emitter sent, optionally of one class. */
function from(e: Emitter, eventClass?: string): Rec[] {
  return collector.records.filter(
    (r) => (r.resource["service.instance.id"] as { stringValue: string }).stringValue === e.instance && (eventClass === undefined || r.eventName === eventClass),
  );
}

function emitter(change: Partial<EmitterOptions> = {}): Emitter {
  const e = new Emitter({ tenant: TENANT, sourceId: "svc", endpoint: collector.url, heartbeatIntervalMs: 0, timeoutMs: 2000, ...change });
  emitters.push(e);
  return e;
}

const attrs = (rec: Rec) => Object.fromEntries(rec.attributes.map((a) => [a.key, a.value]));
const body = (rec: Rec) => Object.fromEntries(rec.body.kvlistValue.values.map((kv) => [kv.key, kv.value]));

async function waitUntil(cond: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5000;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

test("wire format", async () => {
  const e = emitter();
  const chain = Correlation.newChain().forCall();
  await withCorrelation(chain, () =>
    e.sampleAction({
      principal: WHO, outcome: "attempted", resource: "account-1", authority: "grant-1",
      payload: { ref: "s3://b/k", hash: "sha256:" + "0".repeat(64) },
      operation: "transfer", amount: 12.5, note: "a secret",
    }),
  );
  // A fail-closed emit has resolved, so the collector already has it.
  assert.equal(collector.records.length, 1);
  const rec = collector.records[0]!;
  assert.equal(rec.eventName, "sample.action");
  assert.deepEqual(rec.resource["service.name"], { stringValue: "svc" });
  assert.deepEqual(rec.resource["service.instance.id"], { stringValue: e.instance });
  assert.match(rec.timeUnixNano, /^\d+$/);
  assert.ok(Math.abs(Number(BigInt(rec.timeUnixNano) / 1_000_000n) - Date.now()) < 60_000);
  assert.equal(rec.traceId, chain.traceId);
  assert.equal(rec.spanId, chain.spanId);
  const a = attrs(rec);
  assert.match((a["audit.id"] as { stringValue: string }).stringValue, UUID_V7);
  assert.deepEqual(a["audit.class_version"], { intValue: "1" });
  assert.deepEqual(a["audit.tenant"], { stringValue: TENANT });
  assert.deepEqual(a["audit.seq"], { intValue: "1" });
  assert.deepEqual(a["audit.action"], { stringValue: "sample.action" });
  assert.deepEqual(a["audit.outcome"], { stringValue: "attempted" });
  assert.deepEqual(a["audit.resource"], { stringValue: "account-1" });
  assert.deepEqual(a["audit.authority"], { stringValue: "grant-1" });
  assert.deepEqual(a["audit.payload_ref"], { stringValue: "s3://b/k" });
  assert.deepEqual(a["audit.chain_id"], { stringValue: chain.chainId });
  assert.deepEqual(a["audit.request_id"], { stringValue: `${chain.chainId}.${chain.spanId}` });
  assert.deepEqual((a["audit.principal"] as { arrayValue: { values: Value[] } }).arrayValue.values[0], {
    kvlistValue: {
      values: [
        { key: "id", value: { stringValue: "alice" } },
        { key: "kind", value: { stringValue: "human" } },
        { key: "system", value: { stringValue: "okta" } },
      ],
    },
  });
  assert.deepEqual(body(rec)["amount"], { doubleValue: 12.5 });
  assert.deepEqual(body(rec)["note"], { stringValue: "a secret" });
  assert.equal(JSON.stringify(rec).includes("_time_unix_nano"), false);
});

test("sequence is per class", async () => {
  const e = emitter();
  for (let i = 0; i < 3; i++) await e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" });
  await e.sampleView({ principal: WHO, outcome: "succeeded", page: "/home" });
  await e.emit(sampleView({ principal: WHO, outcome: "succeeded", page: "/again" }));
  await waitUntil(() => collector.records.length === 5, "five records");
  const seqs = collector.records.map((r) => `${r.eventName}:${(attrs(r)["audit.seq"] as { intValue: string }).intValue}`);
  assert.deepEqual(seqs.slice(0, 3), ["sample.action:1", "sample.action:2", "sample.action:3"]);
  assert.deepEqual(seqs.slice(3).sort(), ["sample.view:1", "sample.view:2"]);
  assert.equal(new Set(collector.records.map((r) => (attrs(r)["audit.id"] as { stringValue: string }).stringValue)).size, 5);
  assert.equal("traceId" in collector.records[0]!, false);
});

test("fail-closed rejects and the action must not run", async () => {
  const e = emitter();
  const ran: number[] = [];
  for (const status of [503, 400, 500]) {
    collector.status = status;
    await assert.rejects(
      async () => {
        await e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" });
        ran.push(status);
      },
      (err: unknown) => err instanceof NotRecorded && err.message.includes(String(status)) && err.message.includes("sending queue is full"),
    );
  }
  assert.deepEqual(ran, []);
  assert.equal(e.dropped, 0);
  collector.status = 200;
  await e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" });
  // Each attempt used a sequence number: the hole is visible.
  assert.deepEqual(attrs(collector.records.find((r) => r.eventName === "sample.action")!)["audit.seq"], { intValue: "4" });

  const slow = emitter({ timeoutMs: 50 });
  collector.delayMs = 300;
  await assert.rejects(() => slow.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" }), NotRecorded);
  collector.delayMs = 0;

  const down = emitter({ endpoint: "http://127.0.0.1:1" });
  await assert.rejects(
    () => down.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" }),
    (err: unknown) => err instanceof NotRecorded && err.message.includes("not reachable"),
  );
});

test("fail-open never waits and counts drops", async () => {
  const e = emitter();
  collector.delayMs = 100;
  const start = Date.now();
  for (let i = 0; i < 5; i++) await e.sampleView({ principal: WHO, outcome: "succeeded", page: "/a" });
  assert.ok(Date.now() - start < 80, "fail-open emits waited for the collector");
  await waitUntil(() => from(e, "sample.view").length === 5, "five records");
  await new Promise((r) => setTimeout(r, 150)); // the last answer is back
  assert.equal(e.dropped, 0);

  collector.delayMs = 0;
  collector.status = 503;
  for (let i = 0; i < 3; i++) await e.sampleView({ principal: WHO, outcome: "succeeded", page: "/b" });
  await waitUntil(() => e.dropped === 3, "three drops");
  assert.equal(from(e, "sample.view").length, 5);

  collector.status = 200;
  collector.delayMs = 200;
  const small = emitter({ queueSize: 2 });
  for (let i = 0; i < 10; i++) await small.sampleView({ principal: WHO, outcome: "succeeded", page: "/c" });
  assert.ok(small.dropped === 7 || small.dropped === 8, `dropped ${small.dropped}`);
  collector.delayMs = 0;

  const down = emitter({ endpoint: "http://127.0.0.1:1" });
  await down.sampleView({ principal: WHO, outcome: "succeeded", page: "/d" });
  await waitUntil(() => down.dropped === 1, "a drop when the collector is down");
});

test("heartbeat and close", async () => {
  const e = emitter({ heartbeatIntervalMs: 40 });
  await e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" });
  await e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" });
  collector.status = 503;
  await e.sampleView({ principal: WHO, outcome: "succeeded", page: "/dropped" });
  await waitUntil(() => e.dropped >= 1, "a drop");
  collector.status = 200;

  const heartbeats = () => collector.records.filter((r) => r.eventName === "emitter.heartbeat");
  await waitUntil(() => heartbeats().length >= 2, "two heartbeats");
  let sawDrop = false;
  for (const hb of heartbeats()) {
    const b = body(hb);
    const last = Object.fromEntries(
      (b["last_seq"] as { kvlistValue: { values: { key: string; value: Value }[] } }).kvlistValue.values.map((kv) => [kv.key, kv.value]),
    );
    assert.deepEqual(b["state"], { stringValue: "running" });
    assert.deepEqual(last["sample.action"], { intValue: "2" });
    assert.deepEqual(last["sample.view"], { intValue: "1" });
    sawDrop ||= "dropped" in b;
  }
  assert.ok(sawDrop, "no heartbeat reported the dropped event");

  await e.close();
  const final = collector.records.at(-1)!;
  assert.equal(final.eventName, "emitter.heartbeat");
  assert.deepEqual(body(final)["state"], { stringValue: "final" });
  await e.close(); // twice is fine

  const count = collector.records.length;
  await assert.rejects(() => e.sampleAction({ principal: WHO, outcome: "attempted", operation: "late" }), NotRecorded);
  const before = e.dropped;
  await e.sampleView({ principal: WHO, outcome: "succeeded", page: "/late" });
  assert.equal(e.dropped, before + 1);
  assert.equal(collector.records.length, count);
});

function drops(): Record<string, string>[] {
  return collector.records
    .filter((r) => r.eventName === "audit.drop")
    .map((r) => {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(body(r))) out[k] = String(Object.values(v)[0]);
      out["_seq"] = (attrs(r)["audit.seq"] as { intValue: string }).intValue;
      out["_instance"] = (r.resource["service.instance.id"] as { stringValue: string }).stringValue;
      return out;
    });
}

test("every number not sent is reported in a drop record", async () => {
  const e = emitter();
  const action = () => e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" });
  collector.status = 503;
  await assert.rejects(action, NotRecorded);
  await assert.rejects(action, NotRecorded);
  collector.status = 400;
  await assert.rejects(action, NotRecorded);
  collector.status = 503;
  await e.sampleView({ principal: WHO, outcome: "succeeded", page: "/x" });
  await e.sampleView({ principal: WHO, outcome: "succeeded", page: "/y" });
  await waitUntil(() => e.dropped === 2, "two drops");
  assert.equal(collector.records.length, 0);

  // The collector is back: the next event that gets through carries the drop records after it.
  collector.status = 200;
  await action();
  await waitUntil(() => drops().length === 3, "three drop records");
  const got = Object.fromEntries(drops().map((d) => [`${d["dropped_class"]}/${d["reason"]}`, [d["first_seq"], d["last_seq"], d["count"]]]));
  assert.deepEqual(got, {
    "sample.action/spool_full": ["1", "2", "2"],
    "sample.action/collector_refused": ["3", "3", "1"],
    "sample.view/spool_full": ["1", "2", "2"],
  });
  assert.deepEqual(drops().map((d) => d["_seq"]).sort(), ["1", "2", "3"]);
  assert.ok(drops().every((d) => d["emitter_instance"] === e.instance));
  // Reported once.
  await action();
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(drops().length, 3);
});

test("drops are reported on close, before the final heartbeat", async () => {
  const e = emitter();
  collector.status = 503;
  await assert.rejects(() => e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" }), NotRecorded);
  collector.status = 200;
  await e.close();
  assert.deepEqual(collector.records.map((r) => r.eventName), ["audit.drop", "emitter.heartbeat"]);
  const last = Object.fromEntries(
    (body(collector.records[1]!)["last_seq"] as { kvlistValue: { values: { key: string; value: Value }[] } }).kvlistValue.values.map((kv) => [kv.key, kv.value]),
  );
  assert.deepEqual(last["audit.drop"], { intValue: "1" });
  assert.deepEqual(last["sample.action"], { intValue: "1" });
});

test("a collector that is down is reported as unavailable", async () => {
  // A port that refuses, then the real collector: one emitter cannot change
  // endpoint, so a tiny proxy server stands in for the collector coming back.
  const { createServer: create } = await import("node:http");
  let up = false;
  const proxy = create((req, res) => {
    if (!up) {
      req.socket.destroy();
      return;
    }
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", async () => {
      const r = await fetch(collector.url + "/v1/logs", { method: "POST", headers: { "Content-Type": "application/json" }, body: Buffer.concat(chunks) });
      res.writeHead(r.status).end(await r.text());
    });
  });
  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const { port } = proxy.address() as { port: number };
  const e = emitter({ endpoint: `http://127.0.0.1:${port}` });
  const action = () => e.sampleAction({ principal: WHO, outcome: "attempted", operation: "transfer" });
  await assert.rejects(action, NotRecorded);
  up = true;
  await action();
  await waitUntil(() => drops().length === 1, "a drop record");
  assert.deepEqual([drops()[0]!["reason"], drops()[0]!["first_seq"]], ["collector_unavailable", "1"]);
  await e.close();
  proxy.closeAllConnections();
  await new Promise<void>((resolve) => proxy.close(() => resolve()));
});

test("configuration", async () => {
  for (const bad of [{ tenant: "acme", sourceId: "svc" }, { tenant: TENANT, sourceId: "" }]) {
    assert.throws(() => new Emitter(bad), TypeError);
  }
  const a = emitter();
  const b = emitter();
  assert.notEqual(a.instance, b.instance);
  assert.ok(a.instance.startsWith("svc-"));
  await assert.rejects(() => a.emit({ class: "made.up.thing" } as never), TypeError);
});

test("correlation: chains, calls and headers", () => {
  const root = Correlation.newChain();
  assert.match(root.chainId, UUID_V7);
  assert.deepEqual([root.traceId.length, root.spanId.length, root.requestId], [32, 16, undefined]);
  const child = root.childSpan();
  assert.deepEqual([child.traceId, child.chainId], [root.traceId, root.chainId]);
  assert.notEqual(child.spanId, root.spanId);
  const call = root.forCall();
  assert.equal(call.requestId, `${root.chainId}.${call.spanId}`);
  assert.equal(call.requestId?.length, 53);
  assert.notEqual(root.forCall().requestId, call.requestId);

  const headers: Record<string, string> = { baggage: "user=alice, audit.chain_id=stale;prop=1" };
  call.inject(headers);
  assert.equal(headers["traceparent"], `00-${call.traceId}-${call.spanId}-01`);
  assert.equal(headers["audit-chain-id"], root.chainId);
  assert.equal(headers["baggage"], `user=alice,audit.chain_id=${root.chainId}`);
  const received = Correlation.fromHeaders({ Traceparent: headers["traceparent"], "Audit-Chain-Id": headers["audit-chain-id"] });
  assert.deepEqual([received.chainId, received.traceId, received.spanId, received.requestId], [root.chainId, root.traceId, call.spanId, undefined]);
  assert.equal(Correlation.fromHeaders({ baggage: headers["baggage"] }).chainId, root.chainId);
  for (const bad of [{}, { traceparent: "garbage", "audit-chain-id": "not-a-uuid" }, { traceparent: `00-${"0".repeat(32)}-${"1".repeat(16)}-01` }]) {
    const got = Correlation.fromHeaders(bad);
    assert.match(got.chainId, UUID_V7);
    assert.equal(got.traceId.length, 32);
    assert.notEqual(got.traceId, "0".repeat(32));
  }
  assert.ok(newUuidV7(1000) < newUuidV7(2000));
});

test("correlation follows async work and stays apart between requests", async () => {
  assert.equal(currentCorrelation(), undefined);
  const a = Correlation.newChain();
  const b = Correlation.newChain();
  const seen = await Promise.all([
    withCorrelation(a, async () => {
      await new Promise((r) => setTimeout(r, 10));
      return currentCorrelation();
    }),
    withCorrelation(b, async () => {
      await new Promise((r) => setTimeout(r, 1));
      return currentCorrelation();
    }),
  ]);
  assert.deepEqual(seen, [a, b]);
  assert.equal(currentCorrelation(), undefined);
});
