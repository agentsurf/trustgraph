// A small order service that audits what it does. Node 22.18 or later runs
// TypeScript directly; nothing to install.
//
//     node examples/orders-node/app.ts
//
// It listens on 127.0.0.1:18082 (ORDERS_PORT changes it) and reads
// TRUSTGRAPH_TENANT and TRUSTGRAPH_COLLECTOR from the environment.

import { createServer } from "node:http";
import { randomUUID } from "node:crypto";

import { Correlation, Emitter, NotRecorded, withCorrelation } from "../../sdk/typescript/src/index.ts";

const SOURCE = "orders-node";
const audit = new Emitter({
  tenant: process.env["TRUSTGRAPH_TENANT"]!,
  sourceId: SOURCE,
  endpoint: process.env["TRUSTGRAPH_COLLECTOR"] ?? "http://127.0.0.1:4318",
});
const orders = new Map<string, unknown>();

const server = createServer(async (req, res) => {
  const reply = (status: number, body: unknown): void => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  };
  if (req.method !== "POST" || req.url !== "/orders") return reply(404, { error: "not found" });
  const user = req.headers["x-user"];
  if (typeof user !== "string" || user === "") return reply(401, { error: "send X-User: who is placing the order" });
  let raw = "";
  for await (const chunk of req) raw += chunk;
  const order = JSON.parse(raw || "{}") as { amount?: number; currency?: string; customer_email?: string };
  const orderId = "ord-" + randomUUID().slice(0, 8);
  // Carry the caller's chain id if it sent one; start a chain if not.
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(req.headers)) if (typeof value === "string") headers[name] = value;
  await withCorrelation(Correlation.fromHeaders(headers), async () => {
    try {
      // Fail-closed: this resolves only once the collector has the event on
      // disk. Record first, then act.
      await audit.orderPlaced({
        principal: [{ kind: "human", id: user }, { kind: "service", id: SOURCE }],
        outcome: "succeeded",
        resource: "order/" + orderId,
        order_id: orderId,
        amount: Number(order.amount ?? 0),
        currency: order.currency ?? "EUR",
        ...(order.customer_email ? { customer_email: order.customer_email } : {}),
      });
    } catch (err) {
      if (!(err instanceof NotRecorded)) throw err;
      // Not recorded means not done.
      return reply(503, { error: "the order was not placed: it could not be recorded", why: err.message });
    }
    orders.set(orderId, order); // the business action
    reply(201, { order_id: orderId, orders_placed: orders.size });
  });
});

const port = Number(process.env["ORDERS_PORT"] ?? 18082);
server.listen(port, "127.0.0.1", () => console.log(`orders service (node) listening on 127.0.0.1:${port}`));
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, async () => {
    server.close();
    await audit.close(); // sends what is outstanding and a final heartbeat
    process.exit(0);
  });
}
