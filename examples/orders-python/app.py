"""A small order service that audits what it does. Standard library only.

    PYTHONPATH=sdk/python python3 examples/orders-python/app.py

It listens on 127.0.0.1:18081 (ORDERS_PORT changes it) and reads
TRUSTGRAPH_TENANT and TRUSTGRAPH_COLLECTOR from the environment.

    curl -s -X POST -H 'X-User: alice@myco.example' \
         --data '{"amount": 42.5, "customer_email": "bob@example.com"}' \
         http://127.0.0.1:18081/orders
"""

import json
import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

from trustgraph_audit import Correlation, Emitter, NotRecorded, Principal, correlation

SOURCE = "orders-python"
audit = Emitter(
    tenant=os.environ["TRUSTGRAPH_TENANT"],
    source_id=SOURCE,
    endpoint=os.environ.get("TRUSTGRAPH_COLLECTOR", "http://127.0.0.1:4318"),
)
orders: dict[str, dict[str, object]] = {}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: dict[str, object]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        if self.path != "/orders":
            return self.reply(404, {"error": "not found"})
        user = self.headers.get("X-User", "")
        if not user:
            return self.reply(401, {"error": "send X-User: who is placing the order"})
        order = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        order_id = "ord-" + uuid.uuid4().hex[:8]
        # Carry the caller's chain id if it sent one; start a chain if not.
        with correlation(Correlation.from_headers(dict(self.headers.items()))):
            try:
                # Fail-closed: this returns only once the collector has the
                # event on disk. Record first, then act.
                audit.order_placed(
                    principal=[Principal("human", user), Principal("service", SOURCE)],
                    outcome="succeeded",
                    resource="order/" + order_id,
                    order_id=order_id,
                    amount=float(order.get("amount", 0)),
                    currency=str(order.get("currency", "EUR")),
                    customer_email=order.get("customer_email"),
                )
            except NotRecorded as exc:
                # Not recorded means not done.
                return self.reply(503, {"error": "the order was not placed: it could not be recorded", "why": str(exc)})
        orders[order_id] = order  # the business action
        self.reply(201, {"order_id": order_id, "orders_placed": len(orders)})

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    port = int(os.environ.get("ORDERS_PORT", "18081"))
    server = HTTPServer(("127.0.0.1", port), Handler)
    print(f"orders service (python) listening on 127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        audit.close()  # sends what is outstanding and a final heartbeat
