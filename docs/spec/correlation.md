# Correlation convention (frozen at stage 0)

Two identifiers travel with every hop. One describes a single request. The other ties together everything done under one piece of work, however long it takes.

## 1. Inside a run: W3C trace context

- Propagate the `traceparent` header, and `tracestate` when present, exactly as W3C Trace Context defines them.
- The event's `correlation.trace_id` and `correlation.span_id` come from the active span.

## 2. Across a chain: the governance chain id

- The chain id is a UUIDv7, lowercase. It is created once, where the work begins, and never changed.
- It is carried on every hop in two places, which must agree:
  - the HTTP header `audit-chain-id`
  - the W3C `baggage` member `audit.chain_id`
- A hop that receives no chain id starts a new one. A hop that receives one must pass it on unchanged.
- The event's `correlation.chain_id` is this value.

## 3. Into an integration call: the request id

When a service or agent calls an external system, it passes one value as that system's request id or idempotency key:

```text
request_id = <chain_id> "." <span_id>
```

- It is unique per call, because the span id is.
- It contains the chain id, so a vendor log that echoes it can be joined exactly.
- The same value is recorded in the event's `correlation.request_id`.
- It is 53 characters, within the limit of common request-id and idempotency-key headers.

## 4. Why both

A grant issued in January can be the parent of a run in March. A trace describes one request's lifetime and cannot express that. The trace context joins events inside a run. The chain id joins the run to what authorised it and to what it caused.
