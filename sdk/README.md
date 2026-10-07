# SDKs

A thin SDK per language. Each does five things: build the event, stamp sequence and correlation, post to the local collector, wait if the class is fail-closed, and count drops if it is not. Batching, retry, signing and redaction are the collector's job.

- The constructors and emit methods are generated from `registry/`: one per class, and none that takes a class name. Run `make gen` after changing a class.
- The default endpoint is the local collector, `http://127.0.0.1:4318`.

## Fail-closed and fail-open

The class decides, not the caller.

| Class is | The emit | If the collector cannot take the event |
| --- | --- | --- |
| Fail-closed | Returns only once the collector has the event on disk | It raises. **Do not carry out the business action** |
| Fail-open | Hands the event off and returns at once | The event is dropped and counted. The count goes out in the next heartbeat |

## Python

```python
from trustgraph_audit import Correlation, Emitter, NotRecorded, Principal, correlation

with Emitter(tenant=TENANT_ID, source_id="payments") as audit:
    with correlation(Correlation.from_headers(request.headers)):
        try:
            audit.sample_action(
                principal=[Principal("human", "alice@example.com", "okta"), Principal("service", "payments")],
                outcome="attempted", resource="account-42", authority=grant_id, operation="transfer",
            )
        except NotRecorded:
            raise  # the transfer must not happen
        do_the_transfer()
```

## TypeScript

```ts
import { Correlation, Emitter, withCorrelation } from "@trustgraph/audit";

const audit = new Emitter({ tenant: TENANT_ID, sourceId: "payments" });
await withCorrelation(Correlation.fromHeaders(req.headers), async () => {
  // Rejects with NotRecorded if the event is not safe: the transfer must not happen.
  await audit.sampleAction({ principal, outcome: "attempted", resource: "account-42", operation: "transfer" });
  await doTheTransfer();
});
await audit.close(); // when the process stops
```

## Go

```go
em, err := audit.NewEmitter(audit.Config{Tenant: tenantID, SourceID: "payments"})
defer em.Close(context.Background())

ctx = audit.WithCorrelation(ctx, audit.CorrelationFromHeaders(r.Header))
if err := em.SampleAction(ctx, audit.SampleActionParams{Core: core, Operation: "transfer"}); err != nil {
	return err // wraps audit.ErrNotRecorded: the transfer must not happen
}
doTheTransfer()
```

## Nothing the emitter knows about is left unexplained

Every event takes a sequence number, per class, before it is sent. If the event is then not handed off, whether a fail-closed emit failed or a fail-open event was dropped, the emitter remembers the number. Once the collector takes events again it sends an `audit.drop` record naming the class, the numbers and the reason: `spool_full`, `collector_unavailable` or `collector_refused`. The service uses these to tell an event that was never recorded from one that was lost.

- Closing the emitter reports what is outstanding before the final heartbeat, and keeps trying until its deadline.
- A process that is killed cannot report. For a fail-closed class nothing is hidden by that: an emit that did not return was never acknowledged, so the action did not run. For a fail-open class, events not yet handed off are lost without trace. That is the one accepted loss, and it is why a class that must not be lost is fail-closed.

## Correlation

- `Correlation.from_headers` reads `traceparent`, and the chain id from `audit-chain-id` or the `baggage` member `audit.chain_id`. A hop that receives no chain id starts one.
- `inject` writes all three onto an outgoing request.
- `for_call` gives the correlation for one call to an external system. Pass its `request_id` as that system's request id or idempotency key, and emit the event under it.

## Heartbeat

Every 30 seconds the emitter sends `emitter.heartbeat` with the last sequence number per class and the number of events dropped since the last one. Closing the emitter sends a final heartbeat, so a clean stop is told apart from a kill.
