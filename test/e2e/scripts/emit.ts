// Emit sample events with the TypeScript SDK, as a service would.
//
// usage: emit.ts <fail_closed_count> <fail_open_count>
// Reads TRUSTGRAPH_TENANT, TRUSTGRAPH_COLLECTOR and TRUSTGRAPH_SDK (the SDK's index.ts).

const sdk: typeof import("../../../sdk/typescript/src/index.ts") = await import(process.env["TRUSTGRAPH_SDK"]!);
const { Correlation, Emitter, NotRecorded, withCorrelation } = sdk;

const closed = Number(process.argv[2]);
const opened = Number(process.argv[3]);
const who = [
  { kind: "human" as const, id: "alice@example.test", system: "okta" },
  { kind: "service" as const, id: "typescript-sample" },
];
const audit = new Emitter({
  tenant: process.env["TRUSTGRAPH_TENANT"]!,
  sourceId: "typescript-sample",
  endpoint: process.env["TRUSTGRAPH_COLLECTOR"]!,
  heartbeatIntervalMs: 0,
});
let recorded = 0;
await withCorrelation(Correlation.newChain(), async () => {
  for (let i = 0; i < closed; i++) {
    try {
      await audit.sampleAction({ principal: who, outcome: "attempted", operation: "transfer", note: "typescript secret" });
    } catch (err) {
      if (!(err instanceof NotRecorded)) throw err;
      console.log(`NOT RECORDED: ${err.message}`);
      break;
    }
    recorded++;
  }
  for (let i = 0; i < opened; i++) {
    await audit.sampleView({ principal: who, outcome: "succeeded", page: `/ts/${i}` });
  }
});
await audit.close();
console.log(`recorded ${recorded} dropped ${audit.dropped} instance ${audit.instance}`);
