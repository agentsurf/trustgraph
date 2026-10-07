// The correlation convention: trace context inside a run, a chain id across
// it. See docs/spec/correlation.md.

import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";

export const HEADER_TRACEPARENT = "traceparent";
export const HEADER_BAGGAGE = "baggage";
export const HEADER_CHAIN_ID = "audit-chain-id";
export const BAGGAGE_CHAIN_ID = "audit.chain_id";

const TRACEPARENT = /^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/;
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** A lowercase UUID version 7 for the given time. */
export function newUuidV7(unixMs: number = Date.now()): string {
  const b = randomBytes(16);
  b.writeUIntBE(unixMs, 0, 6);
  b[6] = 0x70 | (b[6]! & 0x0f);
  b[8] = 0x80 | (b[8]! & 0x3f);
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Ties an event to its request and to the chain of work it belongs to. */
export class Correlation {
  readonly traceId: string;
  readonly spanId: string;
  readonly chainId: string;
  readonly requestId: string | undefined;

  constructor(traceId: string, spanId: string, chainId: string, requestId?: string) {
    this.traceId = traceId;
    this.spanId = spanId;
    this.chainId = chainId;
    this.requestId = requestId;
  }

  /** Start a chain where the work begins. */
  static newChain(): Correlation {
    return new Correlation(randomBytes(16).toString("hex"), randomBytes(8).toString("hex"), newUuidV7());
  }

  /** Read what a caller sent. A hop that receives no chain id starts one. */
  static fromHeaders(headers: Record<string, string | undefined>): Correlation {
    const lower: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) if (v !== undefined) lower[k.toLowerCase()] = v;
    let traceId = "";
    let spanId = "";
    const m = TRACEPARENT.exec((lower[HEADER_TRACEPARENT] ?? "").trim());
    if (m && m[1] !== "0".repeat(32)) {
      traceId = m[1]!;
      spanId = m[2]!;
    }
    let chain = (lower[HEADER_CHAIN_ID] ?? "").trim();
    if (chain === "") {
      for (const member of (lower[HEADER_BAGGAGE] ?? "").split(",")) {
        const eq = member.indexOf("=");
        if (eq > 0 && member.slice(0, eq).trim() === BAGGAGE_CHAIN_ID) {
          chain = member.slice(eq + 1).split(";")[0]!.trim();
        }
      }
    }
    if (!UUID_V7.test(chain)) chain = newUuidV7();
    if (traceId === "") {
      traceId = randomBytes(16).toString("hex");
      spanId = randomBytes(8).toString("hex");
    }
    return new Correlation(traceId, spanId, chain);
  }

  /** The same trace and chain, with a new span. */
  childSpan(): Correlation {
    return new Correlation(this.traceId, randomBytes(8).toString("hex"), this.chainId);
  }

  /**
   * Correlation for one call to an external system. Pass `requestId` as that
   * system's request id or idempotency key: it is unique per call and
   * carries the chain id.
   */
  forCall(): Correlation {
    const child = this.childSpan();
    return new Correlation(child.traceId, child.spanId, child.chainId, `${child.chainId}.${child.spanId}`);
  }

  /** Write the trace context and chain id onto an outgoing request. */
  inject(headers: Record<string, string>): void {
    headers[HEADER_TRACEPARENT] = `00-${this.traceId}-${this.spanId}-01`;
    headers[HEADER_CHAIN_ID] = this.chainId;
    const kept = (headers[HEADER_BAGGAGE] ?? "")
      .split(",")
      .map((member) => member.trim())
      .filter((member) => member !== "" && member.split("=")[0]!.trim() !== BAGGAGE_CHAIN_ID);
    headers[HEADER_BAGGAGE] = [...kept, `${BAGGAGE_CHAIN_ID}=${this.chainId}`].join(",");
  }

  fields(): Record<string, string> {
    const out: Record<string, string> = { trace_id: this.traceId, span_id: this.spanId, chain_id: this.chainId };
    if (this.requestId !== undefined) out["request_id"] = this.requestId;
    return out;
  }
}

const storage = new AsyncLocalStorage<Correlation>();

/** The correlation that emitted events carry right now, if any. */
export function currentCorrelation(): Correlation | undefined {
  return storage.getStore();
}

/** Events emitted inside `fn`, including after awaits, carry `value`. */
export function withCorrelation<T>(value: Correlation, fn: () => T): T {
  return storage.run(value, fn);
}
