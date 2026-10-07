// The emitter: hands classed events to the local collector. It does five
// things: build, stamp sequence and correlation, post to the local collector,
// wait if the class is fail-closed, and count drops if it is not.

import { randomBytes } from "node:crypto";

import { ClassMethods } from "./class-methods.gen.ts";
import { auditDrop, emitterHeartbeat } from "./classes.gen.ts";
import { Draft } from "./core.ts";
import { currentCorrelation, newUuidV7 } from "./correlation.ts";

/** A fail-closed event could not be handed to the collector. The business action must not proceed. */
export class NotRecorded extends Error {}

export interface EmitterOptions {
  /** The tenant id the events belong to. */
  tenant: string;
  /** Names the emitting system. */
  sourceId: string;
  /** The local collector. Default http://127.0.0.1:4318. */
  endpoint?: string;
  /** Names this running instance. Default: a new name per process. */
  instance?: string;
  /** Bounds one hand-off to the collector, in milliseconds. Default 5000. */
  timeoutMs?: number;
  /** Bounds the fail-open events waiting to be handed off. Default 1000. */
  queueSize?: number;
  /** How often to report the last sequence numbers, in milliseconds. Default 30000. Zero turns heartbeats off. */
  heartbeatIntervalMs?: number;
}

type Stamped = Record<string, unknown> & { _time_unix_nano: bigint };

/** Reasons an event was not handed off, as audit.drop records them. */
type Reason = "spool_full" | "collector_unavailable" | "collector_refused";

/** An answer from the collector other than success. */
class CollectorError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function reasonFor(err: unknown): Reason {
  if (err instanceof CollectorError) {
    // OTLP names the answers worth retrying: 429, 502, 503 and 504. Any
    // other answer means the collector will not take this event.
    if (err.status === 503 || err.status === 429) return "spool_full";
    if (err.status === 502 || err.status === 504) return "collector_unavailable";
    return "collector_refused";
  }
  return "collector_unavailable";
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ATTRIBUTES: readonly (readonly [string, string])[] = [
  ["id", "audit.id"], ["class_version", "audit.class_version"], ["tenant", "audit.tenant"],
  ["emitter_seq", "audit.seq"], ["principal", "audit.principal"], ["action", "audit.action"],
  ["outcome", "audit.outcome"], ["resource", "audit.resource"], ["authority", "audit.authority"],
  ["payload_ref", "audit.payload_ref"], ["payload_hash", "audit.payload_hash"],
];

/** Hands classed events to the local collector. Call `close` when the process stops. */
export class Emitter extends ClassMethods {
  readonly tenant: string;
  readonly sourceId: string;
  readonly instance: string;
  readonly #url: string;
  readonly #endpoint: string;
  readonly #timeoutMs: number;
  readonly #queueSize: number;
  readonly #seq = new Map<string, number>();
  readonly #queue: Stamped[] = [];
  #draining: Promise<void> | undefined;
  #dropped = 0;
  #droppedSinceHeartbeat = 0;
  #closed = false;
  #timer: NodeJS.Timeout | undefined;
  // Sequence numbers issued but not handed off, by class and reason, until
  // an audit.drop record for them is built; and the records built but not
  // yet delivered. Every number the emitter issues is thereby either sent or
  // reported.
  readonly #notSent = new Map<string, [number, number][]>();
  readonly #unsent: Stamped[] = [];
  #flushing: Promise<void> | undefined;

  constructor(options: EmitterOptions) {
    super();
    if (typeof options.tenant !== "string" || !UUID.test(options.tenant)) {
      throw new TypeError("tenant must be the tenant id, a lowercase UUID");
    }
    if (!options.sourceId) throw new TypeError("sourceId is required");
    this.tenant = options.tenant;
    this.sourceId = options.sourceId;
    this.instance = options.instance ?? `${options.sourceId}-${randomBytes(6).toString("hex")}`;
    this.#endpoint = options.endpoint ?? "http://127.0.0.1:4318";
    this.#url = this.#endpoint.replace(/\/+$/, "") + "/v1/logs";
    this.#timeoutMs = options.timeoutMs ?? 5000;
    this.#queueSize = options.queueSize ?? 1000;
    const interval = options.heartbeatIntervalMs ?? 30000;
    if (interval > 0) {
      this.#timer = setInterval(() => void this.emit(this.#heartbeat("running")), interval);
      // A heartbeat timer must not keep a finished program alive.
      this.#timer.unref();
    }
  }

  /** Fail-open events dropped since the emitter started. */
  get dropped(): number {
    return this.#dropped;
  }

  /**
   * Record an event.
   *
   * For a fail-closed class the promise resolves only once the local
   * collector has the event on disk, and rejects with `NotRecorded`
   * otherwise. Await it before the business action.
   *
   * For a fail-open class the event is handed off without waiting and the
   * promise resolves at once. If it cannot be handed off it is dropped and
   * counted.
   */
  override async emit(draft: Draft): Promise<void> {
    if (!(draft instanceof Draft)) throw new TypeError("emit needs a Draft built by a class constructor");
    const event = this.#stamp(draft);
    if (event === undefined) {
      if (draft.failClosed) throw new NotRecorded("the emitter is closed");
      this.#dropped += 1;
      this.#droppedSinceHeartbeat += 1;
      return;
    }
    if (draft.failClosed) {
      try {
        await this.#post(event);
      } catch (err) {
        // The number was issued and the event is not recorded. The caller
        // is told, and a drop record will say so too.
        this.#notHandedOff(event, reasonFor(err), false);
        throw new NotRecorded(err instanceof Error ? err.message : String(err));
      }
      this.#wake();
      return;
    }
    if (this.#queue.length >= this.#queueSize) {
      this.#notHandedOff(event, "spool_full", true);
      return;
    }
    this.#queue.push(event);
    this.#draining ??= this.#handOff();
  }

  /**
   * Hand off what is waiting, report what was not, send a final heartbeat
   * and stop. If the collector will not take the last records, this keeps
   * trying for `timeoutMs`.
   */
  async close(timeoutMs = 5000): Promise<void> {
    if (this.#closed) return;
    const deadline = Date.now() + timeoutMs;
    const pause = () => new Promise((resolve) => setTimeout(resolve, 200));
    if (this.#timer !== undefined) clearInterval(this.#timer);
    this.#closed = true;
    await this.#draining;
    // Everything not handed off is reported before the goodbye, so the
    // final heartbeat's numbers are all accounted for. A collector that is
    // full or restarting right now may take them in a moment.
    await this.#flushing;
    for (;;) {
      await this.#flushDrops();
      if (this.#unsent.length + this.#notSent.size === 0) break;
      if (Date.now() >= deadline) return;
      await pause();
    }
    const final = this.#stamp(this.#heartbeat("final"), true);
    // Sent last and waited for, so a clean stop is told apart from a kill.
    while (final !== undefined) {
      try {
        await this.#post(final);
        return;
      } catch {
        if (Date.now() >= deadline) return;
        await pause();
      }
    }
  }

  /** Note a number that was issued for an event that was not sent. */
  #notHandedOff(event: Stamped, reason: Reason, failOpen: boolean): void {
    if (failOpen) {
      this.#dropped += 1;
      this.#droppedSinceHeartbeat += 1;
    }
    const eventClass = event["class"] as string;
    // A drop record is retried, never itself reported as dropped.
    if (eventClass === "audit.drop") return;
    const seq = event["emitter_seq"] as number;
    const key = `${eventClass}\u0000${reason}`;
    const ranges = this.#notSent.get(key) ?? [];
    const last = ranges.at(-1);
    if (last !== undefined && last[1] === seq - 1) last[1] = seq;
    else ranges.push([seq, seq]);
    this.#notSent.set(key, ranges);
  }

  /** Ask for pending drop records to be sent: the collector just took an event. */
  #wake(): void {
    if (this.#notSent.size === 0 && this.#unsent.length === 0) return;
    this.#flushing ??= this.#flushDrops().finally(() => {
      this.#flushing = undefined;
    });
  }

  /**
   * Build a drop record for every run of numbers not yet reported, and
   * deliver what can be. A record that cannot be delivered is kept,
   * unchanged, and sent again later: the same id, so a resend is recognised.
   */
  async #flushDrops(): Promise<void> {
    const keys = [...this.#notSent.keys()].sort();
    for (const key of keys) {
      const [eventClass, reason] = key.split("\u0000") as [string, Reason];
      for (const [first, last] of this.#notSent.get(key)!) {
        const draft = auditDrop({
          principal: [{ kind: "service", id: this.sourceId }],
          outcome: "failed",
          emitter_instance: this.instance,
          dropped_class: eventClass,
          first_seq: first,
          last_seq: last,
          count: last - first + 1,
          reason,
        });
        const event = this.#stamp(draft, true);
        if (event !== undefined) this.#unsent.push(event);
      }
    }
    this.#notSent.clear();
    while (this.#unsent.length > 0) {
      try {
        await this.#post(this.#unsent[0]!);
      } catch {
        return; // kept for the next try
      }
      this.#unsent.shift();
    }
  }

  /** Add what only the emitter knows. */
  #stamp(draft: Draft, evenIfClosed = false): Stamped | undefined {
    if (this.#closed && !evenIfClosed) return undefined;
    const seq = (this.#seq.get(draft.eventClass) ?? 0) + 1;
    this.#seq.set(draft.eventClass, seq);
    const nowMs = Date.now();
    const event: Stamped = {
      ...draft.toJSON(),
      id: newUuidV7(nowMs),
      tenant: this.tenant,
      source_id: this.sourceId,
      emitter_instance: this.instance,
      emitter_seq: seq,
      _time_unix_nano: BigInt(nowMs) * 1_000_000n + (process.hrtime.bigint() % 1_000_000n),
    };
    const corr = currentCorrelation();
    if (corr !== undefined) event["correlation"] = corr.fields();
    return event;
  }

  /** Send fail-open events one at a time. A failure is a drop. */
  async #handOff(): Promise<void> {
    for (let event = this.#queue.shift(); event !== undefined; event = this.#queue.shift()) {
      try {
        await this.#post(event);
        this.#wake();
      } catch (err) {
        this.#notHandedOff(event, reasonFor(err), true);
      }
    }
    this.#draining = undefined;
  }

  /** Report the last sequence number per class. */
  #heartbeat(state: "running" | "final"): Draft {
    const dropped = this.#droppedSinceHeartbeat;
    this.#droppedSinceHeartbeat = 0;
    return emitterHeartbeat({
      principal: [{ kind: "service", id: this.sourceId }],
      outcome: "succeeded",
      last_seq: Object.fromEntries(this.#seq),
      state,
      ...(dropped > 0 ? { dropped } : {}),
    });
  }

  /** Send one event as OTLP JSON and wait for the collector's answer. */
  async #post(event: Stamped): Promise<void> {
    let response: Response;
    try {
      response = await fetch(this.#url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(otlpRequest(event)),
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
    } catch (err) {
      const cause = err instanceof Error ? (err.cause instanceof Error ? err.cause.message : err.message) : String(err);
      throw new Error(`the collector at ${this.#endpoint} is not reachable: ${cause}`);
    }
    if (response.status !== 200) {
      const detail = (await response.text().catch(() => "")).trim();
      throw new CollectorError(response.status, `the collector answered ${response.status}: ${detail}`);
    }
    await response.arrayBuffer();
  }
}

type AnyValue = Record<string, unknown>;

/** One event as an OTLP logs export request, as docs/spec/otlp-mapping.md defines. */
function otlpRequest(event: Stamped): Record<string, unknown> {
  const attr = (key: string, value: unknown) => ({ key, value: anyValue(value) });
  const attrs = ATTRIBUTES.filter(([field]) => field in event).map(([field, name]) => attr(name, event[field]));
  const record: Record<string, unknown> = {
    eventName: event["class"],
    timeUnixNano: event._time_unix_nano.toString(),
    body: anyValue(event["extension"]),
  };
  const corr = (event["correlation"] ?? {}) as Record<string, string>;
  if (corr["trace_id"]) record["traceId"] = corr["trace_id"];
  if (corr["span_id"]) record["spanId"] = corr["span_id"];
  if (corr["chain_id"]) attrs.push(attr("audit.chain_id", corr["chain_id"]));
  if (corr["request_id"]) attrs.push(attr("audit.request_id", corr["request_id"]));
  record["attributes"] = attrs;
  const resource = [attr("service.name", event["source_id"]), attr("service.instance.id", event["emitter_instance"])];
  return { resourceLogs: [{ resource: { attributes: resource }, scopeLogs: [{ logRecords: [record] }] }] };
}

function anyValue(value: unknown): AnyValue {
  if (typeof value === "boolean") return { boolValue: value };
  if (typeof value === "string") return { stringValue: value };
  if (typeof value === "number") {
    return Number.isSafeInteger(value) ? { intValue: String(value) } : { doubleValue: value };
  }
  if (Array.isArray(value)) return { arrayValue: { values: value.map(anyValue) } };
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    return { kvlistValue: { values: Object.keys(record).sort().map((key) => ({ key, value: anyValue(record[key]) })) } };
  }
  return {};
}
