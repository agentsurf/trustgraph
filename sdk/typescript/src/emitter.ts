// The emitter: hands classed events to the local collector. It does five
// things: build, stamp sequence and correlation, post to the local collector,
// wait if the class is fail-closed, and count drops if it is not.

import { randomBytes } from "node:crypto";

import { ClassMethods } from "./class-methods.gen.ts";
import { emitterHeartbeat } from "./classes.gen.ts";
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
      this.#drop();
      return;
    }
    if (draft.failClosed) {
      try {
        await this.#post(event);
      } catch (err) {
        throw new NotRecorded(err instanceof Error ? err.message : String(err));
      }
      return;
    }
    if (this.#queue.length >= this.#queueSize) {
      this.#drop();
      return;
    }
    this.#queue.push(event);
    this.#draining ??= this.#handOff();
  }

  /** Hand off what is waiting, send a final heartbeat and stop. */
  async close(): Promise<void> {
    if (this.#closed) return;
    if (this.#timer !== undefined) clearInterval(this.#timer);
    const final = this.#stamp(this.#heartbeat("final"));
    this.#closed = true;
    await this.#draining;
    if (final !== undefined) {
      // Sent last and waited for, so a clean stop is told apart from a kill.
      await this.#post(final).catch(() => undefined);
    }
  }

  #drop(): void {
    this.#dropped += 1;
    this.#droppedSinceHeartbeat += 1;
  }

  /** Add what only the emitter knows. */
  #stamp(draft: Draft): Stamped | undefined {
    if (this.#closed) return undefined;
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
      } catch {
        this.#drop();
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
      throw new Error(`the collector answered ${response.status}: ${detail}`);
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
