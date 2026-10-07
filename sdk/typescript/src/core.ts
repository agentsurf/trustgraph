// The classed part of an event, as built by a generated constructor.

import { OUTCOMES, PRINCIPAL_KINDS } from "./contract.gen.ts";
import type { Outcome, PrincipalKind } from "./contract.gen.ts";
import { ContractError, payloadRef } from "./fields.ts";

/** One actor in the chain, as the source names it. */
export interface Principal {
  kind: PrincipalKind;
  id: string;
  system?: string;
}

/** A reference to content held elsewhere, with its hash. */
export interface PayloadRef {
  ref: string;
  hash: string;
}

/** Core fields every generated constructor takes. */
export interface CoreParams {
  /** From the originating actor to the one that acted. */
  principal: readonly Principal[];
  outcome: Outcome;
  /** Defaults to the class name. */
  action?: string;
  resource?: string;
  authority?: string;
  payload?: PayloadRef;
}

const TOKEN = Symbol("draft");

/**
 * A classed event before the emitter stamps tenant, sequence and time.
 * Build one with a generated constructor. There is no constructor that takes
 * a class name.
 */
export class Draft {
  readonly #data: Record<string, unknown>;
  /**
   * Whether the class is fail-closed: the emit resolves only once the event
   * is durably recorded, and rejects if it cannot be.
   */
  readonly failClosed: boolean;

  constructor(token: symbol, data: Record<string, unknown>, failClosed = false) {
    if (token !== TOKEN) {
      throw new TypeError("build a Draft with a generated class constructor");
    }
    this.#data = data;
    this.failClosed = failClosed;
  }

  get eventClass(): string {
    return this.#data["class"] as string;
  }

  get classVersion(): number {
    return this.#data["class_version"] as number;
  }

  toJSON(): Record<string, unknown> {
    return structuredClone(this.#data);
  }
}

// Used by the generated constructors. Not exported from the package.
export function makeDraft(
  eventClass: string,
  version: number,
  failClosed: boolean,
  core: CoreParams,
  extension: Record<string, unknown>,
): Draft {
  if (!Array.isArray(core.principal) || core.principal.length === 0) {
    throw new ContractError(
      "principal must be a non-empty list, from the originating actor to the one that acted",
    );
  }
  const chain = core.principal.map((p: Principal, i: number) => {
    if (p === null || typeof p !== "object") {
      throw new ContractError(`principal[${i}] must be an object with kind and id`);
    }
    if (!(PRINCIPAL_KINDS as readonly string[]).includes(p.kind)) {
      throw new ContractError(`principal[${i}].kind must be one of ${PRINCIPAL_KINDS.join(", ")}`);
    }
    if (typeof p.id !== "string" || p.id === "") {
      throw new ContractError(`principal[${i}].id must be a non-empty string`);
    }
    const entry: Record<string, string> = { kind: p.kind, id: p.id };
    if (p.system !== undefined) {
      entry["system"] = nonEmpty(`principal[${i}].system`, p.system);
    }
    return entry;
  });
  if (!(OUTCOMES as readonly string[]).includes(core.outcome)) {
    throw new ContractError(`outcome must be one of ${OUTCOMES.join(", ")}`);
  }

  const data: Record<string, unknown> = {
    class: eventClass,
    class_version: version,
    principal: chain,
    action: nonEmpty("action", core.action ?? eventClass),
    outcome: core.outcome,
    extension,
  };
  if (core.resource !== undefined) data["resource"] = nonEmpty("resource", core.resource);
  if (core.authority !== undefined) data["authority"] = nonEmpty("authority", core.authority);
  if (core.payload !== undefined) {
    const checked = payloadRef("payload", core.payload);
    data["payload_ref"] = checked.ref;
    data["payload_hash"] = checked.hash;
  }
  return new Draft(TOKEN, data, failClosed);
}

function nonEmpty(name: string, value: unknown): string {
  if (typeof value !== "string" || value === "") {
    throw new ContractError(`${name} must be a non-empty string`);
  }
  return value;
}
