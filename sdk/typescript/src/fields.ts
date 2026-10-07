// Checks for extension field values. Each returns the value in its JSON form.

import type { PayloadRef } from "./core.ts";

export class ContractError extends Error {}

const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const HASH = /^sha256:[0-9a-f]{64}$/;

export function string(name: string, value: unknown): string {
  if (typeof value !== "string") throw new ContractError(`${name} must be a string`);
  return value;
}

export function integer(name: string, value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new ContractError(`${name} must be an integer within the safe range`);
  }
  return value;
}

export function number(name: string, value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new ContractError(`${name} must be a finite number`);
  }
  return value;
}

export function boolean(name: string, value: unknown): boolean {
  if (typeof value !== "boolean") throw new ContractError(`${name} must be true or false`);
  return value;
}

export function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && TIME.test(value);
}

export function timestamp(name: string, value: unknown): string {
  if (!isTimestamp(value)) {
    throw new ContractError(`${name} must be an RFC 3339 UTC time ending in Z`);
  }
  return value;
}

export function enumOf(name: string, value: unknown, values: readonly string[]): string {
  if (typeof value !== "string" || !values.includes(value)) {
    throw new ContractError(`${name} must be one of ${values.join(", ")}`);
  }
  return value;
}

export function isPayloadHash(value: unknown): value is string {
  return typeof value === "string" && HASH.test(value);
}

export function payloadRef(name: string, value: unknown): PayloadRef {
  const v = value as Partial<PayloadRef> | null;
  if (v === null || typeof v !== "object" || typeof v.ref !== "string" || v.ref === "" || !isPayloadHash(v.hash)) {
    throw new ContractError(`${name} must hold a ref and a sha256: hash`);
  }
  return { ref: v.ref, hash: v.hash };
}

export function stringList(name: string, value: unknown): string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new ContractError(`${name} must be a list of strings`);
  }
  return [...value] as string[];
}

export function object(name: string, value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ContractError(`${name} must be an object`);
  }
  return { ...(value as Record<string, unknown>) };
}
