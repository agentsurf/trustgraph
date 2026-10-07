// Canonical JSON (RFC 8785) and the hash every language must agree on.

import { createHash } from "node:crypto";

export class CanonicalError extends Error {}

export const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;

/** Decode one JSON value. A lone surrogate is refused when it is canonicalised. */
export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new CanonicalError(String(err));
  }
}

/** Serialise a value as canonical JSON. */
export function canonicalize(value: unknown): string {
  const parts: string[] = [];
  write(parts, value);
  return parts.join("");
}

/** Lowercase hex SHA-256 of the canonical form. */
export function hashHex(value: unknown): string {
  return createHash("sha256").update(canonicalize(value), "utf8").digest("hex");
}

function write(parts: string[], value: unknown): void {
  if (value === null) {
    parts.push("null");
  } else if (typeof value === "boolean") {
    parts.push(value ? "true" : "false");
  } else if (typeof value === "string") {
    writeString(parts, value);
  } else if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CanonicalError("canonical JSON cannot hold NaN or Infinity");
    }
    // ECMAScript number serialisation is the RFC 8785 form.
    parts.push(Object.is(value, -0) ? "0" : String(value));
  } else if (Array.isArray(value)) {
    parts.push("[");
    value.forEach((item, i) => {
      if (i > 0) parts.push(",");
      write(parts, item);
    });
    parts.push("]");
  } else if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    // The default sort compares UTF-16 code units, as RFC 8785 requires.
    const keys = Object.keys(record).sort();
    parts.push("{");
    keys.forEach((key, i) => {
      if (i > 0) parts.push(",");
      writeString(parts, key);
      parts.push(":");
      write(parts, record[key]);
    });
    parts.push("}");
  } else {
    throw new CanonicalError(`canonical JSON cannot hold a ${typeof value}`);
  }
}

function writeString(parts: string[], text: string): void {
  if (!text.isWellFormed()) {
    throw new CanonicalError("string holds a lone surrogate");
  }
  // JSON.stringify escapes exactly what RFC 8785 asks for on well-formed text.
  parts.push(JSON.stringify(text));
}
