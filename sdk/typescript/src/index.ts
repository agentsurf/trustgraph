// Thin audit SDK: builds classed events from the registry's classes.

export * from "./classes.gen.ts";
export { OUTCOMES, PRINCIPAL_KINDS, REGISTRY_DIGEST } from "./contract.gen.ts";
export type { Outcome, PrincipalKind } from "./contract.gen.ts";
export { CanonicalError, canonicalize, hashHex, parseJson } from "./canonical.ts";
export { Draft } from "./core.ts";
export type { CoreParams, PayloadRef, Principal } from "./core.ts";
export { ContractError } from "./fields.ts";
