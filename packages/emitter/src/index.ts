/**
 * `@driftguard/emitter` public API surface.
 */

export {
  EmitterConfigError,
  type CorrelatedMutationEvent,
  type CorrelationStatus,
  type CorrelatorConfig,
  type CorrelatorIngestResult,
  type CorrelatorSnapshot,
  type MutationEmitterConfig,
  type MutationEmitterSnapshot,
  type RawMutationRecord,
  type RowFingerprintOptions,
  type RowFingerprintResult,
} from "./types.js";
export { computeRowFingerprint } from "./fingerprint.js";
export { DbMutationCorrelator } from "./correlator.js";
export { BoundedMutationEmitter } from "./emitter.js";
