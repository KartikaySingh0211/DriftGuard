/**
 * Bounded, non-blocking, zero-throw mutation emitter for `@driftguard/emitter`.
 *
 * Security & safety invariants:
 *   - Strictly projects ONLY allowlisted metadata fields (zero raw row values or extra keys).
 *   - Validates every field against `@driftguard/contracts` regexes and enums.
 *   - Bounded by both `maxItems` and `maxBytes` with `drop_newest` semantics.
 *   - Accounts for in-flight async `onMutation` promises so slow consumers cannot OOM heap.
 *   - Never throws synchronously or causes unhandled promise rejections.
 */

import { MAX_INT4 } from "@driftguard/contracts";
import {
  EmitterConfigError,
  type CorrelatedMutationEvent,
  type MutationEmitterConfig,
  type MutationEmitterSnapshot,
} from "./types.js";
import { validateMutationBase } from "./validation.js";

const DEFAULT_MAX_ITEMS = 1_000;
const DEFAULT_MAX_BYTES = 4 * 1024 * 1024;

function projectAndValidateMutation(
  raw: unknown,
): CorrelatedMutationEvent | null {
  const validated = validateMutationBase(raw);
  if (validated === null) {
    return null;
  }
  const { base, record } = validated;
  const lagMs = record["lagMs"];
  const driftAgainstBaseline = record["driftAgainstBaseline"];

  if (
    typeof lagMs !== "number" ||
    !Number.isInteger(lagMs) ||
    lagMs < 0 ||
    lagMs > MAX_INT4
  ) {
    return null;
  }
  if (typeof driftAgainstBaseline !== "boolean") {
    return null;
  }

  // Strictly allowlisted metadata projection — drops any extra/raw row properties.
  return Object.freeze({
    migrationId: base.migrationId,
    traceKey: base.traceKey,
    runtimeSide: base.runtimeSide,
    tableName: base.tableName,
    operation: base.operation,
    rowFingerprint: base.rowFingerprint,
    lagMs,
    driftAgainstBaseline,
    occurredAt: base.occurredAt,
  });
}

export class BoundedMutationEmitter {
  private readonly maxItems: number;
  private readonly maxBytes: number;
  private readonly onMutation:
    | ((event: CorrelatedMutationEvent) => void | Promise<void>)
    | undefined;

  private inFlightAsync = 0;
  private currentBytes = 0;
  private closed = false;

  private enqueued = 0;
  private dropped = 0;
  private rejectedInvalid = 0;
  private emitted = 0;
  private emitErrors = 0;

  constructor(config?: MutationEmitterConfig) {
    const maxItems = config?.maxItems ?? DEFAULT_MAX_ITEMS;
    const maxBytes = config?.maxBytes ?? DEFAULT_MAX_BYTES;

    if (
      !Number.isInteger(maxItems) ||
      maxItems < 1 ||
      maxItems > 1_000_000
    ) {
      throw new EmitterConfigError(
        "MutationEmitter maxItems must be an integer between 1 and 1000000",
      );
    }
    if (
      !Number.isInteger(maxBytes) ||
      maxBytes < 256 ||
      maxBytes > 256 * 1024 * 1024
    ) {
      throw new EmitterConfigError(
        "MutationEmitter maxBytes must be an integer between 256 and 268435456",
      );
    }
    if (
      config?.onMutation !== undefined &&
      typeof config.onMutation !== "function"
    ) {
      throw new EmitterConfigError(
        "MutationEmitter onMutation must be a function",
      );
    }

    this.maxItems = maxItems;
    this.maxBytes = maxBytes;
    this.onMutation = config?.onMutation;
  }

  /**
   * Validate, allowlist-project, and non-blockingly dispatch a correlated mutation event.
   * Returns `false` if closed, invalid, or dropped under backpressure (`drop_newest`).
   */
  public emit(event: CorrelatedMutationEvent): boolean {
    if (this.closed) {
      this.dropped += 1;
      return false;
    }

    const projected = projectAndValidateMutation(event);
    if (projected === null) {
      this.rejectedInvalid += 1;
      return false;
    }

    let serializedSize: number;
    try {
      serializedSize = Buffer.byteLength(JSON.stringify(projected), "utf8");
    } catch {
      this.rejectedInvalid += 1;
      return false;
    }

    if (
      this.inFlightAsync >= this.maxItems ||
      this.currentBytes + serializedSize > this.maxBytes
    ) {
      this.dropped += 1;
      return false;
    }

    this.enqueued += 1;

    if (this.onMutation === undefined) {
      this.emitted += 1;
      return true;
    }

    try {
      const result = this.onMutation(projected);
      if (result !== undefined && typeof result.then === "function") {
        this.inFlightAsync += 1;
        this.currentBytes += serializedSize;
        result
          .then(
            () => {
              this.emitted += 1;
            },
            () => {
              this.emitErrors += 1;
            },
          )
          .finally(() => {
            this.inFlightAsync = Math.max(0, this.inFlightAsync - 1);
            this.currentBytes = Math.max(0, this.currentBytes - serializedSize);
          });
      } else {
        this.emitted += 1;
      }
    } catch {
      this.emitErrors += 1;
    }

    return true;
  }

  public async close(): Promise<void> {
    this.closed = true;
  }

  public snapshot(): MutationEmitterSnapshot {
    return {
      enqueued: this.enqueued,
      dropped: this.dropped,
      rejectedInvalid: this.rejectedInvalid,
      emitted: this.emitted,
      emitErrors: this.emitErrors,
      inFlightAsync: this.inFlightAsync,
      currentDepth: this.inFlightAsync,
      currentBytes: this.currentBytes,
      closed: this.closed,
    };
  }
}
