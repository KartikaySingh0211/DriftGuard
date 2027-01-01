"use client";

import { useState, type FormEvent } from "react";
import { apiPost, type ApiFailure } from "@/lib/api-client";
import type { GateDecision, GateEvaluationResponse, MigrationStatus } from "@/lib/types";
import {
  MAX_ACTOR_LABEL_LENGTH,
  MAX_OVERRIDE_REASON_LENGTH,
  MIN_OVERRIDE_REASON_LENGTH,
  validateEvaluateGateBody,
  validateManualOverrideBody,
  validateManualRollbackBody,
} from "@/lib/validation";
import { ConfirmDialog } from "./ConfirmDialog";
import { ErrorBanner } from "./ErrorBanner";
import { GateDecisionBadge, MigrationStatusBadge } from "./StatusBadge";

export function EmergencyRollbackDialog({
  open,
  migrationId,
  migrationName,
  onClose,
  onCompleted,
}: {
  readonly open: boolean;
  readonly migrationId: string;
  readonly migrationName: string;
  readonly onClose: () => void;
  readonly onCompleted: (result: GateEvaluationResponse) => void;
}) {
  const [reason, setReason] = useState("");
  const [label, setLabel] = useState("");
  const [confirmWord, setConfirmWord] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<ApiFailure | null>(null);

  const resetAndClose = (): void => {
    if (submitting) return;
    setReason("");
    setLabel("");
    setConfirmWord("");
    setValidationError(null);
    setApiError(null);
    onClose();
  };

  const handleSubmit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    setValidationError(null);
    setApiError(null);

    if (confirmWord !== "ROLLBACK") {
      setValidationError('Type "ROLLBACK" exactly to confirm emergency rollback.');
      return;
    }

    const payload: Record<string, unknown> = { reason };
    if (label.trim().length > 0) {
      payload["label"] = label;
    }

    const check = validateManualRollbackBody(payload);
    if (!check.ok) {
      setValidationError(check.message);
      return;
    }

    setSubmitting(true);
    const res = await apiPost<GateEvaluationResponse>(
      `/api/migrations/${encodeURIComponent(migrationId)}/rollback`,
      check.value,
    );
    setSubmitting(false);

    if (!res.ok) {
      setApiError(res);
      return;
    }

    onCompleted(res.data);
    resetAndClose();
  };

  return (
    <ConfirmDialog
      open={open}
      danger
      title="Emergency Rollback"
      description={`Immediately roll back "${migrationName}".`}
      onClose={resetAndClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/35 p-3 text-xs text-rose-100">
          <div className="font-semibold">Atomic side effects executed on commit:</div>
          <ul className="mt-1.5 list-inside list-disc space-y-0.5 font-mono text-[11px] text-rose-200/95">
            <li>status = &apos;rolled_back&apos;</li>
            <li>shadow_percent = 0</li>
            <li>canary_percent = 0</li>
            <li>allow_live_writes = false</li>
            <li>Post-commit proxy rollback webhook fired (best-effort, no retry)</li>
          </ul>
        </div>

        <label className="block space-y-1">
          <span className="text-xs font-medium text-slate-300">
            Reason ({MIN_OVERRIDE_REASON_LENGTH}–{MAX_OVERRIDE_REASON_LENGTH} chars, required)
          </span>
          <textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            required
            placeholder="Describe the incident or drift triggering rollback..."
            className="w-full rounded-md border border-[#2a3952] bg-[#0b0f17] px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-rose-400 focus:outline-none"
          />
          <span className="block text-[11px] text-slate-400">
            {reason.trim().length} / {MAX_OVERRIDE_REASON_LENGTH} characters (scrubbed before
            persistence)
          </span>
        </label>

        <label className="block space-y-1">
          <span className="text-xs font-medium text-slate-300">
            Optional operator label (max {MAX_ACTOR_LABEL_LENGTH} chars; &quot;auto-gate&quot;
            reserved)
          </span>
          <input
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="e.g. oncall-primary"
            className="w-full rounded-md border border-[#2a3952] bg-[#0b0f17] px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
          />
        </label>

        <label className="block space-y-1">
          <span className="text-xs font-medium text-rose-200">
            Type <code className="rounded bg-rose-950 px-1 py-0.5 font-mono">ROLLBACK</code> to
            confirm
          </span>
          <input
            type="text"
            value={confirmWord}
            onChange={(e) => setConfirmWord(e.target.value)}
            autoComplete="off"
            placeholder="ROLLBACK"
            className="w-full rounded-md border border-rose-500/50 bg-[#0b0f17] px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-600 focus:border-rose-400 focus:outline-none"
          />
        </label>

        {validationError ? (
          <p role="alert" className="text-xs text-rose-300">
            {validationError}
          </p>
        ) : null}

        {apiError ? (
          <ErrorBanner
            error={apiError}
            title={
              apiError.status === 403
                ? "Rollback Denied (403 — missing 'rollback' scope)"
                : undefined
            }
          />
        ) : null}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={resetAndClose}
            disabled={submitting}
            className="rounded-md border border-[#2a3952] bg-transparent px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting || confirmWord !== "ROLLBACK"}
            className="rounded-md bg-rose-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? "Rolling back..." : "Execute Emergency Rollback"}
          </button>
        </div>
      </form>
    </ConfirmDialog>
  );
}

export function ManualOverrideDialog({
  open,
  migrationId,
  currentStatus,
  latestDecision,
  gateFetchFailed = false,
  onClose,
  onCompleted,
}: {
  readonly open: boolean;
  readonly migrationId: string;
  readonly currentStatus: MigrationStatus;
  readonly latestDecision: GateDecision | null;
  readonly gateFetchFailed?: boolean;
  readonly onClose: () => void;
  readonly onCompleted: (result: GateEvaluationResponse) => void;
}) {
  const passBlocked =
    currentStatus === "rolled_back" || latestDecision === "ROLLBACK" || gateFetchFailed;
  const [decision, setDecision] = useState<GateDecision>("HOLD");
  const [reason, setReason] = useState("");
  const [label, setLabel] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<ApiFailure | null>(null);

  const resetAndClose = (): void => {
    if (submitting) return;
    setDecision("HOLD");
    setReason("");
    setLabel("");
    setAcknowledged(false);
    setValidationError(null);
    setApiError(null);
    onClose();
  };

  const handleSubmit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    setValidationError(null);
    setApiError(null);

    if (!acknowledged) {
      setValidationError("Confirm the override acknowledgement checkbox first.");
      return;
    }
    if (decision === "PASS" && passBlocked) {
      setValidationError(
        gateFetchFailed
          ? "PASS override is disabled because the latest gate status could not be verified."
          : "PASS override is blocked when migration status is rolled_back or latest gate decision is ROLLBACK.",
      );
      return;
    }

    const payload: Record<string, unknown> = { decision, reason };
    if (label.trim().length > 0) {
      payload["label"] = label;
    }

    const check = validateManualOverrideBody(payload);
    if (!check.ok) {
      setValidationError(check.message);
      return;
    }

    setSubmitting(true);
    const res = await apiPost<GateEvaluationResponse>(
      `/api/migrations/${encodeURIComponent(migrationId)}/gates/override`,
      check.value,
    );
    setSubmitting(false);

    if (!res.ok) {
      setApiError(res);
      return;
    }

    onCompleted(res.data);
    resetAndClose();
  };

  return (
    <ConfirmDialog
      open={open}
      danger={decision === "ROLLBACK"}
      title="Manual Gate Override"
      description="Records an append-only manual override evaluation in the gate audit log."
      onClose={resetAndClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="flex flex-wrap items-center gap-4 rounded-lg border border-[#1f2a3d] bg-[#0b0f17] p-3 text-xs">
          <div className="flex items-center gap-2">
            <span className="text-slate-400">Current status:</span>
            <MigrationStatusBadge status={currentStatus} />
          </div>
          <div className="flex items-center gap-2">
            <span className="text-slate-400">Latest decision:</span>
            {latestDecision ? (
              <GateDecisionBadge decision={latestDecision} />
            ) : (
              <span className="text-slate-500">None</span>
            )}
          </div>
        </div>

        <fieldset className="space-y-2">
          <legend className="text-xs font-medium text-slate-300">Override Decision</legend>
          <div className="grid grid-cols-3 gap-2">
            {(["HOLD", "PASS", "ROLLBACK"] as const).map((option) => {
              const disabled = option === "PASS" && passBlocked;
              const selected = decision === option;
              return (
                <button
                  key={option}
                  type="button"
                  disabled={disabled}
                  onClick={() => setDecision(option)}
                  className={`rounded-md border px-3 py-2 text-xs font-semibold transition ${
                    disabled
                      ? "cursor-not-allowed border-slate-800 bg-slate-900/50 text-slate-600"
                      : selected
                        ? option === "ROLLBACK"
                          ? "border-rose-500 bg-rose-500/20 text-rose-200"
                          : option === "PASS"
                            ? "border-emerald-500 bg-emerald-500/20 text-emerald-200"
                            : "border-amber-500 bg-amber-500/20 text-amber-200"
                        : "border-[#2a3952] bg-[#0b0f17] text-slate-300 hover:bg-slate-800"
                  }`}
                >
                  {option}
                </button>
              );
            })}
          </div>
          {passBlocked ? (
            <p className="text-[11px] text-amber-300/90">
              {gateFetchFailed
                ? "PASS is disabled because the latest gate status could not be verified. Refresh or inspect the Gate Timeline first."
                : "PASS is disabled because this migration is rolled back or the latest gate decision is ROLLBACK."}
            </p>
          ) : null}
          {decision === "ROLLBACK" ? (
            <p className="text-[11px] text-rose-300">
              Selecting ROLLBACK atomically resets traffic splits to 0%, sets allow_live_writes =
              false, and fires the proxy rollback webhook.
            </p>
          ) : null}
        </fieldset>

        <label className="block space-y-1">
          <span className="text-xs font-medium text-slate-300">
            Reason ({MIN_OVERRIDE_REASON_LENGTH}–{MAX_OVERRIDE_REASON_LENGTH} chars, required)
          </span>
          <textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            required
            placeholder="Document justification for this manual gate override..."
            className="w-full rounded-md border border-[#2a3952] bg-[#0b0f17] px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
          />
        </label>

        <label className="block space-y-1">
          <span className="text-xs font-medium text-slate-300">
            Optional operator label (max {MAX_ACTOR_LABEL_LENGTH} chars; &quot;auto-gate&quot;
            reserved)
          </span>
          <input
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="e.g. release-mgr"
            className="w-full rounded-md border border-[#2a3952] bg-[#0b0f17] px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
          />
        </label>

        <label className="flex items-start gap-2.5 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={acknowledged}
            onChange={(e) => setAcknowledged(e.target.checked)}
            className="mt-0.5 h-4 w-4 rounded border-[#2a3952] bg-[#0b0f17] accent-sky-500"
          />
          <span>
            I acknowledge this manual override is permanently recorded in the append-only audit log
            with my principal identity.
          </span>
        </label>

        {validationError ? (
          <p role="alert" className="text-xs text-rose-300">
            {validationError}
          </p>
        ) : null}

        {apiError ? (
          <ErrorBanner
            error={apiError}
            title={
              apiError.status === 403
                ? "Override Denied (403 — missing 'override' scope)"
                : undefined
            }
          />
        ) : null}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={resetAndClose}
            disabled={submitting}
            className="rounded-md border border-[#2a3952] px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting || !acknowledged || (decision === "PASS" && passBlocked)}
            className={`rounded-md px-3.5 py-2 text-xs font-semibold text-white transition disabled:cursor-not-allowed disabled:opacity-50 ${
              decision === "ROLLBACK"
                ? "bg-rose-600 hover:bg-rose-500"
                : "bg-sky-600 hover:bg-sky-500"
            }`}
          >
            {submitting ? "Submitting..." : `Record ${decision} Override`}
          </button>
        </div>
      </form>
    </ConfirmDialog>
  );
}

export function EvaluateGateDialog({
  open,
  migrationId,
  onClose,
  onCompleted,
}: {
  readonly open: boolean;
  readonly migrationId: string;
  readonly onClose: () => void;
  readonly onCompleted: (result: GateEvaluationResponse) => void;
}) {
  const [windowStart, setWindowStart] = useState("");
  const [windowEnd, setWindowEnd] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<ApiFailure | null>(null);

  const resetAndClose = (): void => {
    if (submitting) return;
    setWindowStart("");
    setWindowEnd("");
    setValidationError(null);
    setApiError(null);
    onClose();
  };

  const handleSubmit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    setValidationError(null);
    setApiError(null);

    const payload: Record<string, unknown> = {};
    if (windowStart.trim().length > 0) {
      payload["windowStart"] = windowStart.trim();
    }
    if (windowEnd.trim().length > 0) {
      payload["windowEnd"] = windowEnd.trim();
    }

    const check = validateEvaluateGateBody(payload);
    if (!check.ok) {
      setValidationError(check.message);
      return;
    }

    setSubmitting(true);
    const res = await apiPost<GateEvaluationResponse>(
      `/api/migrations/${encodeURIComponent(migrationId)}/gates/evaluate`,
      check.value,
    );
    setSubmitting(false);

    if (!res.ok) {
      setApiError(res);
      return;
    }

    onCompleted(res.data);
    resetAndClose();
  };

  return (
    <ConfirmDialog
      open={open}
      title="Evaluate Gate Window"
      description="Runs the sliding-window cutover gate against the latest active policy version."
      onClose={resetAndClose}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 p-3 text-xs text-amber-100">
          <strong className="font-semibold">Warning:</strong> Breaching hard DB drift, error-rate
          delta, or hard parity floor thresholds triggers an{" "}
          <strong>automatic atomic ROLLBACK</strong> (resets traffic splits to 0%, disables live
          writes, and fires the proxy rollback webhook).
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-300">
              windowStart (optional ISO-8601)
            </span>
            <input
              type="text"
              value={windowStart}
              onChange={(e) => setWindowStart(e.target.value)}
              placeholder="2027-01-01T07:00:00Z"
              className="w-full rounded-md border border-[#2a3952] bg-[#0b0f17] px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-300">
              windowEnd (optional ISO-8601)
            </span>
            <input
              type="text"
              value={windowEnd}
              onChange={(e) => setWindowEnd(e.target.value)}
              placeholder="2027-01-01T07:05:00Z"
              className="w-full rounded-md border border-[#2a3952] bg-[#0b0f17] px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
            />
          </label>
        </div>
        <p className="text-[11px] text-slate-400">
          Leave both blank to evaluate the latest policy&apos;s trailing window. Custom spans must
          satisfy <code>0 &lt; (windowEnd - windowStart) &lt;= 86400s</code>.
        </p>

        {validationError ? (
          <p role="alert" className="text-xs text-rose-300">
            {validationError}
          </p>
        ) : null}

        {apiError ? (
          <ErrorBanner
            error={apiError}
            title={
              apiError.status === 403
                ? "Gate Evaluation Denied (403 — missing 'gate_evaluate' scope)"
                : undefined
            }
          />
        ) : null}

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={resetAndClose}
            disabled={submitting}
            className="rounded-md border border-[#2a3952] px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-md bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? "Evaluating..." : "Run Gate Evaluation"}
          </button>
        </div>
      </form>
    </ConfirmDialog>
  );
}
