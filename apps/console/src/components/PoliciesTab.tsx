"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  apiGet,
  apiPost,
  formatPercent,
  formatTimestamp,
  type ApiFailure,
} from "@/lib/api-client";
import type { CreatePolicyInput, CutoverPolicyRow } from "@/lib/types";
import { validateCreatePolicyBody } from "@/lib/validation";
import { ConfirmDialog } from "./ConfirmDialog";
import { ErrorBanner } from "./ErrorBanner";
import { LiveWritesBadge } from "./StatusBadge";

interface PolicyFormState {
  shadowPercent: string;
  canaryPercent: string;
  allowLiveWrites: boolean;
  minSampleSize: string;
  windowSeconds: string;
  minParityRate: string;
  hardParityFloor: string;
  maxErrorRateDelta: string;
  maxP99Ratio: string;
  maxDbDriftEvents: string;
}

const DEFAULT_FORM: PolicyFormState = {
  shadowPercent: "10",
  canaryPercent: "0",
  allowLiveWrites: false,
  minSampleSize: "100",
  windowSeconds: "300",
  minParityRate: "0.99",
  hardParityFloor: "0.95",
  maxErrorRateDelta: "0.01",
  maxP99Ratio: "1.5",
  maxDbDriftEvents: "0",
};

export function PoliciesTab({
  migrationId,
}: {
  readonly migrationId: string;
}) {
  const [policies, setPolicies] = useState<readonly CutoverPolicyRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiFailure | null>(null);

  const [form, setForm] = useState<PolicyFormState>(DEFAULT_FORM);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<ApiFailure | null>(null);
  const [submitSuccess, setSubmitSuccess] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [pendingLiveWritesPayload, setPendingLiveWritesPayload] =
    useState<CreatePolicyInput | null>(null);

  const fetchPolicies = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      const res = await apiGet<{ policies: CutoverPolicyRow[] }>(
        `/api/migrations/${encodeURIComponent(migrationId)}/policies?limit=50&offset=0`,
        signal,
      );
      if (signal?.aborted) return;
      setLoading(false);
      if (!res.ok) {
        if (!res.aborted) setError(res);
        return;
      }
      setPolicies(Array.isArray(res.data.policies) ? res.data.policies : []);
    },
    [migrationId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchPolicies(controller.signal);
    return () => controller.abort();
  }, [fetchPolicies]);

  const submitPolicy = async (payload: CreatePolicyInput): Promise<void> => {
    setSubmitting(true);
    setSubmitError(null);
    setSubmitSuccess(null);

    const res = await apiPost<CutoverPolicyRow>(
      `/api/migrations/${encodeURIComponent(migrationId)}/policies`,
      payload,
    );
    setSubmitting(false);

    if (!res.ok) {
      setSubmitError(res);
      return;
    }

    setSubmitSuccess(
      `Policy version v${res.data.version} appended. Live migration splits remain unchanged.`,
    );
    setPendingLiveWritesPayload(null);
    await fetchPolicies();
  };

  const handleFormSubmit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    setValidationError(null);
    setSubmitError(null);
    setSubmitSuccess(null);

    const candidate = {
      shadowPercent: Number(form.shadowPercent),
      canaryPercent: Number(form.canaryPercent),
      allowLiveWrites: form.allowLiveWrites,
      minSampleSize: Number(form.minSampleSize),
      windowSeconds: Number(form.windowSeconds),
      minParityRate: Number(form.minParityRate),
      hardParityFloor: Number(form.hardParityFloor),
      maxErrorRateDelta: Number(form.maxErrorRateDelta),
      maxP99Ratio: Number(form.maxP99Ratio),
      maxDbDriftEvents: Number(form.maxDbDriftEvents),
    };

    const check = validateCreatePolicyBody(candidate);
    if (!check.ok) {
      setValidationError(check.message);
      return;
    }

    if (check.value.allowLiveWrites) {
      setPendingLiveWritesPayload(check.value);
      return;
    }

    await submitPolicy(check.value);
  };

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-amber-500/35 bg-amber-950/25 p-3.5 text-xs text-amber-100">
        <strong>Append-only policy versions:</strong> Creating a new policy version does{" "}
        <strong>not</strong> mutate live traffic splits or <code>allow_live_writes</code> on the{" "}
        <code>migrations</code> record. Policies govern gate evaluation thresholds.
      </div>

      <section className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-5 space-y-4">
        <h3 className="text-sm font-semibold text-slate-100">
          Create Policy Version
        </h3>
        <form onSubmit={handleFormSubmit} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {(
              [
                ["shadowPercent", "Shadow % (0–100)", "1"],
                ["canaryPercent", "Canary % (0–100)", "1"],
                ["minSampleSize", "Min Sample Size", "1"],
                ["windowSeconds", "Window Seconds (10–86400)", "1"],
                ["maxDbDriftEvents", "Max DB Drift Events", "1"],
                ["minParityRate", "Min Parity Rate (0–1)", "0.001"],
                ["hardParityFloor", "Hard Parity Floor (0–min)", "0.001"],
                ["maxErrorRateDelta", "Max Error Delta (0–1)", "0.001"],
                ["maxP99Ratio", "Max P99 Ratio (1–9999.99)", "0.01"],
              ] as const
            ).map(([key, label, step]) => (
              <label key={key} className="space-y-1">
                <span className="block text-[11px] font-medium text-slate-400">
                  {label}
                </span>
                <input
                  type="number"
                  step={step}
                  required
                  value={form[key]}
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, [key]: e.target.value }))
                  }
                  className="w-full rounded-md border border-[#2a3952] bg-[#090c12] px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-sky-400 focus:outline-none"
                />
              </label>
            ))}

            <label className="flex items-end pb-1.5">
              <span className="flex cursor-pointer items-center gap-2 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={form.allowLiveWrites}
                  onChange={(e) =>
                    setForm((prev) => ({
                      ...prev,
                      allowLiveWrites: e.target.checked,
                    }))
                  }
                  className="h-4 w-4 rounded border-[#2a3952] bg-[#090c12] accent-rose-500"
                />
                <span>allowLiveWrites</span>
              </span>
            </label>
          </div>

          {form.allowLiveWrites ? (
            <div className="rounded border border-rose-500/45 bg-rose-950/35 px-3 py-2 text-xs text-rose-200">
              <strong>Warning:</strong> Enabling <code>allowLiveWrites</code> requires{" "}
              <code>shadowPercent = 0</code> and triggers a secondary confirmation before submission.
            </div>
          ) : null}

          {validationError ? (
            <p role="alert" className="text-xs text-rose-300">
              {validationError}
            </p>
          ) : null}

          {submitError ? (
            <ErrorBanner
              error={submitError}
              title={
                submitError.status === 403
                  ? "Policy Write Denied (403 — missing 'policy_write' scope)"
                  : undefined
              }
            />
          ) : null}

          {submitSuccess ? (
            <p className="rounded border border-emerald-500/40 bg-emerald-950/30 px-3 py-2 text-xs text-emerald-200">
              {submitSuccess}
            </p>
          ) : null}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={submitting}
              className="rounded-md bg-sky-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {submitting ? "Saving..." : "Append Policy Version"}
            </button>
          </div>
        </form>
      </section>

      <section className="overflow-hidden rounded-lg border border-[#1f2a3d] bg-[#0f141e]">
        <div className="border-b border-[#1f2a3d] px-4 py-3 text-sm font-semibold text-slate-100">
          Policy Version History
        </div>
        {error ? (
          <div className="p-4">
            <ErrorBanner error={error} onRetry={() => void fetchPolicies()} />
          </div>
        ) : loading ? (
          <div className="p-6 text-center text-sm text-slate-400">
            Loading policies...
          </div>
        ) : policies.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-400">
            No policy versions recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1f2a3d] bg-[#111722] text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Version</th>
                  <th className="px-4 py-2.5">Split (S/C)</th>
                  <th className="px-4 py-2.5">Writes</th>
                  <th className="px-4 py-2.5">Window / Samples</th>
                  <th className="px-4 py-2.5">Parity / Floor</th>
                  <th className="px-4 py-2.5">Err Delta / P99</th>
                  <th className="px-4 py-2.5">Max DB Drift</th>
                  <th className="px-4 py-2.5">Created By</th>
                  <th className="px-4 py-2.5">Created At</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#182132]">
                {policies.map((p) => (
                  <tr key={p.id} className="hover:bg-[#141b28]">
                    <td className="px-4 py-2.5 font-mono font-semibold text-sky-300">
                      v{p.version}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">
                      {p.shadow_percent}% / {p.canary_percent}%
                    </td>
                    <td className="px-4 py-2.5">
                      <LiveWritesBadge allowed={p.allow_live_writes} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {p.window_seconds}s / ≥{p.min_sample_size}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {formatPercent(p.min_parity_rate)} /{" "}
                      {formatPercent(p.hard_parity_floor)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {formatPercent(p.max_error_rate_delta)} / {p.max_p99_ratio}x
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {p.max_db_drift_events}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {p.created_by}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {formatTimestamp(p.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmDialog
        open={pendingLiveWritesPayload !== null}
        danger
        title="Confirm Policy with Live Writes Enabled"
        description="This policy version sets allowLiveWrites = true."
        onClose={() => setPendingLiveWritesPayload(null)}
      >
        <div className="space-y-4 text-xs text-slate-200">
          <div className="rounded-lg border border-rose-500/45 bg-rose-950/35 p-3 text-rose-100">
            Non-idempotent writes (POST, PUT, PATCH, DELETE) must remain isolated unless explicitly approved for live canary execution. Confirm that this migration has passed isolated shadow verification and that dual-write safeguards are in place.
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setPendingLiveWritesPayload(null)}
              disabled={submitting}
              className="rounded-md border border-[#2a3952] px-3.5 py-2 font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={submitting || pendingLiveWritesPayload === null}
              onClick={() => {
                if (pendingLiveWritesPayload) {
                  void submitPolicy(pendingLiveWritesPayload);
                }
              }}
              className="rounded-md bg-rose-600 px-3.5 py-2 font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
            >
              {submitting ? "Submitting..." : "Confirm allowLiveWrites Policy"}
            </button>
          </div>
        </div>
      </ConfirmDialog>
    </div>
  );
}
