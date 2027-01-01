"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  apiGet,
  formatPercent,
  formatTimestamp,
  type ApiFailure,
} from "@/lib/api-client";
import type { GateEvaluationRow } from "@/lib/types";
import { ErrorBanner } from "./ErrorBanner";
import { GateDecisionBadge } from "./StatusBadge";

export function GateTimelineTab({
  migrationId,
  refreshToken,
  onLatestLoaded,
}: {
  readonly migrationId: string;
  readonly refreshToken: number;
  readonly onLatestLoaded?: (latest: GateEvaluationRow | null) => void;
}) {
  const [evaluations, setEvaluations] = useState<readonly GateEvaluationRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiFailure | null>(null);
  const activeAbortRef = useRef<AbortController | null>(null);

  const fetchGates = useCallback(async () => {
    activeAbortRef.current?.abort();
    const controller = new AbortController();
    activeAbortRef.current = controller;

    setLoading(true);
    setError(null);
    const res = await apiGet<{ evaluations: GateEvaluationRow[] }>(
      `/api/migrations/${encodeURIComponent(migrationId)}/gates?limit=50&offset=0`,
      controller.signal,
    );
    if (controller.signal.aborted || activeAbortRef.current !== controller) {
      return;
    }
    setLoading(false);
    if (!res.ok) {
      if (!res.aborted) setError(res);
      return;
    }
    const list = Array.isArray(res.data.evaluations) ? res.data.evaluations : [];
    setEvaluations(list);
    onLatestLoaded?.(list[0] ?? null);
  }, [migrationId, onLatestLoaded]);

  useEffect(() => {
    void fetchGates();
    return () => {
      activeAbortRef.current?.abort();
    };
  }, [fetchGates, refreshToken]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-100">
          Gate Evaluation &amp; Override Audit Timeline
        </h3>
        <button
          type="button"
          onClick={() => void fetchGates()}
          className="rounded-md border border-[#2a3952] bg-[#141b28] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Refresh
        </button>
      </div>

      {error ? (
        <ErrorBanner error={error} onRetry={() => void fetchGates()} />
      ) : null}

      {loading ? (
        <div className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-6 text-center text-sm text-slate-400">
          Loading gate evaluations...
        </div>
      ) : evaluations.length === 0 ? (
        <div className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-8 text-center text-sm text-slate-400">
          No gate evaluations recorded for this migration yet.
        </div>
      ) : (
        <ol className="space-y-3">
          {evaluations.map((ev) => (
            <li
              key={ev.id}
              className={`rounded-lg border p-4 space-y-3 ${
                ev.decision === "ROLLBACK"
                  ? "border-rose-500/40 bg-rose-950/20"
                  : "border-[#1f2a3d] bg-[#0f141e]"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <GateDecisionBadge decision={ev.decision} />
                  {ev.is_override ? (
                    <span className="rounded bg-violet-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-violet-300 ring-1 ring-inset ring-violet-500/35">
                      Manual Override
                    </span>
                  ) : (
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                      Automated
                    </span>
                  )}
                </div>
                <span className="font-mono text-[11px] text-slate-400">
                  Evaluated {formatTimestamp(ev.evaluated_at)}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-3 rounded-md border border-[#1a2333] bg-[#090c12] p-3 text-xs sm:grid-cols-5">
                <div>
                  <div className="text-[11px] text-slate-400">Samples</div>
                  <div className="font-mono text-slate-100">{ev.sample_count}</div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Parity Rate</div>
                  <div className="font-mono text-slate-100">
                    {formatPercent(ev.parity_rate)}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">Error Delta</div>
                  <div className="font-mono text-slate-100">
                    {formatPercent(ev.error_rate_delta)}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">P99 Ratio</div>
                  <div className="font-mono text-slate-100">
                    {ev.p99_ratio !== null ? `${ev.p99_ratio}x` : "—"}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-slate-400">DB Drift Count</div>
                  <div
                    className={`font-mono font-semibold ${
                      ev.db_drift_count > 0 ? "text-rose-300" : "text-slate-100"
                    }`}
                  >
                    {ev.db_drift_count}
                  </div>
                </div>
              </div>

              <p className="text-xs text-slate-200">{ev.reason}</p>

              {ev.is_override ? (
                <div className="rounded border border-violet-500/30 bg-violet-950/20 px-3 py-2 text-xs text-violet-100 space-y-1">
                  <div>
                    <span className="text-violet-300">Actor:</span>{" "}
                    <span className="font-mono">{ev.override_actor ?? "—"}</span>
                  </div>
                  <div>
                    <span className="text-violet-300">Override reason (redacted):</span>{" "}
                    <span>{ev.override_reason ?? "—"}</span>
                  </div>
                </div>
              ) : null}

              <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10px] text-slate-500">
                <span>
                  Window: {formatTimestamp(ev.window_start)} →{" "}
                  {formatTimestamp(ev.window_end)}
                </span>
                <span>policyId: {ev.policy_id}</span>
              </div>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
