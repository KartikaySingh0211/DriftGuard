"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  apiGet,
  formatTimestamp,
  safeJsonPretty,
  type ApiFailure,
} from "@/lib/api-client";
import {
  PARITY_STATUSES,
  type BoundedDiffSummary,
  type DbMutationEventRow,
  type DiffEntry,
  type JsonObject,
  type JsonValue,
  type ParityStatus,
  type TrafficTraceRow,
} from "@/lib/types";
import { ErrorBanner } from "./ErrorBanner";
import { ParityStatusBadge } from "./StatusBadge";

function isJsonObject(value: JsonValue | null | undefined): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isDiffEntryObject(
  value: JsonValue,
): value is JsonObject & { path: string; kind: string } {
  return (
    isJsonObject(value) &&
    typeof value["path"] === "string" &&
    typeof value["kind"] === "string"
  );
}

function extractDiffSummary(value: JsonValue | null): BoundedDiffSummary | null {
  if (!isJsonObject(value)) {
    return null;
  }

  const rawStatusMatch = value["statusMatch"];
  if (
    rawStatusMatch !== undefined &&
    rawStatusMatch !== null &&
    typeof rawStatusMatch !== "boolean"
  ) {
    return null;
  }

  const rawDbDrift = value["dbDriftDetected"];
  if (rawDbDrift !== undefined && typeof rawDbDrift !== "boolean") {
    return null;
  }

  const rawTotalDiff = value["totalDiffCount"];
  if (
    rawTotalDiff !== undefined &&
    (typeof rawTotalDiff !== "number" || !Number.isFinite(rawTotalDiff))
  ) {
    return null;
  }

  const rawOmitted = value["omittedCount"];
  if (
    rawOmitted !== undefined &&
    (typeof rawOmitted !== "number" || !Number.isFinite(rawOmitted))
  ) {
    return null;
  }

  const rawTruncated = value["truncated"];
  if (rawTruncated !== undefined && typeof rawTruncated !== "boolean") {
    return null;
  }

  const rawStrippedTruncated = value["strippedTruncated"];
  if (
    rawStrippedTruncated !== undefined &&
    typeof rawStrippedTruncated !== "boolean"
  ) {
    return null;
  }

  const rawEntries = value["entries"];
  let entries: DiffEntry[] | undefined;
  if (rawEntries !== undefined) {
    if (!Array.isArray(rawEntries)) {
      return null;
    }
    const validEntries: DiffEntry[] = [];
    for (const item of rawEntries) {
      if (!isDiffEntryObject(item)) {
        return null;
      }
      const baseline = item["baseline"];
      const candidate = item["candidate"];
      const message = item["message"];
      validEntries.push({
        path: item["path"],
        kind: item["kind"],
        ...(baseline !== undefined ? { baseline } : {}),
        ...(candidate !== undefined ? { candidate } : {}),
        ...(typeof message === "string" ? { message } : {}),
      });
    }
    entries = validEntries;
  }

  const rawStripped = value["strippedPaths"];
  let strippedPaths: string[] | undefined;
  if (rawStripped !== undefined) {
    if (!Array.isArray(rawStripped)) {
      return null;
    }
    const validPaths: string[] = [];
    for (const pathItem of rawStripped) {
      if (typeof pathItem !== "string") {
        return null;
      }
      validPaths.push(pathItem);
    }
    strippedPaths = validPaths;
  }

  const rawStrippedCount = value["strippedCount"];
  const rawErrorCode = value["errorCode"];
  const rawRedactionApplied = value["redactionApplied"];
  const rawRedactionVersion = value["redactionVersion"];

  return {
    ...(rawStatusMatch !== undefined ? { statusMatch: rawStatusMatch } : {}),
    ...(rawDbDrift !== undefined ? { dbDriftDetected: rawDbDrift } : {}),
    ...(entries !== undefined ? { entries } : {}),
    ...(rawTotalDiff !== undefined ? { totalDiffCount: rawTotalDiff } : {}),
    ...(rawOmitted !== undefined ? { omittedCount: rawOmitted } : {}),
    ...(strippedPaths !== undefined ? { strippedPaths } : {}),
    ...(typeof rawStrippedCount === "number" && Number.isFinite(rawStrippedCount)
      ? { strippedCount: rawStrippedCount }
      : {}),
    ...(rawStrippedTruncated !== undefined
      ? { strippedTruncated: rawStrippedTruncated }
      : {}),
    ...(rawTruncated !== undefined ? { truncated: rawTruncated } : {}),
    ...(typeof rawErrorCode === "string" ? { errorCode: rawErrorCode } : {}),
    ...(typeof rawRedactionApplied === "boolean"
      ? { redactionApplied: rawRedactionApplied }
      : {}),
    ...(typeof rawRedactionVersion === "string"
      ? { redactionVersion: rawRedactionVersion }
      : {}),
  };
}

function getDiffEntries(summary: BoundedDiffSummary | null): readonly DiffEntry[] {
  if (!summary || !Array.isArray(summary.entries)) {
    return [];
  }
  return summary.entries;
}

function getStrippedPaths(summary: BoundedDiffSummary | null): readonly string[] {
  if (!summary || !Array.isArray(summary.strippedPaths)) {
    return [];
  }
  return summary.strippedPaths;
}

export function TracesInspectorTab({
  migrationId,
}: {
  readonly migrationId: string;
}) {
  const [parityStatus, setParityStatus] = useState<string>("");
  const [driftDetected, setDriftDetected] = useState<string>("");
  const [routePattern, setRoutePattern] = useState<string>("");
  const [limit, setLimit] = useState<number>(25);

  const [traces, setTraces] = useState<readonly TrafficTraceRow[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<ApiFailure | null>(null);

  const [selectedTrace, setSelectedTrace] = useState<TrafficTraceRow | null>(null);
  const selectedTraceKey = selectedTrace?.trace_key ?? null;
  const [mutations, setMutations] = useState<readonly DbMutationEventRow[]>([]);
  const [mutationsLoading, setMutationsLoading] = useState<boolean>(false);
  const [mutationsError, setMutationsError] = useState<ApiFailure | null>(null);

  const activeTracesAbortRef = useRef<AbortController | null>(null);

  const fetchTraces = useCallback(async () => {
    activeTracesAbortRef.current?.abort();
    const controller = new AbortController();
    activeTracesAbortRef.current = controller;

    setLoading(true);
    setError(null);
    const qs = new URLSearchParams();
    qs.set("limit", String(limit));
    qs.set("offset", "0");
    if (parityStatus !== "") {
      qs.set("parityStatus", parityStatus);
    }
    if (driftDetected !== "") {
      qs.set("driftDetected", driftDetected);
    }
    if (routePattern.trim() !== "") {
      qs.set("routePattern", routePattern.trim());
    }

    const res = await apiGet<{ traces: TrafficTraceRow[] }>(
      `/api/migrations/${encodeURIComponent(migrationId)}/traces?${qs.toString()}`,
      controller.signal,
    );
    if (
      controller.signal.aborted ||
      activeTracesAbortRef.current !== controller
    ) {
      return;
    }
    setLoading(false);
    if (!res.ok) {
      if (!res.aborted) setError(res);
      return;
    }
    const list = Array.isArray(res.data.traces) ? res.data.traces : [];
    setTraces(list);
    setSelectedTrace((prev) =>
      prev
        ? list.find((t) => t.trace_key === prev.trace_key) ?? list[0] ?? null
        : list[0] ?? null,
    );
  }, [migrationId, limit, parityStatus, driftDetected, routePattern]);

  useEffect(() => {
    void fetchTraces();
    return () => {
      activeTracesAbortRef.current?.abort();
    };
  }, [fetchTraces]);

  useEffect(() => {
    if (!selectedTraceKey) {
      setMutations([]);
      setMutationsError(null);
      return;
    }
    const controller = new AbortController();
    setMutationsLoading(true);
    setMutationsError(null);

    void (async () => {
      const res = await apiGet<{ mutations: DbMutationEventRow[] }>(
        `/api/migrations/${encodeURIComponent(migrationId)}/traces/${encodeURIComponent(selectedTraceKey)}/mutations`,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setMutationsLoading(false);
      if (!res.ok) {
        if (!res.aborted) setMutationsError(res);
        return;
      }
      setMutations(Array.isArray(res.data.mutations) ? res.data.mutations : []);
    })();

    return () => controller.abort();
  }, [migrationId, selectedTraceKey]);

  const diffSummary = selectedTrace
    ? extractDiffSummary(selectedTrace.diff_summary)
    : null;
  const diffEntries = getDiffEntries(diffSummary);
  const strippedPaths = getStrippedPaths(diffSummary);

  const baselineMutations = mutations.filter((m) => m.runtime_side === "baseline");
  const candidateMutations = mutations.filter((m) => m.runtime_side === "candidate");

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3 rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-4">
        <label className="space-y-1">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Parity Status
          </span>
          <select
            value={parityStatus}
            onChange={(e) => setParityStatus(e.target.value)}
            className="rounded-md border border-[#2a3952] bg-[#090c12] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-400 focus:outline-none"
          >
            <option value="">All</option>
            {PARITY_STATUSES.map((status: ParityStatus) => (
              <option key={status} value={status}>
                {status}
              </option>
            ))}
          </select>
        </label>

        <label className="space-y-1">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-400">
            DB/Response Drift
          </span>
          <select
            value={driftDetected}
            onChange={(e) => setDriftDetected(e.target.value)}
            className="rounded-md border border-[#2a3952] bg-[#090c12] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-400 focus:outline-none"
          >
            <option value="">All</option>
            <option value="true">Drift detected only</option>
            <option value="false">No drift</option>
          </select>
        </label>

        <label className="min-w-[200px] flex-1 space-y-1">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Route Pattern (exact)
          </span>
          <input
            type="text"
            value={routePattern}
            onChange={(e) => setRoutePattern(e.target.value)}
            placeholder="e.g. POST /v1/orders"
            className="w-full rounded-md border border-[#2a3952] bg-[#090c12] px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
          />
        </label>

        <label className="space-y-1">
          <span className="block text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Limit
          </span>
          <select
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value))}
            className="rounded-md border border-[#2a3952] bg-[#090c12] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-400 focus:outline-none"
          >
            <option value={10}>10</option>
            <option value={25}>25</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
          </select>
        </label>

        <button
          type="button"
          onClick={() => void fetchTraces()}
          className="rounded-md border border-[#2a3952] bg-[#141b28] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Refresh
        </button>
      </div>

      {error ? (
        <ErrorBanner error={error} onRetry={() => void fetchTraces()} />
      ) : null}

      {loading ? (
        <div className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-6 text-center text-sm text-slate-400">
          Loading correlated traces...
        </div>
      ) : traces.length === 0 ? (
        <div className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-8 text-center text-sm text-slate-400">
          No traces match the current filters.
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="overflow-hidden rounded-lg border border-[#1f2a3d] bg-[#0f141e] lg:col-span-5">
            <div className="border-b border-[#1f2a3d] px-4 py-2.5 text-xs font-medium text-slate-300">
              Traces ({traces.length})
            </div>
            <ul className="max-h-[640px] divide-y divide-[#182132] overflow-y-auto">
              {traces.map((trace) => {
                const isSelected = selectedTrace?.trace_key === trace.trace_key;
                return (
                  <li key={trace.id}>
                    <button
                      type="button"
                      aria-pressed={isSelected}
                      onClick={() => setSelectedTrace(trace)}
                      className={`w-full space-y-1.5 px-4 py-3 text-left transition ${
                        isSelected
                          ? "bg-sky-500/12 ring-1 ring-inset ring-sky-500/35"
                          : "hover:bg-[#141b28]"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-xs font-medium text-slate-100">
                          {trace.route_pattern}
                        </span>
                        <ParityStatusBadge status={trace.parity_status} />
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-slate-400">
                        <span className="font-mono">{trace.mode}</span>
                        <span>side-fx: {trace.side_effect_mode}</span>
                        <span>
                          {trace.baseline_status ?? "—"} / {trace.candidate_status ?? "—"}
                        </span>
                        {trace.drift_detected ? (
                          <span className="font-semibold text-rose-300">DRIFT</span>
                        ) : null}
                      </div>
                      <div className="truncate font-mono text-[10px] text-slate-500">
                        {trace.trace_key}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>

          <div className="space-y-4 lg:col-span-7">
            {selectedTrace ? (
              <>
                <div className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-4 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="font-mono text-sm font-semibold text-slate-100">
                        {selectedTrace.route_pattern}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                        traceKey: {selectedTrace.trace_key}
                      </div>
                    </div>
                    <ParityStatusBadge status={selectedTrace.parity_status} />
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                    <div>
                      <div className="text-[11px] text-slate-400">Captured</div>
                      <div className="font-mono text-slate-200">
                        {formatTimestamp(selectedTrace.captured_at)}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-400">Baseline</div>
                      <div className="font-mono text-slate-200">
                        {selectedTrace.baseline_status ?? "—"} ·{" "}
                        {selectedTrace.baseline_latency_ms ?? "—"} ms
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-400">Candidate</div>
                      <div className="font-mono text-slate-200">
                        {selectedTrace.candidate_status ?? "—"} ·{" "}
                        {selectedTrace.candidate_latency_ms ?? "—"} ms
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-400">Redacted Fields</div>
                      <div className="font-mono text-slate-200">
                        {selectedTrace.redacted_field_count} (v{selectedTrace.redaction_version})
                      </div>
                    </div>
                  </div>
                </div>

                <div className="grid gap-3 md:grid-cols-2">
                  <div className="overflow-hidden rounded-lg border border-[#1f2a3d] bg-[#0c1018]">
                    <div className="flex items-center justify-between border-b border-[#1f2a3d] bg-[#111722] px-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                      <span>Baseline Body (Redacted)</span>
                      {selectedTrace.baseline_body_truncated ? (
                        <span className="text-amber-300">TRUNCATED</span>
                      ) : null}
                    </div>
                    <pre className="max-h-72 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                      <code>{safeJsonPretty(selectedTrace.baseline_body)}</code>
                    </pre>
                  </div>

                  <div className="overflow-hidden rounded-lg border border-[#1f2a3d] bg-[#0c1018]">
                    <div className="flex items-center justify-between border-b border-[#1f2a3d] bg-[#111722] px-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                      <span>Candidate Body (Redacted)</span>
                      {selectedTrace.candidate_body_truncated ? (
                        <span className="text-amber-300">TRUNCATED</span>
                      ) : null}
                    </div>
                    <pre className="max-h-72 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                      <code>{safeJsonPretty(selectedTrace.candidate_body)}</code>
                    </pre>
                  </div>
                </div>

                <div className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Structured Diff Summary
                    </h3>
                    {diffSummary?.totalDiffCount !== undefined ? (
                      <span className="font-mono text-[11px] text-slate-400">
                        total: {diffSummary.totalDiffCount}
                        {diffSummary.omittedCount
                          ? ` · omitted: ${diffSummary.omittedCount}`
                          : ""}
                      </span>
                    ) : null}
                  </div>

                  {diffEntries.length > 0 ? (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-[#1f2a3d] text-[11px] uppercase text-slate-400">
                          <tr>
                            <th className="py-2 pr-3">Path</th>
                            <th className="py-2 pr-3">Kind</th>
                            <th className="py-2 pr-3">Baseline</th>
                            <th className="py-2">Candidate</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#182132] font-mono text-[11px]">
                          {diffEntries.map((entry, idx) => (
                            <tr key={`${entry.path}-${idx}`}>
                              <td className="py-2 pr-3 text-sky-300">{entry.path}</td>
                              <td className="py-2 pr-3 text-amber-300">{entry.kind}</td>
                              <td className="max-w-[180px] truncate py-2 pr-3 text-slate-300">
                                {entry.baseline !== undefined
                                  ? safeJsonPretty(entry.baseline)
                                  : "—"}
                              </td>
                              <td className="max-w-[180px] truncate py-2 text-slate-300">
                                {entry.candidate !== undefined
                                  ? safeJsonPretty(entry.candidate)
                                  : "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <pre className="max-h-48 overflow-auto rounded bg-[#090c12] p-3 font-mono text-[11px] text-slate-300">
                      <code>{safeJsonPretty(selectedTrace.diff_summary)}</code>
                    </pre>
                  )}

                  {strippedPaths.length > 0 ? (
                    <div className="space-y-1 pt-1">
                      <div className="text-[11px] text-slate-400">
                        Stripped volatile paths
                        {diffSummary?.strippedTruncated ? " (truncated)" : ""}:
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {strippedPaths.map((p) => (
                          <span
                            key={p}
                            className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            {p}
                          </span>
                        ))}
                      </div>
                    </div>
                  ) : null}
                </div>

                <div className="rounded-lg border border-[#1f2a3d] bg-[#0f141e] p-4 space-y-3">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Correlated DB Mutation Fingerprints
                  </h3>
                  {mutationsError ? (
                    <ErrorBanner error={mutationsError} />
                  ) : mutationsLoading ? (
                    <p className="text-xs text-slate-400">Loading mutations...</p>
                  ) : mutations.length === 0 ? (
                    <p className="text-xs text-slate-400">
                      No correlated database mutation events recorded for this trace.
                    </p>
                  ) : (
                    <div className="grid gap-3 md:grid-cols-2">
                      {(
                        [
                          ["Baseline Mutations", baselineMutations],
                          ["Candidate Mutations", candidateMutations],
                        ] as const
                      ).map(([heading, rows]) => (
                        <div
                          key={heading}
                          className="rounded border border-[#1f2a3d] bg-[#090c12] p-3 space-y-2"
                        >
                          <div className="text-[11px] font-semibold uppercase text-slate-300">
                            {heading} ({rows.length})
                          </div>
                          {rows.length === 0 ? (
                            <p className="text-[11px] text-slate-500">None recorded.</p>
                          ) : (
                            <ul className="space-y-2">
                              {rows.map((m) => (
                                <li
                                  key={m.id}
                                  className={`rounded border p-2 text-[11px] ${
                                    m.drift_against_baseline
                                      ? "border-rose-500/45 bg-rose-950/25"
                                      : "border-[#1f2a3d] bg-[#0f141e]"
                                  }`}
                                >
                                  <div className="flex items-center justify-between gap-2 font-mono">
                                    <span className="text-slate-100">
                                      {m.operation} {m.table_name}
                                    </span>
                                    {m.drift_against_baseline ? (
                                      <span className="font-semibold text-rose-300">
                                        DRIFT
                                      </span>
                                    ) : null}
                                  </div>
                                  <div className="mt-1 break-all font-mono text-[10px] text-slate-300">
                                    {m.row_fingerprint}
                                  </div>
                                  <div className="mt-1 text-[10px] text-slate-500">
                                    lag: {m.lag_ms} ms · {formatTimestamp(m.occurred_at)}
                                  </div>
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}
