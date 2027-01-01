"use client";

import Link from "next/link";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import {
  apiGet,
  formatPercent,
  formatTimestamp,
  type ApiFailure,
} from "@/lib/api-client";
import type {
  DriftSummaryResponse,
  GateEvaluationResponse,
  GateEvaluationRow,
  MigrationRow,
} from "@/lib/types";
import { validateUuidParam } from "@/lib/validation";
import {
  EmergencyRollbackDialog,
  EvaluateGateDialog,
  ManualOverrideDialog,
} from "./ActionDialogs";
import { ErrorBanner } from "./ErrorBanner";
import { GateTimelineTab } from "./GateTimelineTab";
import { PoliciesTab } from "./PoliciesTab";
import {
  GateDecisionBadge,
  LiveWritesBadge,
  MigrationStatusBadge,
  WebhookStatusBadge,
} from "./StatusBadge";
import { TracesInspectorTab } from "./TracesInspectorTab";
import { TrafficSplitBar } from "./TrafficSplitBar";

type DetailTab = "overview" | "traces" | "policies" | "gates";

const DETAIL_TABS: readonly (readonly [DetailTab, string])[] = [
  ["overview", "Overview & Drift"],
  ["traces", "Traces & Diff Inspector"],
  ["policies", "Policies"],
  ["gates", "Gate Timeline"],
];

export function MigrationDetail({
  migrationId,
}: {
  readonly migrationId: string;
}) {
  const validId = useMemo(
    () => validateUuidParam(migrationId, "migrationId"),
    [migrationId],
  );
  const validIdValue = validId.ok ? validId.value : null;

  const [activeTab, setActiveTab] = useState<DetailTab>("overview");
  const [migration, setMigration] = useState<MigrationRow | null>(null);
  const [drift, setDrift] = useState<DriftSummaryResponse | null>(null);
  const [latestGate, setLatestGate] = useState<GateEvaluationRow | null>(null);
  const [gateFetchFailed, setGateFetchFailed] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiFailure | null>(null);
  const [gateRefreshToken, setGateRefreshToken] = useState(0);

  const [lastActionResult, setLastActionResult] =
    useState<GateEvaluationResponse | null>(null);
  const [rollbackOpen, setRollbackOpen] = useState(false);
  const [overrideOpen, setOverrideOpen] = useState(false);
  const [evaluateOpen, setEvaluateOpen] = useState(false);

  const activeAbortRef = useRef<AbortController | null>(null);
  const tabButtonRefs = useRef<Record<DetailTab, HTMLButtonElement | null>>({
    overview: null,
    traces: null,
    policies: null,
    gates: null,
  });

  const fetchOverview = useCallback(async () => {
    activeAbortRef.current?.abort();
    if (validIdValue === null) {
      activeAbortRef.current = null;
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    activeAbortRef.current = controller;
    setLoading(true);
    setError(null);
    const id = validIdValue;

    const [migRes, driftRes, gateRes] = await Promise.all([
      apiGet<MigrationRow>(
        `/api/migrations/${encodeURIComponent(id)}`,
        controller.signal,
      ),
      apiGet<DriftSummaryResponse>(
        `/api/migrations/${encodeURIComponent(id)}/drift-summary`,
        controller.signal,
      ),
      apiGet<{ evaluations: GateEvaluationRow[] }>(
        `/api/migrations/${encodeURIComponent(id)}/gates?limit=1&offset=0`,
        controller.signal,
      ),
    ]);

    if (controller.signal.aborted || activeAbortRef.current !== controller) {
      return;
    }
    setLoading(false);

    if (!migRes.ok) {
      if (!migRes.aborted) setError(migRes);
      return;
    }
    setMigration(migRes.data);
    if (driftRes.ok) {
      setDrift(driftRes.data);
    }
    if (gateRes.ok) {
      const list = Array.isArray(gateRes.data.evaluations)
        ? gateRes.data.evaluations
        : [];
      setLatestGate(list[0] ?? null);
      setGateFetchFailed(false);
    } else if (!gateRes.aborted) {
      setLatestGate(null);
      setGateFetchFailed(true);
    }
  }, [validIdValue]);

  useEffect(() => {
    void fetchOverview();
    return () => {
      activeAbortRef.current?.abort();
    };
  }, [fetchOverview]);

  const handleLatestGateLoaded = useCallback(
    (latest: GateEvaluationRow | null) => {
      setLatestGate(latest);
      setGateFetchFailed(false);
    },
    [],
  );

  const handleActionCompleted = (result: GateEvaluationResponse): void => {
    setLastActionResult(result);
    setLatestGate(result.evaluation);
    setGateFetchFailed(false);
    setGateRefreshToken((n) => n + 1);
    void fetchOverview();
  };

  const handleTabKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number,
  ): void => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") {
      return;
    }
    event.preventDefault();
    const delta = event.key === "ArrowRight" ? 1 : -1;
    const nextIndex = (index + delta + DETAIL_TABS.length) % DETAIL_TABS.length;
    const nextTab = DETAIL_TABS[nextIndex];
    if (!nextTab) return;
    setActiveTab(nextTab[0]);
    tabButtonRefs.current[nextTab[0]]?.focus();
  };

  if (!validId.ok) {
    return (
      <div className="space-y-4">
        <Link
          href="/"
          className="inline-block text-xs text-sky-400 hover:text-sky-300"
        >
          ← Back to Migrations
        </Link>
        <div
          role="alert"
          className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-100"
        >
          Invalid migration ID parameter. Expected a canonical UUID.
        </div>
      </div>
    );
  }

  const comparedCount = drift
    ? drift.matchCount + drift.mismatchCount + drift.errorCount
    : 0;
  const uncomparedCount = drift
    ? drift.pendingCount + drift.baselineOnlyCount + drift.candidateOnlyCount
    : 0;

  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <Link
          href="/"
          className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200"
        >
          ← Back to Migrations
        </Link>

        {error ? (
          <ErrorBanner error={error} onRetry={() => void fetchOverview()} />
        ) : null}

        {loading && !migration ? (
          <div className="h-28 animate-pulse rounded-xl border border-[#1f2a3d] bg-[#0f141e]" />
        ) : migration ? (
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1f2a3d] pb-5">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-xl font-semibold tracking-tight text-slate-100">
                  {migration.name}
                </h1>
                <MigrationStatusBadge status={migration.status} />
                <LiveWritesBadge allowed={migration.allow_live_writes} />
              </div>
              <div className="font-mono text-xs text-slate-400">
                {migration.slug} · {migration.baseline_service} →{" "}
                {migration.candidate_service}
              </div>
              <div className="font-mono text-[11px] text-slate-500">
                id: {migration.id} · updated {formatTimestamp(migration.updated_at)}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setEvaluateOpen(true)}
                className="rounded-md border border-sky-500/45 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25"
              >
                Evaluate Gate
              </button>
              <button
                type="button"
                onClick={() => setOverrideOpen(true)}
                className="rounded-md border border-[#2a3952] bg-[#141b28] px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:bg-slate-800"
              >
                Manual Override
              </button>
              <button
                type="button"
                onClick={() => setRollbackOpen(true)}
                className="rounded-md bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-rose-500"
              >
                Emergency Rollback
              </button>
            </div>
          </div>
        ) : null}
      </div>

      {lastActionResult ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-sky-500/35 bg-sky-950/25 px-4 py-3 text-xs text-sky-100"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <span>Last action recorded:</span>
            <GateDecisionBadge decision={lastActionResult.evaluation.decision} />
            <MigrationStatusBadge status={lastActionResult.migrationStatus} />
            {lastActionResult.webhookStatus ? (
              <WebhookStatusBadge status={lastActionResult.webhookStatus} />
            ) : null}
          </div>
          <button
            type="button"
            onClick={() => setLastActionResult(null)}
            className="text-slate-300 hover:text-white"
          >
            Dismiss
          </button>
        </div>
      ) : null}

      {migration ? (
        <>
          <div
            role="tablist"
            aria-label="Migration views"
            className="flex flex-wrap gap-1 border-b border-[#1f2a3d]"
          >
            {DETAIL_TABS.map(([tabKey, label], index) => {
              const active = activeTab === tabKey;
              return (
                <button
                  key={tabKey}
                  ref={(el) => {
                    tabButtonRefs.current[tabKey] = el;
                  }}
                  id={`tab-${tabKey}`}
                  role="tab"
                  type="button"
                  aria-selected={active}
                  aria-controls={`panel-${tabKey}`}
                  tabIndex={active ? 0 : -1}
                  onClick={() => setActiveTab(tabKey)}
                  onKeyDown={(e) => handleTabKeyDown(e, index)}
                  className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
                    active
                      ? "border-sky-400 text-sky-300"
                      : "border-transparent text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>

          <div
            id={`panel-${activeTab}`}
            role="tabpanel"
            aria-labelledby={`tab-${activeTab}`}
          >
          {activeTab === "overview" ? (
            <div className="space-y-5">
              <div className="rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Active Traffic Split
                  </h2>
                  <span className="font-mono text-[11px] text-slate-400">
                    Latest gate:{" "}
                    {latestGate ? (
                      <GateDecisionBadge decision={latestGate.decision} />
                    ) : (
                      "none"
                    )}
                  </span>
                </div>
                <TrafficSplitBar
                  shadowPercent={migration.shadow_percent}
                  canaryPercent={migration.canary_percent}
                />
              </div>

              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-4 space-y-1">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">
                    Parity Rate
                  </div>
                  <div className="font-mono text-2xl font-semibold text-slate-100">
                    {drift ? formatPercent(drift.parityRate) : "—"}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    {drift
                      ? `${drift.matchCount} match / ${comparedCount} compared`
                      : "No summary loaded"}
                  </div>
                </div>

                <div className="rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-4 space-y-1">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">
                    Traces (Compared / Uncompared)
                  </div>
                  <div className="font-mono text-2xl font-semibold text-slate-100">
                    {drift ? drift.totalTraces : "—"}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    {drift
                      ? `${comparedCount} compared · ${uncomparedCount} uncompared`
                      : "—"}
                  </div>
                </div>

                <div className="rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-4 space-y-1">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">
                    DB Mutations / Drift
                  </div>
                  <div
                    className={`font-mono text-2xl font-semibold ${
                      drift && drift.driftMutations > 0
                        ? "text-rose-300"
                        : "text-slate-100"
                    }`}
                  >
                    {drift ? drift.driftMutations : "—"}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    {drift
                      ? `${drift.totalMutations} total mutation events`
                      : "—"}
                  </div>
                </div>

                <div className="rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-4 space-y-1">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">
                    Uncorrelated Orphan Mutations
                  </div>
                  <div
                    className={`font-mono text-2xl font-semibold ${
                      drift && drift.uncorrelatedOrphanMutations > 0
                        ? "text-amber-300"
                        : "text-slate-100"
                    }`}
                  >
                    {drift ? drift.uncorrelatedOrphanMutations : "—"}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Mutations awaiting trace correlation
                  </div>
                </div>
              </div>

              {drift ? (
                <div className="rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-5">
                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Parity Breakdown
                  </h3>
                  <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3 lg:grid-cols-6">
                    {(
                      [
                        ["Match", drift.matchCount, "text-emerald-300"],
                        ["Mismatch", drift.mismatchCount, "text-amber-300"],
                        ["Error", drift.errorCount, "text-rose-300"],
                        ["Pending", drift.pendingCount, "text-slate-300"],
                        ["Baseline Only", drift.baselineOnlyCount, "text-violet-300"],
                        ["Candidate Only", drift.candidateOnlyCount, "text-cyan-300"],
                      ] as const
                    ).map(([label, count, color]) => (
                      <div
                        key={label}
                        className="rounded-lg border border-[#1a2333] bg-[#090c12] p-3"
                      >
                        <div className="text-[11px] text-slate-400">{label}</div>
                        <div className={`mt-0.5 font-mono text-lg font-semibold ${color}`}>
                          {count}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}

          {activeTab === "traces" ? (
            <TracesInspectorTab migrationId={migration.id} />
          ) : null}

          {activeTab === "policies" ? (
            <PoliciesTab migrationId={migration.id} />
          ) : null}

          {activeTab === "gates" ? (
            <GateTimelineTab
              migrationId={migration.id}
              refreshToken={gateRefreshToken}
              onLatestLoaded={handleLatestGateLoaded}
            />
          ) : null}
          </div>

          <EmergencyRollbackDialog
            open={rollbackOpen}
            migrationId={migration.id}
            migrationName={migration.name}
            onClose={() => setRollbackOpen(false)}
            onCompleted={handleActionCompleted}
          />
          <ManualOverrideDialog
            open={overrideOpen}
            migrationId={migration.id}
            currentStatus={migration.status}
            latestDecision={latestGate?.decision ?? null}
            gateFetchFailed={gateFetchFailed}
            onClose={() => setOverrideOpen(false)}
            onCompleted={handleActionCompleted}
          />
          <EvaluateGateDialog
            open={evaluateOpen}
            migrationId={migration.id}
            onClose={() => setEvaluateOpen(false)}
            onCompleted={handleActionCompleted}
          />
        </>
      ) : null}
    </div>
  );
}
