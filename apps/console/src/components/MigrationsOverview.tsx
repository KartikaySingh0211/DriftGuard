"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { apiGet, formatPercent, formatTimestamp, type ApiFailure } from "@/lib/api-client";
import type {
  DriftSummaryResponse,
  HealthResponse,
  MigrationRow,
} from "@/lib/types";
import { ErrorBanner } from "./ErrorBanner";
import { LiveWritesBadge, MigrationStatusBadge } from "./StatusBadge";
import { TrafficSplitBar } from "./TrafficSplitBar";

const DEFAULT_POLL_SECONDS = 10;
const MIN_POLL_SECONDS = 5;

export function MigrationsOverview() {
  const [health, setHealth] = useState<"ok" | "degraded" | "unknown">("unknown");
  const [migrations, setMigrations] = useState<readonly MigrationRow[]>([]);
  const [summaries, setSummaries] = useState<ReadonlyMap<string, DriftSummaryResponse>>(
    () => new Map(),
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiFailure | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);

  const [pollingEnabled, setPollingEnabled] = useState(true);
  const [pollSeconds, setPollSeconds] = useState(DEFAULT_POLL_SECONDS);
  const [pollingStoppedReason, setPollingStoppedReason] = useState<string | null>(
    null,
  );

  const inFlightRef = useRef(false);
  const mountedRef = useRef(true);
  const activeAbortRef = useRef<AbortController | null>(null);
  const rateLimitResumeAtRef = useRef<number>(0);

  const loadSnapshot = useCallback(async () => {
    if (inFlightRef.current) {
      return;
    }
    if (Date.now() < rateLimitResumeAtRef.current) {
      return;
    }

    inFlightRef.current = true;
    activeAbortRef.current?.abort();
    const controller = new AbortController();
    activeAbortRef.current = controller;

    try {
      const [healthRes, migrationsRes] = await Promise.all([
        apiGet<HealthResponse>("/api/health", controller.signal),
        apiGet<{ migrations: MigrationRow[] }>(
          "/api/migrations?limit=50&offset=0",
          controller.signal,
        ),
      ]);

      if (controller.signal.aborted || !mountedRef.current) {
        return;
      }

      if (healthRes.ok) {
        setHealth(healthRes.data.status === "ok" ? "ok" : "degraded");
      } else {
        setHealth("degraded");
      }

      if (!migrationsRes.ok) {
        setLoading(false);
        if (!migrationsRes.aborted) {
          setError(migrationsRes);
          if (migrationsRes.status === 401 || migrationsRes.status === 403) {
            setPollingEnabled(false);
            setPollingStoppedReason(
              `Polling paused after HTTP ${migrationsRes.status} (${migrationsRes.errorCode}).`,
            );
          } else if (migrationsRes.status === 429) {
            const waitSec = Math.max(
              MIN_POLL_SECONDS,
              migrationsRes.retryAfterSeconds ?? DEFAULT_POLL_SECONDS,
            );
            rateLimitResumeAtRef.current = Date.now() + waitSec * 1_000;
          }
        }
        return;
      }

      const list = Array.isArray(migrationsRes.data.migrations)
        ? migrationsRes.data.migrations
        : [];
      setMigrations(list);
      setError(null);
      setPollingStoppedReason(null);
      setLoading(false);
      setLastUpdated(new Date().toISOString());

      // Fetch real drift summaries in parallel (bounded by listed page size).
      const summaryResults = await Promise.all(
        list.map(async (m) => {
          const res = await apiGet<DriftSummaryResponse>(
            `/api/migrations/${encodeURIComponent(m.id)}/drift-summary`,
            controller.signal,
          );
          return { id: m.id, res };
        }),
      );

      if (controller.signal.aborted || !mountedRef.current) {
        return;
      }

      const nextMap = new Map<string, DriftSummaryResponse>();
      let summaryAuthFailure: ApiFailure | null = null;
      let maxRetryAfterSec = 0;

      for (const item of summaryResults) {
        if (item.res.ok) {
          nextMap.set(item.id, item.res.data);
          continue;
        }
        if (item.res.aborted) {
          continue;
        }
        if (item.res.status === 401 || item.res.status === 403) {
          if (summaryAuthFailure === null) {
            summaryAuthFailure = item.res;
          }
        } else if (item.res.status === 429) {
          const waitSec = Math.max(
            MIN_POLL_SECONDS,
            item.res.retryAfterSeconds ?? DEFAULT_POLL_SECONDS,
          );
          if (waitSec > maxRetryAfterSec) {
            maxRetryAfterSec = waitSec;
          }
        }
      }
      setSummaries(nextMap);

      if (summaryAuthFailure !== null) {
        setError(summaryAuthFailure);
        setPollingEnabled(false);
        setPollingStoppedReason(
          `Polling paused after HTTP ${summaryAuthFailure.status} (${summaryAuthFailure.errorCode}) while loading drift summaries.`,
        );
      } else if (maxRetryAfterSec > 0) {
        rateLimitResumeAtRef.current = Math.max(
          rateLimitResumeAtRef.current,
          Date.now() + maxRetryAfterSec * 1_000,
        );
      }
    } finally {
      if (activeAbortRef.current === controller) {
        inFlightRef.current = false;
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void loadSnapshot();
    return () => {
      mountedRef.current = false;
      activeAbortRef.current?.abort();
      inFlightRef.current = false;
    };
  }, [loadSnapshot]);

  useEffect(() => {
    if (!pollingEnabled) {
      return;
    }

    const intervalMs = Math.max(MIN_POLL_SECONDS, pollSeconds) * 1_000;
    const timer = window.setInterval(() => {
      if (document.hidden) {
        return;
      }
      if (Date.now() < rateLimitResumeAtRef.current) {
        return;
      }
      void loadSnapshot();
    }, intervalMs);

    const handleVisibility = (): void => {
      if (!document.hidden && Date.now() >= rateLimitResumeAtRef.current) {
        void loadSnapshot();
      }
    };

    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [pollingEnabled, pollSeconds, loadSnapshot]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1f2a3d] pb-5">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-xl font-semibold tracking-tight text-slate-100">
              Migrations
            </h1>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ring-1 ring-inset ${
                health === "ok"
                  ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40"
                  : health === "degraded"
                    ? "bg-rose-500/15 text-rose-300 ring-rose-500/40"
                    : "bg-slate-800 text-slate-300 ring-slate-600/50"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  health === "ok"
                    ? "bg-emerald-400"
                    : health === "degraded"
                      ? "bg-rose-400"
                      : "bg-slate-400"
                }`}
              />
              Control plane: {health}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Live status, traffic split, and correlated drift summaries from the control plane.
            {lastUpdated ? ` Last synced ${formatTimestamp(lastUpdated)}.` : ""}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <label className="flex items-center gap-2 rounded-md border border-[#1f2a3d] bg-[#0f141e] px-2.5 py-1.5 text-slate-300">
            <input
              type="checkbox"
              checked={pollingEnabled}
              onChange={(e) => {
                setPollingStoppedReason(null);
                setPollingEnabled(e.target.checked);
              }}
              className="h-3.5 w-3.5 accent-sky-500"
            />
            <span>Auto-poll</span>
          </label>
          <select
            aria-label="Polling interval"
            value={pollSeconds}
            onChange={(e) =>
              setPollSeconds(Math.max(MIN_POLL_SECONDS, Number(e.target.value)))
            }
            className="rounded-md border border-[#1f2a3d] bg-[#0f141e] px-2 py-1.5 font-mono text-xs text-slate-200 focus:border-sky-400 focus:outline-none"
          >
            <option value={5}>5s</option>
            <option value={10}>10s</option>
            <option value={30}>30s</option>
            <option value={60}>60s</option>
          </select>
          <button
            type="button"
            onClick={() => {
              rateLimitResumeAtRef.current = 0;
              void loadSnapshot();
            }}
            className="rounded-md border border-[#2a3952] bg-[#141b28] px-3 py-1.5 font-medium text-slate-100 transition hover:bg-slate-800"
          >
            Refresh
          </button>
        </div>
      </div>

      {pollingStoppedReason ? (
        <div className="rounded-lg border border-amber-500/35 bg-amber-950/25 px-4 py-2.5 text-xs text-amber-200">
          {pollingStoppedReason}
        </div>
      ) : null}

      {error ? (
        <ErrorBanner
          error={error}
          onRetry={() => {
            rateLimitResumeAtRef.current = 0;
            void loadSnapshot();
          }}
        />
      ) : null}

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2">
          {[0, 1].map((slot) => (
            <div
              key={slot}
              className="h-44 animate-pulse rounded-xl border border-[#1f2a3d] bg-[#0f141e]"
            />
          ))}
        </div>
      ) : migrations.length === 0 ? (
        <div className="rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-10 text-center space-y-2">
          <div className="text-sm font-medium text-slate-200">
            No migrations visible
          </div>
          <p className="text-xs text-slate-400">
            {error
              ? "Resolve the backend error above to load migrations."
              : "No migration records were returned for this console credential."}
          </p>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {migrations.map((m) => {
            const summary = summaries.get(m.id);
            const compared = summary
              ? summary.matchCount + summary.mismatchCount + summary.errorCount
              : null;

            return (
              <Link
                key={m.id}
                href={`/migrations/${encodeURIComponent(m.id)}`}
                className="group block rounded-xl border border-[#1f2a3d] bg-[#0f141e] p-5 transition hover:border-sky-500/45 hover:bg-[#121926]"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h2 className="truncate text-base font-semibold text-slate-100 group-hover:text-sky-300">
                      {m.name}
                    </h2>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                      {m.slug} · {m.baseline_service} → {m.candidate_service}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <MigrationStatusBadge status={m.status} />
                    <LiveWritesBadge allowed={m.allow_live_writes} />
                  </div>
                </div>

                <div className="mt-4">
                  <TrafficSplitBar
                    compact
                    shadowPercent={m.shadow_percent}
                    canaryPercent={m.canary_percent}
                  />
                </div>

                <div className="mt-4 grid grid-cols-3 gap-3 border-t border-[#182132] pt-3 text-xs">
                  <div>
                    <div className="text-[11px] text-slate-400">Parity Rate</div>
                    <div className="font-mono font-semibold text-slate-100">
                      {summary ? formatPercent(summary.parityRate) : "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-400">
                      Traces (Compared)
                    </div>
                    <div className="font-mono text-slate-200">
                      {summary ? `${summary.totalTraces} (${compared})` : "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-400">DB Drift</div>
                    <div
                      className={`font-mono font-semibold ${
                        summary && summary.driftMutations > 0
                          ? "text-rose-300"
                          : "text-slate-200"
                      }`}
                    >
                      {summary ? summary.driftMutations : "—"}
                    </div>
                  </div>
                </div>
              </Link>
            );
          })}
        </div>
      )}
    </div>
  );
}
