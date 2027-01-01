"use client";

import type { ApiFailure } from "@/lib/api-client";

export function ErrorBanner({
  error,
  title,
  onRetry,
}: {
  readonly error: ApiFailure;
  readonly title?: string | undefined;
  readonly onRetry?: (() => void) | undefined;
}) {
  const isAuth = error.status === 401;
  const isForbidden = error.status === 403;
  const isRateLimited = error.status === 429;
  const isConfig = error.errorCode === "CONFIG_ERROR";

  const tone = isAuth || isConfig
    ? "border-rose-500/40 bg-rose-950/35 text-rose-100"
    : isForbidden
      ? "border-amber-500/40 bg-amber-950/30 text-amber-100"
      : isRateLimited
        ? "border-sky-500/40 bg-sky-950/30 text-sky-100"
        : "border-rose-500/35 bg-rose-950/25 text-rose-100";

  const defaultTitle = isConfig
    ? "Backend Configuration Error"
    : isAuth
      ? "Unauthorized (401) — Polling Stopped"
      : isForbidden
        ? "Forbidden (403) — Insufficient Scope"
        : isRateLimited
          ? `Rate Limited (429)${
              error.retryAfterSeconds !== null
                ? ` — Retry after ${error.retryAfterSeconds}s`
                : ""
            }`
          : error.status > 0
            ? `Request Failed (${error.status})`
            : "Network / Backend Error";

  return (
    <div
      role="alert"
      className={`rounded-lg border p-4 text-sm ${tone}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="font-semibold">{title ?? defaultTitle}</div>
          <p className="text-xs opacity-90">{error.message}</p>
          <div className="flex flex-wrap gap-3 pt-1 font-mono text-[11px] opacity-75">
            <span>code: {error.errorCode}</span>
            {error.requestId ? <span>requestId: {error.requestId}</span> : null}
          </div>
        </div>
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className="rounded border border-white/20 bg-white/5 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-white/10"
          >
            Retry
          </button>
        ) : null}
      </div>
    </div>
  );
}
