"use client";

import type {
  GateDecision,
  MigrationStatus,
  ParityStatus,
  RollbackWebhookStatus,
} from "@/lib/types";

interface BadgeStyle {
  readonly label: string;
  readonly className: string;
}

const MIGRATION_STATUS_STYLES = new Map<MigrationStatus, BadgeStyle>([
  [
    "draft",
    {
      label: "DRAFT",
      className: "bg-slate-800/80 text-slate-300 ring-slate-600/50",
    },
  ],
  [
    "shadow",
    {
      label: "SHADOW",
      className: "bg-sky-500/15 text-sky-300 ring-sky-500/35",
    },
  ],
  [
    "canary",
    {
      label: "CANARY",
      className: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
    },
  ],
  [
    "paused",
    {
      label: "PAUSED",
      className: "bg-orange-500/15 text-orange-300 ring-orange-500/40",
    },
  ],
  [
    "rolled_back",
    {
      label: "ROLLED BACK",
      className: "bg-rose-500/15 text-rose-300 ring-rose-500/40",
    },
  ],
  [
    "completed",
    {
      label: "COMPLETED",
      className: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40",
    },
  ],
]);

const PARITY_STATUS_STYLES = new Map<ParityStatus, BadgeStyle>([
  [
    "match",
    {
      label: "MATCH",
      className: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/35",
    },
  ],
  [
    "mismatch",
    {
      label: "MISMATCH",
      className: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
    },
  ],
  [
    "error",
    {
      label: "ERROR",
      className: "bg-rose-500/15 text-rose-300 ring-rose-500/40",
    },
  ],
  [
    "pending",
    {
      label: "PENDING",
      className: "bg-slate-700/60 text-slate-300 ring-slate-500/40",
    },
  ],
  [
    "baseline_only",
    {
      label: "BASELINE ONLY",
      className: "bg-violet-500/15 text-violet-300 ring-violet-500/35",
    },
  ],
  [
    "candidate_only",
    {
      label: "CANDIDATE ONLY",
      className: "bg-cyan-500/15 text-cyan-300 ring-cyan-500/35",
    },
  ],
]);

const GATE_DECISION_STYLES = new Map<GateDecision, BadgeStyle>([
  [
    "PASS",
    {
      label: "PASS",
      className: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40",
    },
  ],
  [
    "HOLD",
    {
      label: "HOLD",
      className: "bg-amber-500/15 text-amber-300 ring-amber-500/40",
    },
  ],
  [
    "ROLLBACK",
    {
      label: "ROLLBACK",
      className: "bg-rose-500/20 text-rose-200 ring-rose-500/50",
    },
  ],
]);

const WEBHOOK_STATUS_STYLES = new Map<RollbackWebhookStatus, BadgeStyle>([
  [
    "succeeded",
    {
      label: "WEBHOOK SUCCEEDED",
      className: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40",
    },
  ],
  [
    "failed",
    {
      label: "WEBHOOK FAILED",
      className: "bg-rose-500/20 text-rose-200 ring-rose-500/50",
    },
  ],
  [
    "skipped",
    {
      label: "WEBHOOK SKIPPED",
      className: "bg-slate-700/60 text-slate-300 ring-slate-500/40",
    },
  ],
]);

const FALLBACK_STYLE: BadgeStyle = {
  label: "UNKNOWN",
  className: "bg-slate-800 text-slate-300 ring-slate-600/50",
};

function Badge({ style }: { readonly style: BadgeStyle }) {
  return (
    <span
      className={`inline-flex items-center rounded px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${style.className}`}
    >
      {style.label}
    </span>
  );
}

export function MigrationStatusBadge({
  status,
}: {
  readonly status: MigrationStatus;
}) {
  return <Badge style={MIGRATION_STATUS_STYLES.get(status) ?? FALLBACK_STYLE} />;
}

export function ParityStatusBadge({
  status,
}: {
  readonly status: ParityStatus;
}) {
  return <Badge style={PARITY_STATUS_STYLES.get(status) ?? FALLBACK_STYLE} />;
}

export function GateDecisionBadge({
  decision,
}: {
  readonly decision: GateDecision;
}) {
  return <Badge style={GATE_DECISION_STYLES.get(decision) ?? FALLBACK_STYLE} />;
}

export function WebhookStatusBadge({
  status,
}: {
  readonly status: RollbackWebhookStatus;
}) {
  return <Badge style={WEBHOOK_STATUS_STYLES.get(status) ?? FALLBACK_STYLE} />;
}

export function LiveWritesBadge({
  allowed,
}: {
  readonly allowed: boolean;
}) {
  return (
    <span
      className={`inline-flex items-center rounded px-2 py-0.5 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${
        allowed
          ? "bg-rose-500/20 text-rose-200 ring-rose-500/50"
          : "bg-slate-800/80 text-slate-300 ring-slate-600/40"
      }`}
    >
      {allowed ? "LIVE WRITES ON" : "WRITES ISOLATED"}
    </span>
  );
}
