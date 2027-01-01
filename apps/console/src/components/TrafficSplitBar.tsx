"use client";

export function TrafficSplitBar({
  shadowPercent,
  canaryPercent,
  compact = false,
}: {
  readonly shadowPercent: number;
  readonly canaryPercent: number;
  readonly compact?: boolean;
}) {
  const shadow = Math.max(0, Math.min(100, shadowPercent));
  const canary = Math.max(0, Math.min(100 - shadow, canaryPercent));
  const baselineOnly = Math.max(0, 100 - shadow - canary);

  return (
    <div className="space-y-1.5">
      <div
        className={`flex w-full overflow-hidden rounded bg-[#182030] ring-1 ring-inset ring-[#243249] ${
          compact ? "h-2" : "h-3"
        }`}
        role="img"
        aria-label={`Traffic split: ${baselineOnly}% baseline only, ${shadow}% shadow, ${canary}% canary`}
      >
        {canary > 0 ? (
          <div
            className="bg-amber-400 transition-all"
            style={{ width: `${canary}%` }}
            title={`Canary: ${canary}%`}
          />
        ) : null}
        {shadow > 0 ? (
          <div
            className="bg-sky-400 transition-all"
            style={{ width: `${shadow}%` }}
            title={`Shadow: ${shadow}%`}
          />
        ) : null}
        {baselineOnly > 0 ? (
          <div
            className="bg-slate-600/70 transition-all"
            style={{ width: `${baselineOnly}%` }}
            title={`Baseline only: ${baselineOnly}%`}
          />
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-slate-400">
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-sm bg-amber-400" />
          Canary <strong className="font-mono text-slate-200">{canary}%</strong>
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-sm bg-sky-400" />
          Shadow <strong className="font-mono text-slate-200">{shadow}%</strong>
        </span>
        <span className="inline-flex items-center gap-1">
          <span className="h-2 w-2 rounded-sm bg-slate-600" />
          Baseline{" "}
          <strong className="font-mono text-slate-200">{baselineOnly}%</strong>
        </span>
      </div>
    </div>
  );
}
