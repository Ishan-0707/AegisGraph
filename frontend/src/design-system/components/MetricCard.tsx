import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

import { StatusBadge, type BadgeTone } from "./StatusBadge";

export interface MetricCardProps {
  label: string;
  value: string;
  detail?: string;
  statusLabel?: string;
  statusTone?: BadgeTone;
  icon?: ReactNode;
  className?: string;
}

export function MetricCard({
  label,
  value,
  detail,
  statusLabel,
  statusTone = "neutral",
  icon,
  className,
}: MetricCardProps) {
  return (
    <div
      className={cn(
        "rounded-lg border border-border-subtle bg-surface p-4 shadow-sm transition-colors hover:border-border-strong",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-text-muted">
          {label}
        </span>
        {icon ? <span className="text-text-secondary">{icon}</span> : null}
      </div>
      <div className="mt-2.5 flex items-baseline justify-between gap-2">
        <span className="font-mono text-xl font-semibold tracking-tight text-text-primary">
          {value}
        </span>
        {statusLabel ? (
          <StatusBadge label={statusLabel} tone={statusTone} withDot />
        ) : null}
      </div>
      {detail ? <p className="mt-2 text-xs text-text-secondary">{detail}</p> : null}
    </div>
  );
}
